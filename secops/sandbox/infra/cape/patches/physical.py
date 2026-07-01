# Copyright (C) 2012-2014 The MITRE Corporation.
# Copyright (C) 2015-2018 Cuckoo Foundation.
# This file is part of Cuckoo Sandbox - http://www.cuckoosandbox.org
# See the file 'docs/LICENSE' for copying permission.
#
# Patched for Azure PoC snapshot-based worker reset.
# Deploy to: /opt/CAPEv2/modules/machinery/physical.py on the CAPE host.
# Backup at: /opt/CAPEv2/modules/machinery/physical.py.bak

import json
import logging
import os
import socket
import struct
import subprocess
import sys
import time
from time import sleep

import requests

from lib.cuckoo.common.abstracts import Machinery
from lib.cuckoo.common.config import Config
from lib.cuckoo.common.constants import CUCKOO_GUEST_PORT
from lib.cuckoo.common.exceptions import CuckooCriticalError, CuckooMachineError

log = logging.getLogger(__name__)
managerType = Config("physical").physical.type

if managerType == "proxmox":
    from lib.cuckoo.common.hypervisor_config import proxmox_shutdown_vm

# Path to the Azure snapshot restore script on the CAPE host.
# The script deallocates the worker, creates a new disk from the clean snapshot,
# swaps the OS disk, starts the VM, and polls until the agent is back online.
_RESTORE_SCRIPT = "/opt/CAPEv2/restore-worker-snapshot.sh"


class Physical(Machinery):
    """Manage physical sandboxes."""

    module_name = "physical"

    # Physical machine states.
    RUNNING = "running"
    STOPPED = "stopped"
    ERROR = "error"

    headers = {}

    def _initialize_check(self):
        """Ensure that credentials have been entered into the config file.
        @raise CuckooCriticalError: if no credentials were provided or if
            one or more physical machines are offline.
        """
        # TODO This should be moved to a per-machine thing.
        global headers
        headers = {
            "fog-api-token": self.options.fog.apikey,
            "fog-user-token": self.options.fog.user_apikey,
            "Content-Type": "application/json",
        }

        self.fog_init()

        for machine in self.machines():
            status = self._status(machine.label)
            if status == self.STOPPED:
                # In the Azure PoC we may run a single always-on worker without FOG.
                if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:
                    log.warning("Machine %s is offline and FOG is disabled; leaving it stopped for now", machine.label)
                else:
                    self.wake_on_lan(machine.label)
            elif status == self.ERROR:
                raise CuckooMachineError(
                    "Unknown error occurred trying to obtain the status of "
                    f"physical machine {machine.label}. Please turn it on "
                    " and check the Cuckoo Agent"
                )

    def _get_machine(self, label):
        """Retrieve all machine info given a machine's name.
        @param label: machine name.
        @return: machine dictionary (id, ip, platform, ...).
        @raises CuckooMachineError: if no machine is available with the given label.
        """
        for m in self.machines():
            if label == m.label:
                return m

        raise CuckooMachineError(f"No machine with label: {label}")

    def isTaskigDone(self, hostID):
        """This function checks if there are any running tasks for host ID in fog
        @param hostID: ID of the host to look for tasks
        @return: Returns true if there is an active task and false if there are none
        """
        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:
            return True

        try:
            searchURL = f"http://{self.options.fog.hostname}/fog/task/active"
            r = requests.get(searchURL, headers=headers)
            tasks = r.json()["tasks"]
            return all(task["host"]["id"] != hostID for task in tasks)
        except Exception:
            raise CuckooMachineError(f"Error while checking for fog task state for hostID {hostID}: {sys.exc_info()[0]}")

    # Processes to kill on the worker after each analysis (Chrome URL detonation).
    # Killed via the agent /execute endpoint before restarting — no SSH required.
    _CLEANUP_PROCS = ["chrome.exe", "updater.exe"]

    def _cleanup_worker_processes(self, machine):
        """Kill analysis processes on the worker via the agent /execute endpoint."""
        url = f"http://{machine.ip}:{CUCKOO_GUEST_PORT}"
        procs = " ".join(f"/IM {p}" for p in self._CLEANUP_PROCS)
        cmd = f"taskkill /F {procs}"
        try:
            r = requests.post(f"{url}/execute", data={"command": cmd}, timeout=10)
            log.debug("Cleanup /execute on %s: %s", machine.label, r.text[:120])
        except Exception as e:
            log.warning("Could not clean up processes on %s: %s", machine.label, e)

    def _restart_agent(self, machine):
        """Kill analysis processes, then signal the agent to exit via /kill;
        run-agent.ps1 on the worker restarts it automatically. Polls /status until back up."""
        self._cleanup_worker_processes(machine)
        url = f"http://{machine.ip}:{CUCKOO_GUEST_PORT}"
        try:
            requests.get(f"{url}/kill", timeout=5)
            log.debug("Sent /kill to agent on %s", machine.label)
        except Exception as e:
            log.warning("Could not reach /kill on %s: %s", machine.label, e)

        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                r = requests.get(f"{url}/status", timeout=5)
                if r.status_code == 200:
                    log.debug("Agent restarted successfully on %s", machine.label)
                    return
            except Exception:
                pass
            sleep(3)

        log.warning("Agent on %s did not respond within 60s after /kill", machine.label)

    def _restore_from_snapshot(self, machine):
        """Restore the worker to the clean snapshot via the Azure restore script.

        Returns True if restore succeeded; False if the script is missing, fails,
        or times out (caller should fall back to _restart_agent).
        """
        if not os.path.exists(_RESTORE_SCRIPT):
            log.warning("Snapshot restore script not found at %s; skipping", _RESTORE_SCRIPT)
            return False

        log.info("Restoring %s from clean snapshot (this takes ~2-3 min)...", machine.label)
        try:
            result = subprocess.run(
                ["/bin/bash", _RESTORE_SCRIPT],
                timeout=300,
                capture_output=True,
                text=True,
            )
            if result.stdout:
                log.debug("restore-worker-snapshot stdout: %s", result.stdout.strip()[-500:])
            if result.stderr:
                log.debug("restore-worker-snapshot stderr: %s", result.stderr.strip()[-500:])
            if result.returncode == 0:
                log.info("Snapshot restore succeeded for %s", machine.label)
                return True
            else:
                log.warning(
                    "Snapshot restore script exited %d for %s — falling back to agent restart",
                    result.returncode, machine.label,
                )
                return False
        except subprocess.TimeoutExpired:
            log.warning("Snapshot restore timed out for %s — falling back to agent restart", machine.label)
            return False
        except Exception as e:
            log.warning("Snapshot restore raised %s for %s — falling back to agent restart", e, machine.label)
            return False

    def start(self, label):
        """Start a physical machine.
        @param label: physical machine name.
        @param task: task object.
        @raise CuckooMachineError: if unable to start.
        """
        log.debug("Checking if machine %s is running", label)
        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:
            # stop() already restored the worker from a clean snapshot.
            # Just verify the agent is reachable before handing off to CAPE.
            status = self._status(label)
            if status != self.RUNNING:
                raise CuckooMachineError(f"Agent unreachable for {label} — is the worker VM running?")
            log.debug("Machine %s is running and agent is online; proceeding with task", label)
            return

        status = self._status(label)
        if status == self.RUNNING:
            log.debug("Machine already running: %s", label)
        elif status == self.STOPPED:
            self._wait_status(label, self.RUNNING)
        else:
            raise CuckooMachineError(f"Error occurred while starting: {label} (STATUS={status})")

    def stop(self, label):
        """Stop a physical machine.
        @param label: physical machine name.
        @raise CuckooMachineError: if unable to stop.
        """
        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:
            machine = self._get_machine(label)
            # Primary reset: restore worker OS disk from the clean Azure snapshot.
            # This guarantees a truly clean state for the next analysis.
            if not self._restore_from_snapshot(machine):
                # Fallback: process cleanup + agent restart (soft reset only).
                log.warning(
                    "Snapshot restore unavailable for %s; falling back to agent restart "
                    "(soft reset — not a full disk restore)",
                    label,
                )
                self._restart_agent(machine)
            return

        taskID_Deploy = 0
        hostID = 0

        if self._status(label) == self.RUNNING:
            log.debug("Rebooting machine: %s", label)
            machine = self._get_machine(label)

            r_hosts = requests.get(f"http://{self.options.fog.hostname}/fog/host", headers=headers)
            hosts = r_hosts.json()["hosts"]

            for host in hosts:
                if machine.name == host["name"]:
                    print(f"{host['id']}: {host['name']}")
                    hostID = host["id"]
                    r_types = requests.get(f"http://{self.options.fog.hostname}/fog/tasktype", headers=headers)
                    types = r_types.json()

                    for t in types["tasktypes"]:
                        if t["name"] == "Deploy":
                            taskID_Deploy = t["id"]

                    # Deploy Task to reset physical machine to former state
                    payload = json.dumps({"taskTypeID": taskID_Deploy, "shutdown": "", "wol": "true"}).encode()

                    requests.post(f"http://{self.options.fog.hostname}/fog/host/{hostID}/task", headers=headers, data=payload)

                    try:
                        if managerType == "pure":
                            requests.post(
                                f"http://{machine.ip}:{CUCKOO_GUEST_PORT}/execute",
                                data={"command": "shutdown -r -f -t 0"},
                            )
                        elif managerType == "proxmox":
                            proxmox_shutdown_vm(machine.name)
                    except Exception:
                        # Reboot kills the socket immediately; ignore this exception.
                        log.debug("Socket killed from analysis machine due to reboot")

        # Wait until the FOG restore task is done.
        while not self.isTaskigDone(hostID):
            log.debug("Restore operation for %s still running", machine.name)
            sleep(10)

        # After the restore operation, wait until the agent is reachable again.
        url = f"http://{machine.ip}:{CUCKOO_GUEST_PORT}"

        connection_succesful = False

        while not connection_succesful:
            try:
                r = requests.get(f"{url}/status")
                print(r.text)
                connection_succesful = True
            except Exception:
                log.debug("Machine not reachable yet after reset")
                sleep(3)

    def _list(self):
        """List physical machines installed.
        @return: physical machine names list.
        """
        return [machine.label for machine in self.machines() if self._status(machine.label) == self.RUNNING]

    def _status(self, label):
        """Get current status of a physical machine.
        @param label: physical machine name.
        @return: status string.
        """
        log.debug("Getting status for machine: %s", label)
        machine = self._get_machine(label)
        url = f"http://{machine.ip}:{CUCKOO_GUEST_PORT}"

        try:
            r = requests.get(f"{url}/status", timeout=10)
            log.debug("Agent status response: %s", r.text[:200])
            return self.RUNNING
        except requests.exceptions.ConnectionError:
            # Agent refused connection -- machine is on but agent is busy or restarting.
            log.debug("Agent connection refused for %s, treating as RUNNING", label)
            return self.RUNNING
        except Exception:
            return self.STOPPED

    def fog_init(self):
        """Initiate by indexing FOG regarding all available machines."""
        self.fog_machines = {}
        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:
            return

        # TODO Handle exceptions such as not being able to connect.

        # Parse the HTML.
        r = requests.get(f"http://{self.options.fog.hostname}/fog/status", headers=headers, verify=False)

        if r.status_code != 200:
            raise CuckooCriticalError(f"The FOG server answered with the status code {r.status_code}")

        r_hosts = requests.get(f"http://{self.options.fog.hostname}/fog/host", headers=headers, verify=False)
        hosts = r_hosts.json()["hosts"]
        hostnames = []
        for host in hosts:
            hostnames.append(host["name"])
            print(f"Host {host['name']} has MAC {host['macs'][0]}")

            # Check whether all our machines are available on FOG.
        for machine in self.machines():
            if machine.label not in hostnames:
                raise CuckooMachineError(
                    f"The physical machine {machine.label} has not been defined in FOG, "
                    "please investigate and configure the configuration correctly"
                )

    def fog_queue_task(self, hostname):
        """Queue a task with FOG to deploy the given machine after reboot."""
        if hostname in self.fog_machines:
            macaddr, download = self.fog_machines[hostname]
            self.fog_query(download)

    def wake_on_lan(self, label):
        """Start a machine that is currently shutdown."""
        if self.options.fog.hostname in {"none", "", "<FOG server IP>"}:
            log.warning("FOG disabled; skipping Wake-on-LAN for %s", label)
            return

        machine = self._get_machine(label)

        r_hosts = requests.get(f"http://{self.options.fog.hostname}/fog/host", headers=headers, verify=False)
        hosts = r_hosts.json()["hosts"]
        for host in hosts:
            if label == host["name"]:
                macaddr = host["macs"][0]

        ip = machine.ip
        parts = ip.split(".")
        broadcastip = f"{'.'.join(parts[:3])}.255"

        if len(macaddr) == 0:
            log.debug("No Machine with hostname %s found", label)
            return

        packet = self.create_magic_packet(macaddr)
        if not packet:
            log.debug("Sending Wake on Lan message has failed")

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        log.debug("Sending Wake on Lan message for %s (%s) to Broadcast IP %s", label, macaddr, broadcastip)
        sock.sendto(packet, (broadcastip, 54545))
        sock.close()

    def create_magic_packet(self, macaddress):
        if len(macaddress) == 12:
            pass
        elif len(macaddress) == 17:
            sep = macaddress[2]
            macaddress = macaddress.replace(sep, "")
        else:
            log.debug("Incorrect MAC address format: %s", macaddress)
            return False

        # Pad the synchronization stream
        data = b"FFFFFFFFFFFF" + (macaddress * 16).encode()
        send_data = b""

        # Split up the hex values in pack
        for i in range(0, len(data), 2):
            send_data += struct.pack(b"B", int(data[i : i + 2], 16))
        return send_data
