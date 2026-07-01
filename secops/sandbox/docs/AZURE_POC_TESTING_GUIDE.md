# Azure CAPE PoC Testing and Deployment Guide

## Overview

This guide walks through the complete testing flow for the Azure CAPE Sandbox PoC with integrated SOC Monitor web app. The setup includes a CAPE host VM (Ubuntu) on the API subnet and Windows worker VM(s) on the detonation subnet, connected through a webapp for malware sample submission and analysis result visualization.

**Current Configuration:**
- Region: West Europe
- CAPE Host: Standard_D2s_v3 (Ubuntu 24.04)
- Worker: Windows 10 Enterprise 22H2 (marketplace image)
- Deployment Model: Single worker VM
- Resource Group: `rg-cape-poc-weu-001`

## Phase 1: Infrastructure Deployment (Azure)

### 1.1 Validate Environment

Before deploying, validate that all required tools and credentials are configured:

```powershell
./scripts/validate-vs-ent-poc.ps1
```

This checks:
- Azure CLI authentication
- Bicep availability
- Required environment variables from `.env.vs-ent-poc`
- SSH key format and validity

### 1.2 Deploy CAPE Infrastructure Only

To deploy just the CAPE host and networking (fastest initial test):

```powershell
./scripts/deploy-vs-ent-poc.ps1
```

**Deployment sequence:**
1. Creates resource group and vnet with two subnets:
   - API subnet (10.80.20.0/24) - CAPE host, secured for internal API
   - Detonation subnet (10.80.10.0/24) - Worker VMs with egress routed through CAPE host
2. Deploys CAPE host VM with cloud-init that installs:
   - CAPEv2 from official repository
   - Network forwarding rules (iptables/systemd)
   - CAPE machinery configuration for Azure
3. Deploys single Windows 10 worker VM

**Estimated deployment time:** 15-20 minutes

### 1.3 Deploy Full Stack (CAPE + Webapp)

To deploy CAPE and the SOC Monitor webapp in one go:

```powershell
./scripts/deploy-vs-ent-poc-full.ps1
```

**Additional resources created:**
- App Service Plan (B1 tier)
- App Service web app (Linux, Node.js 24-lts)
- Key Vault for secrets
- Application Insights for monitoring

**Estimated total deployment time:** 25-35 minutes

## Phase 2: CAPE Host Bootstrap (Post-Deployment)

After infrastructure deployment, the CAPE host VM runs cloud-init on first boot. Monitor this process:

### 2.1 SSH into CAPE Host

```bash
# Get CAPE host public IP from Azure Portal or:
az vm show -d \
  -g rg-cape-poc-weu-001 \
  -n capepoc001-cape-host \
  --query publicIps -o tsv

# SSH using configured key
ssh -i ~/.ssh/id_ed25519 \
  capeadmin@<CAPE-HOST-PUBLIC-IP>
```

### 2.2 Monitor Cloud-Init Completion

```bash
# Check if cloud-init is still running
cloud-init status

# View detailed bootstrap log
sudo tail -100 /var/log/cape-bootstrap.log

# Expected final message:
# "CAPE host bootstrap complete. Next steps: ..."
```

### 2.3 Verify CAPE Service Status

```bash
# Check CAPE services
sudo systemctl status cape.service cape-processor.service cape-web.service

# View service logs (last 50 lines)
sudo journalctl -u cape.service -n 50 --no-pager

# Test local API endpoint (from CAPE host)
curl http://localhost:8000/apiv2/tasks/list/
```

## Phase 3: Worker VM Setup

### 3.1 Verify Worker VM Connectivity

From CAPE host:

```bash
# Check if worker VM is visible on the guest subnet
ping 10.80.10.11  # Expected worker private IP

# Once CAPE discovers it, query worker status
curl http://localhost:8000/apiv2/machines/list/
```

### 3.2 Golden Image Creation

If using a custom Windows golden image instead of marketplace image:

1. After worker VM boots, RDP into it
2. Install Python 3.x (CAPE agent requirement)
3. Copy CAPE agent from CAPE host:
   ```bash
   scp /opt/CAPEv2/agent/agent.py capeadmin@10.80.10.11:/path/to/agent.py
   ```
4. Run agent elevated on worker VM:
   ```cmd
   python agent.py
   ```
5. Create VM snapshot from Azure Portal or CLI:
   ```bash
   az vm snapshot create -g rg-cape-poc-weu-001 \
     --source-vm capepoc001-cape-worker
   ```

## Phase 4: Webapp Deployment and Configuration

### 4.1 Deploy Webapp Code

Once infrastructure is ready:

```powershell
./scripts/deploy-webapp-code.ps1
```

This:
- Builds the Node.js webapp
- Deploys to App Service
- Sets up SQLite database for submissions
- Configures environment variables for CAPE integration

### 4.2 Configure CAPE Engine Connection

The webapp automatically detects CAPE from environment variables. Verify configuration:

```bash
# From webapp in App Service, check health endpoint
curl https://<WEBAPP-URL>/api/health

# Check engine status (shows CAPE configuration)
curl https://<WEBAPP-URL>/api/engines/status
```

Expected response for CAPE engine:
```json
{
  "engines": [
    {
      "engine": "cape",
      "description": "CAPE sandbox engine...",
      "enabled": true,
      "configured": true
    }
  ]
}
```

### 4.3 Troubleshoot CAPE Connection

If CAPE shows `configured: false`:

1. **Check CAPE host IP configuration:**
   ```bash
   # CAPE host's API NIC IP should be 10.80.20.4
   ssh capeadmin@<CAPE-HOST-IP> "ip addr show eth0"
   ```

2. **Verify API port accessibility from webapp subnet:**
   ```bash
   az vm run-command invoke -g rg-cape-poc-weu-001 \
     -n socpoc001-web-<unique-id> \
     --command-id RunShellScript \
     --scripts "curl http://10.80.20.4:8000/apiv2/tasks/list/ || echo 'Connection failed'"
   ```

3. **Check webapp environment variables:**
   ```bash
   az webapp config appsettings list -n socpoc001-soc-web \
     -g rg-cape-poc-weu-001
   ```

   Required settings:
   - `CAPE_ENABLED`: true
   - `CAPE_BASE_URL`: http://10.80.20.4:8000
   - `CAPE_API_KEY`: (optional, if CAPE requires auth)

## Phase 5: Testing Malware Sample Submission

### 5.1 Prepare Test Sample

Use a safe, non-executable test file:

```powershell
# Create a harmless test executable (note: DO NOT use real malware in test)
# Option A: Use EICAR test string
$testContent = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
[System.IO.File]::WriteAllText("$env:TEMP\test-sample.txt", $testContent)

# Option B: Use a benign PE file from system
# Copy calc.exe or notepad.exe as test sample
```

### 5.2 Submit Sample via Webapp UI

1. Navigate to: `https://<WEBAPP-URL>`
2. Click "Submit Sample"
3. Fill in form:
   - **Sample Name:** "Test Sample 1"
   - **Source:** "Azure PoC Test"
   - **File:** Select your test executable
   - **Machine:** "win10-cape" (or configured machine name)
   - **Package:** "exe" (auto-detect or manual)
4. Click "Submit"
5. Note the **Submission ID** returned

### 5.3 Submit Sample via API

```bash
# Using curl
curl -X POST \
  -H "Content-Type: application/json" \
  -d '{
    "sampleName": "API Test Sample",
    "source": "curl test",
    "artifact_type": "exe"
  }' \
  https://<WEBAPP-URL>/api/submissions

# Or with file upload:
curl -X POST \
  -F "file=@test-sample.exe" \
  -F "sampleName=API File Test" \
  -F "source=curl test" \
  https://<WEBAPP-URL>/api/submissions
```

### 5.4 Monitor Analysis Progress

In webapp dashboard:
1. Click on submission ID from submission list
2. Observe status progression: `submitted` → `running` → `completed`
3. Check CAPE logs on host if stuck:
   ```bash
   ssh capeadmin@<CAPE-HOST-IP> "sudo journalctl -u cape.service -n 100 --no-pager | grep -i error"
   ```

## Phase 6: Verify Results Flow

### 6.1 Check Submission Status via API

```bash
# Get submission status
curl -X GET \
  https://<WEBAPP-URL>/api/submissions/<SUBMISSION-ID>
```

Expected progression:
```json
{
  "submission_id": "...",
  "status": "completed",
  "engine": "cape",
  "engine_job_id": "12345",
  "verdict": "clean",
  "confidence": 0
}
```

### 6.2 View Analysis Summary

```bash
# Get detailed analysis results
curl -X GET \
  https://<WEBAPP-URL>/api/submissions/<SUBMISSION-ID>/summary
```

Expected fields in response:
- `verdict`: "clean" | "trojan" | "ransomware" | "unknown"
- `confidence`: 0-100 score
- `process_tree`: Array of process execution chains
- `network`: Contacted hosts and domains
- `dropped_files`: Files written during execution
- `screenshots`: Analysis screenshots
- `pcap_refs`: Network capture reference

### 6.3 Download Evidence Artifacts

```bash
# List available evidence
curl -X GET \
  https://<WEBAPP-URL>/api/submissions/<SUBMISSION-ID>/evidence

# Download specific artifact (e.g., PCAP)
curl -X GET \
  https://<WEBAPP-URL>/evidence/<EVIDENCE-ID> \
  -o analysis-traffic.pcap
```

## Phase 7: Common Issues and Troubleshooting

### Issue: CAPE Host Cloud-Init Timeout

**Symptom:** Cloud-init still running after 20 minutes

**Solution:**
1. SSH into host
2. Check what's blocking: `sudo tail -50 /var/log/cloud-init-output.log`
3. Common causes:
   - Ubuntu package repository issues → `sudo apt update` to resume
   - Network connectivity → Check NSG rules for outbound access
4. Force completion if safe: `cloud-init clean --logs --seed`

### Issue: Worker VM Not Discovered by CAPE

**Symptom:** Worker not appearing in CAPE machine list

**Solution:**
1. Verify network connectivity:
   - From CAPE host: `ping 10.80.10.11`
   - Worker public IP working: SSH and RDP tests
2. Check worker OS readiness:
   - RDP into worker, verify Windows is fully booted
   - CAPE agent should be running (if installed)
3. Check CAPE machinery config:
   ```bash
   ssh capeadmin@<CAPE-HOST> \
     "sudo grep -A5 '\[vm-1\]' /opt/CAPEv2/conf/cuckoo.conf"
   ```
4. Restart CAPE services:
   ```bash
   ssh capeadmin@<CAPE-HOST> \
     "sudo systemctl restart cape.service cape-processor.service"
   ```

### Issue: Webapp Cannot Reach CAPE API

**Symptom:** `/api/engines/status` shows `configured: false` for CAPE

**Solution:**
1. Verify DNS/IP resolution from webapp subnet:
   ```bash
   # Run command on webapp VM
   az vm run-command invoke -g rg-cape-poc-weu-001 \
     -n socpoc001-soc-web-<id> \
     --command-id RunShellScript \
     --scripts "nslookup 10.80.20.4"
   ```
2. Check NSG rules on both API and webapp subnets
3. Verify CAPE host firewall (inside OS):
   ```bash
   ssh capeadmin@<CAPE-HOST> \
     "sudo iptables -L -n | grep 8000"
   ```
4. Test direct connectivity:
   ```bash
   ssh capeadmin@<CAPE-HOST> "curl http://localhost:8000/apiv2/tasks/list/"
   ```

### Issue: Submission Stuck in "submitted" State

**Symptom:** Task status never changes from `submitted`

**Solution:**
1. Check if CAPE processor is running:
   ```bash
   ssh capeadmin@<CAPE-HOST> "sudo systemctl status cape-processor"
   ```
2. Check processor logs for errors:
   ```bash
   ssh capeadmin@<CAPE-HOST> \
     "sudo journalctl -u cape-processor.service -n 50 --no-pager"
   ```
3. Verify worker VM is accepting connections:
   ```bash
   ssh capeadmin@<CAPE-HOST> "curl http://10.80.10.11:8000/ || echo 'Agent not responding'"
   ```
4. Check disk space on CAPE host (analysis files can grow large):
   ```bash
   ssh capeadmin@<CAPE-HOST> "df -h /opt/CAPEv2"
   ```

## Phase 8: Cleanup and Teardown

When testing is complete:

```powershell
# Destroy all resources in the PoC resource group
./scripts/destroy-vs-ent-poc.ps1 -Force
```

This removes:
- All VMs and storage
- Virtual network
- Key Vault
- App Service
- All associated resources

**Warning:** This action is irreversible. Ensure all valuable analysis results are downloaded first.

## Next Steps After Successful Testing

1. **Customize CAPE Configuration:**
   - Adjust timeout, memory allocation per task
   - Configure additional machinery (more worker VMs)
   - Integrate with SOC webhook for automated case creation

2. **Add More Worker VMs:**
   - Switch to VM Scale Set deployment model in `.env.vs-ent-poc`
   - Increase `CAPE_WORKER_VMSS_INSTANCE_COUNT`
   - Enable autoscaling

3. **Build Custom Golden Image:**
   - Instead of marketplace image, create SIG/custom image
   - Pre-install additional analysis tools (wireshark, etc.)
   - Publish to Shared Image Gallery
   - Reference in `CAPE_WORKER_IMAGE_ID`

4. **Harden for Production:**
   - Enable Bastion for secure SSH/RDP
   - Deploy Log Analytics workspace for monitoring
   - Configure Network Watcher packet capture
   - Set up alerts for high CPU/memory on workers
   - Implement cost optimization (reserved instances)

## References

- [CAPE Official Docs](https://capev2.readthedocs.io/)
- [CAPE Azure Integration](https://capev2.readthedocs.io/en/latest/usage/machinery.html#azure)
- [Azure Bicep Reference](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/file)
