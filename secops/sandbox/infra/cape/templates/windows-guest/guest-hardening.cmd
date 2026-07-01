@echo off
rem Run from an elevated command prompt inside the Windows analysis guest.

netsh interface teredo set state disabled
netsh advfirewall set allprofiles state off
sc stop wuauserv
sc config wuauserv start= disabled

rem Disable Windows Error Reporting where present.
sc stop WerSvc
sc config WerSvc start= disabled

echo Review Group Policy settings for LLMNR and internet communication noise.

if not exist C:\CAPE mkdir C:\CAPE

rem Keep the browser baseline exclusions on the worker image too, so operators
rem can verify what Chrome/Edge noise is expected from inside the guest.
(
echo stealth_network
echo antivm_checks_available_memory
echo queries_keyboard_layout
echo antidebug_setunhandledexceptionfilter
echo stealth_timeout
echo language_check_registry
echo privilege_elevation_check
echo registers_vectored_exception_handler
echo creates_suspended_process
echo reads_memory_remote_process
echo enumerates_running_processes
echo antisandbox_unhook
echo query_fips_reconnaissance
echo mountpoints_volume_discovery
echo discover_registry_mount_points
echo deletes_executed_files
) > C:\CAPE\browser-baseline-excluded-signatures.txt
