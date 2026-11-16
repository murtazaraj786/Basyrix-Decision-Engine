$ErrorActionPreference = 'Stop'
Get-NetFirewallRule -Group 'Basyrix Shield isolation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
Unregister-ScheduledTask -TaskName 'Basyrix Shield isolation recovery' -Confirm:$false -ErrorAction SilentlyContinue
