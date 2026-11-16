$ErrorActionPreference = 'Stop'
$group = 'Basyrix Shield isolation'
$task = 'Basyrix Shield isolation recovery'
if (Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue) { throw 'Already isolated' }
if (@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count -ne 0) { throw 'Firewall profiles must already be enabled' }
# A separate SYSTEM task removes only our rules after 24 hours, even if the agent crashes or
# cannot reach its backend. Existing firewall settings and rules are never rewritten.
$recovery = "Get-NetFirewallRule -Group 'Basyrix Shield isolation' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($recovery))
$action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -EncodedCommand $encoded"
$trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(24)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
try {
    $blocked = @(__BLOCKED_IPV4__, '::/0')
    foreach ($direction in @('Inbound','Outbound')) {
        New-NetFirewallRule -DisplayName "Basyrix Shield isolation $direction" -Group $group -Direction $direction -Action Block -RemoteAddress $blocked -Profile Any -Enabled True | Out-Null
    }
} catch {
    Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
    throw
}
