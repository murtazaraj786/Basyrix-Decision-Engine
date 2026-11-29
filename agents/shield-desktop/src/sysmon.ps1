# Fixed local reader. Does not install Sysmon or change its collection/audit configuration.
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new()
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
$log = 'Microsoft-Windows-Sysmon/Operational'
$info = Get-WinEvent -ListLog $log
if (-not $info.IsEnabled) { throw 'sysmon_unavailable' }
$latest = Get-WinEvent -LogName $log -MaxEvents 1
$cursor = [long]$inputData.cursor
$reset = $cursor -gt [long]$latest.RecordId
if ($reset) { $cursor = 0 }
$capacity = [Math]::Min(100, [Math]::Max(1, [int]$inputData.capacity))
$timeFilter = ''
# First use reads at most five minutes, rather than silently importing the entire local log.
if ($cursor -eq 0) { $timeFilter = ' and TimeCreated[timediff(@SystemTime) <= 300000]' }
$xpath = "*[System[(EventID=1 or EventID=3 or EventID=5 or EventID=8 or EventID=10 or EventID=13 or EventID=25) and EventRecordID > $cursor$timeFilter]]"
$events = @()
try {
    $events = @(Get-WinEvent -LogName $log -FilterXPath $xpath -Oldest -MaxEvents $capacity -ErrorAction Stop)
} catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
}
$records = @($events | ForEach-Object {
    [xml]$xml = $_.ToXml()
    $data = @{}
    foreach ($field in $xml.Event.EventData.Data) {
        # For registry changes the classifier uses only the writer and target key.
        if ($_.Id -ne 13 -or $field.Name -in @('ProcessId', 'Image', 'TargetObject')) {
            $data[[string]$field.Name] = [string]$field.'#text'
        }
    }
    @{record_id=[long]$_.RecordId;event_id=[int]$_.Id;at=$_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ');data=$data}
})
@{records=$records;reset=$reset;latest=[long]$latest.RecordId} | ConvertTo-Json -Depth 6 -Compress
