param(
    [string]$EnvironmentFile = '.env.vs-ent-poc',
    [switch]$Force
)

& "$PSScriptRoot/destroy.ps1" -EnvironmentFile $EnvironmentFile -Force:$Force
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
