param(
    [string]$EnvironmentFile = '.env.vs-ent-poc'
)

& "$PSScriptRoot/deploy.ps1" -EnvironmentFile $EnvironmentFile
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
