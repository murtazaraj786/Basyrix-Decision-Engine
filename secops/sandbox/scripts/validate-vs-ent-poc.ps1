param(
    [string]$EnvironmentFile = '.env.vs-ent-poc'
)

& "$PSScriptRoot/validate.ps1" -EnvironmentFile $EnvironmentFile
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
