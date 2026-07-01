param(
    [string]$EnvironmentFile = '.env.vs-ent-poc',
    [switch]$SkipWebAppCode
)

& "$PSScriptRoot/deploy-poc.ps1" -EnvironmentFile $EnvironmentFile -SkipWebAppCode:$SkipWebAppCode
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
