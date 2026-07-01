param(
    [string]$EnvironmentFile = '.env'
)

Write-Host 'Building CAPE host image...'
& "$PSScriptRoot/new-cape-host-image.ps1" -EnvironmentFile $EnvironmentFile
if ($LASTEXITCODE -ne 0) {
    throw 'CAPE host image build failed.'
}

Write-Host 'Building CAPE worker image...'
& "$PSScriptRoot/new-cape-worker-image.ps1" -EnvironmentFile $EnvironmentFile
if ($LASTEXITCODE -ne 0) {
    throw 'CAPE worker image build failed.'
}

Write-Host 'Both CAPE images published successfully.'
