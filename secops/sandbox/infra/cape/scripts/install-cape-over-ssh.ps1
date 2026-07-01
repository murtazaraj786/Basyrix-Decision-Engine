[CmdletBinding()]
param(
    [string]$HostName = "localhost",
    [int]$Port = 2222,
    [string]$User = "capeadmin",
    [string]$CredentialPath = "",
    [string]$RemoteWorkDir = "/home/capeadmin/cape-local",
    [string]$RepoCapePath = ""
)

$ErrorActionPreference = "Stop"

if (-not $CredentialPath) {
    $CredentialPath = Join-Path (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")) ".local\cape-host-credentials.txt"
}

if (-not $RepoCapePath) {
    $RepoCapePath = Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")
}

Write-Host "This helper expects SSH key or password entry for $User@$HostName on port $Port."
Write-Host "Credentials file: $CredentialPath"

$remote = "$User@$HostName"

ssh -p $Port $remote "mkdir -p '$RemoteWorkDir'"
scp -P $Port -r "$RepoCapePath/scripts" "$RepoCapePath/templates" "${remote}:$RemoteWorkDir/"
ssh -p $Port $remote "cd '$RemoteWorkDir' && chmod +x scripts/install-cape-host.sh && sudo ./scripts/install-cape-host.sh"
