<#
.SYNOPSIS
    Aegis brute-force demo (P4-07): bad SSH logins get the source IP banned.

.DESCRIPTION
    Makes 5 login attempts as a user that does not exist. Each one is logged as
    "Invalid user ... from <ip>"; fail2ban bans after 3 within 5 minutes.
    No password is ever tried: the bastion is key-only, the username alone fails.
    Run through: .\aegis.ps1 brute
#>
[CmdletBinding()]
param(
    [string]$Port = '2222',
    [int]$Attempts = 5
)

Set-StrictMode -Version Latest
# ssh writes its errors to stderr; under PS 5.1 'Stop' would turn them into exceptions.
$ErrorActionPreference = 'Continue'

# Lab-only known_hosts (same file as `aegis.ps1 ssh`). Not NUL: Git for Windows'
# ssh.exe treats NUL as a file name and would write it into the repo.
$knownHosts = Join-Path $PSScriptRoot '../pki/out/known_hosts'

Write-Host "==> $Attempts login attempts as 'nosuchuser' on 127.0.0.1:$Port" -ForegroundColor Cyan
for ($i = 1; $i -le $Attempts; $i++) {
    $out = & ssh -p $Port `
        -o BatchMode=yes `
        -o ConnectTimeout=5 `
        -o StrictHostKeyChecking=accept-new `
        -o "UserKnownHostsFile=$knownHosts" `
        -o LogLevel=ERROR `
        nosuchuser@127.0.0.1 true 2>&1 | ForEach-Object { "$_" }
    Write-Host ("  attempt {0}: {1}" -f $i, (($out | Select-Object -Last 1) -as [string]))
}

# fail2ban polls the log about once a second.
Start-Sleep -Seconds 3

Write-Host '==> fail2ban status (jail sshd)' -ForegroundColor Cyan
& docker exec aegis-bastion fail2ban-client status sshd
$action = & docker exec aegis-bastion cat /var/lib/fail2ban/banaction
Write-Host ("banaction: {0}" -f $action)
if ("$action" -eq 'aegis-log') {
    Write-Host 'Fallback mode: the ban is recorded, not enforced:' -ForegroundColor Yellow
    & docker exec aegis-bastion cat /var/lib/fail2ban/banned.txt
}

Write-Host ''
Write-Host 'Note: the banned IP is the Docker host gateway, so YOUR ssh is now blocked' -ForegroundColor Yellow
Write-Host 'for 5 minutes too. That is the control working. Lift it with: .\aegis.ps1 unban' -ForegroundColor Yellow
