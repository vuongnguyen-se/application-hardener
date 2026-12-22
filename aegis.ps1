<#
.SYNOPSIS
    Aegis - hardened web server edge lab. Primary entrypoint on Windows.

.DESCRIPTION
    Thin, explicit wrapper around `docker compose -f compose.yaml`.
    PowerShell 5.1 compatible (no ternary / null-coalescing operators).

.EXAMPLE
    .\aegis.ps1 up
    .\aegis.ps1 logs edge
    .\aegis.ps1 status
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'up', 'down', 'ps', 'logs', 'restart', 'status', 'reset', 'config', 'keys', 'ssh', 'brute', 'unban')]
    [string]$Command = 'help',

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Rest = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = $PSScriptRoot
$ComposeFile = Join-Path $Root 'compose.yaml'
$EnvFile = Join-Path $Root '.env'

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Fail {
    param([string]$Message)
    Write-Host "ERROR: $Message" -ForegroundColor Red
    exit 1
}

function Assert-Docker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Fail 'docker CLI not found in PATH.'
    }
    & docker info 1>$null 2>$null
    if ($LASTEXITCODE -ne 0) {
        Fail 'Docker daemon is not reachable. Start Docker Desktop and retry.'
    }
}

function Assert-Env {
    if (-not (Test-Path -LiteralPath $EnvFile)) {
        Fail '.env not found. Run: Copy-Item .env.example .env  then set API_TOKEN.'
    }
}

function Invoke-Compose {
    param([string[]]$ComposeArgs)
    & docker compose -f $ComposeFile @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        Fail ("docker compose {0} failed (exit {1})" -f ($ComposeArgs -join ' '), $LASTEXITCODE)
    }
}

function Invoke-Keys {
    $pkiDir = Join-Path $Root 'pki/out'
    $keyFile = Join-Path $pkiDir 'id_ed25519'
    $pubFile = $keyFile + '.pub'
    $authFile = Join-Path $pkiDir 'authorized_keys'

    if (-not (Get-Command ssh-keygen -ErrorAction SilentlyContinue)) {
        Fail 'ssh-keygen not found. Install the Windows OpenSSH Client (Settings > Optional features).'
    }
    if (-not (Test-Path -LiteralPath $pkiDir)) {
        New-Item -ItemType Directory -Path $pkiDir | Out-Null
    }

    if ((Test-Path -LiteralPath $keyFile) -and (Test-Path -LiteralPath $pubFile)) {
        Write-Step 'Lab SSH key already exists (kept, not regenerated)'
    }
    else {
        Write-Step 'Generating lab SSH key (ed25519, no passphrase) in pki/out'
        Remove-Item -LiteralPath $keyFile, $pubFile -Force -ErrorAction SilentlyContinue
        # PS 5.1 drops an empty native argument; '""' passes an empty passphrase.
        & ssh-keygen -q -t ed25519 -N '""' -C 'aegis-lab' -f $keyFile
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pubFile)) {
            Fail 'ssh-keygen failed.'
        }
    }

    # authorized_keys is rewritten from the .pub every run. LF endings, no BOM:
    # sshd inside the Linux container rejects CRLF-terminated key lines.
    $pub = (Get-Content -LiteralPath $pubFile -Raw).Trim()
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($authFile, $pub + "`n", $utf8NoBom)

    Write-Host 'Lab key only: never reuse it outside this lab or copy it to a server.' -ForegroundColor Yellow
    Write-Host ("private key     : {0}" -f $keyFile)
    Write-Host ("authorized_keys : {0}" -f $authFile)
}

function Get-EnvValue {
    param([string]$Name, [string]$Default)
    if (Test-Path -LiteralPath $EnvFile) {
        foreach ($line in Get-Content -LiteralPath $EnvFile) {
            if ($line -match ('^\s*' + [regex]::Escape($Name) + '\s*=\s*(.+?)\s*$')) {
                return $Matches[1]
            }
        }
    }
    return $Default
}

function Assert-Bastion {
    $state = & docker inspect -f '{{.State.Running}}' aegis-bastion 2>$null
    if ($LASTEXITCODE -ne 0 -or "$state" -ne 'true') {
        Fail 'aegis-bastion is not running. Run: .\aegis.ps1 up'
    }
}

function Invoke-Ssh {
    param([string[]]$RemoteCommand)
    $keyFile = Join-Path $Root 'pki/out/id_ed25519'
    if (-not (Test-Path -LiteralPath $keyFile)) {
        Fail 'Lab SSH key missing. Run: .\aegis.ps1 keys'
    }
    $port = Get-EnvValue 'BASTION_SSH_PORT' '2222'
    # A lab-only known_hosts, so the user's ~/.ssh/known_hosts is never touched.
    $knownHosts = Join-Path $Root 'pki/out/known_hosts'
    $sshArgs = @('-i', $keyFile, '-p', $port,
        '-o', 'IdentitiesOnly=yes',
        '-o', 'StrictHostKeyChecking=accept-new',
        '-o', "UserKnownHostsFile=$knownHosts",
        'ops@127.0.0.1') + $RemoteCommand
    & ssh @sshArgs
    exit $LASTEXITCODE
}

function Show-BastionStatus {
    $running = & docker inspect -f '{{.State.Running}}' aegis-bastion 2>$null
    if ($LASTEXITCODE -ne 0 -or "$running" -ne 'true') {
        return
    }
    $action = & docker exec aegis-bastion cat /var/lib/fail2ban/banaction 2>$null
    $banned = & docker exec aegis-bastion fail2ban-client status sshd 2>$null |
        Select-String 'Currently banned' | ForEach-Object { ($_ -split ':')[1].Trim() }
    Write-Step 'Bastion'
    Write-Host ("fail2ban banaction : {0}" -f $action)
    Write-Host ("currently banned   : {0}" -f $banned)
}

function Show-Help {
    @'
Aegis - hardened web server edge (Windows entrypoint)

Usage: .\aegis.ps1 <command> [args]

Commands:
  up        Build and start the stack in the background
  down      Stop and remove containers and networks (volumes kept)
  ps        Show container status
  logs      Follow logs (optional service: edge | app)
  restart   Start/recreate containers without rebuilding images
  status    One-screen health summary
  config    Print the resolved compose configuration
  keys      Generate the lab SSH keypair + authorized_keys in pki/out (kept if present)
  ssh       Open a shell on the bastion as ops (or run: ssh <command>)
  brute     Brute-force demo: 5 bad logins, then show the fail2ban ban
  unban     Lift bans: unban <ip> | unban (all)
  reset     down -v: also remove named volumes (destructive)
  help      Show this help

On Linux/WSL use `make <command>` instead.
First run:  Copy-Item .env.example .env  (then fill API_TOKEN)
'@ | Write-Host
}

switch ($Command) {
    'help' {
        Show-Help
    }
    'keys' {
        Invoke-Keys
    }
    'ssh' {
        Invoke-Ssh $Rest
    }
    'brute' {
        Assert-Docker
        Assert-Bastion
        & (Join-Path $Root 'scripts/brute-demo.ps1') -Port (Get-EnvValue 'BASTION_SSH_PORT' '2222')
    }
    'unban' {
        Assert-Docker
        Assert-Bastion
        if ($Rest.Count -gt 0) {
            & docker exec aegis-bastion fail2ban-client set sshd unbanip $Rest[0]
        }
        else {
            & docker exec aegis-bastion fail2ban-client unban --all
        }
        if ($LASTEXITCODE -ne 0) {
            Fail 'unban failed.'
        }
        Show-BastionStatus
    }
    'config' {
        Assert-Docker
        Assert-Env
        Invoke-Compose @('config')
    }
    'up' {
        Assert-Docker
        Assert-Env
        # Without authorized_keys, Docker would bind-mount an empty directory
        # in its place and the bastion would refuse to start.
        if (-not (Test-Path -LiteralPath (Join-Path $Root 'pki/out/authorized_keys'))) {
            Invoke-Keys
        }
        Write-Step 'Starting Aegis (build + detach)'
        Invoke-Compose @('up', '-d', '--build')
        Invoke-Compose @('ps')
    }
    'down' {
        Assert-Docker
        Assert-Env
        Invoke-Compose @('down')
    }
    'ps' {
        Assert-Docker
        Assert-Env
        Invoke-Compose @('ps')
    }
    'logs' {
        Assert-Docker
        Assert-Env
        $logArgs = @('logs', '-f', '--tail=100')
        if ($Rest.Count -gt 0) {
            $logArgs += $Rest
        }
        Invoke-Compose $logArgs
    }
    'restart' {
        Assert-Docker
        Assert-Env
        Invoke-Compose @('up', '-d')
        Invoke-Compose @('ps')
    }
    'status' {
        Assert-Docker
        Write-Step 'Aegis containers'
        & docker ps -a --filter 'name=aegis-' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
        if ($LASTEXITCODE -ne 0) {
            Fail 'docker ps failed.'
        }
        Show-BastionStatus
    }
    'reset' {
        Assert-Docker
        Assert-Env
        Write-Host 'WARNING: reset removes containers, networks and named volumes.' -ForegroundColor Yellow
        Invoke-Compose @('down', '-v', '--remove-orphans')
    }
}

exit 0
