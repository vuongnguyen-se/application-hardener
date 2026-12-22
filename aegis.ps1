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
    [ValidateSet('help', 'up', 'down', 'ps', 'logs', 'restart', 'status', 'reset', 'config', 'keys')]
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
    }
    'reset' {
        Assert-Docker
        Assert-Env
        Write-Host 'WARNING: reset removes containers, networks and named volumes.' -ForegroundColor Yellow
        Invoke-Compose @('down', '-v', '--remove-orphans')
    }
}

exit 0
