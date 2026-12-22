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
    [ValidateSet('help', 'certs', 'up', 'down', 'ps', 'logs', 'restart', 'status', 'reset', 'config')]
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

# Native tools (docker, openssl) write progress to stderr. Under PS 5.1 with
# 'Stop', a redirected run (CI, pipes) turns that into a fatal error, so these
# helpers relax the preference locally and judge success by exit code only.

function Invoke-Compose {
    param([string[]]$ComposeArgs)
    $ErrorActionPreference = 'Continue'
    & docker compose -f $ComposeFile @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        Fail ("docker compose {0} failed (exit {1})" -f ($ComposeArgs -join ' '), $LASTEXITCODE)
    }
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

# HTTPS is fixed at 8443 (port contract): the HTTP redirect targets 8443, so
# publishing HTTPS anywhere else would send clients to a closed port.
function Assert-HttpsPort {
    $port = Get-EnvValue 'EDGE_HTTPS_PORT' '8443'
    if ($port -ne '8443') {
        Fail "EDGE_HTTPS_PORT=$port is not supported. HTTPS is fixed at 8443 because the HTTP redirect points there. Remove EDGE_HTTPS_PORT from your env file."
    }
}

# The edge needs ca.crt, edge.crt and edge.key. If any is missing, gen-certs.sh
# reissues the leaf from an intact CA, or stops with recovery steps when the CA
# itself is incomplete (it never replaces a CA silently).
function Assert-Pki {
    $out = Join-Path $Root 'pki\out'
    $missing = @('ca.crt', 'edge.crt', 'edge.key') | Where-Object { -not (Test-Path -LiteralPath (Join-Path $out $_)) }
    if ($missing) {
        Write-Step ("PKI incomplete (missing: {0})" -f ($missing -join ', '))
        Invoke-Certs @()
    }
}

function Invoke-Certs {
    param([string[]]$CertArgs)
    $pkiDir = Join-Path $Root 'pki'
    $flags = ($CertArgs | Where-Object { $_ -eq '--force' }) -join ' '
    Write-Step 'Generating lab PKI in pki/out (alpine:3.20 + openssl)'
    $ErrorActionPreference = 'Continue'
    & docker run --rm -v "${pkiDir}:/pki" alpine:3.20 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh $flags"
    if ($LASTEXITCODE -ne 0) {
        Fail "certificate generation failed (exit $LASTEXITCODE)."
    }
}

function Show-Help {
    @'
Aegis - hardened web server edge (Windows entrypoint)

Usage: .\aegis.ps1 <command> [args]

Commands:
  certs     Generate the lab CA + edge TLS certificate in pki/out (add --force to rotate the leaf)
  up        Build and start the stack in the background
  down      Stop and remove containers and networks (volumes kept)
  ps        Show container status
  logs      Follow logs (optional service: edge | app)
  restart   Start/recreate containers without rebuilding images
  status    One-screen health summary
  config    Print the resolved compose configuration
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
    'config' {
        Assert-Docker
        Assert-Env
        Invoke-Compose @('config')
    }
    'certs' {
        Assert-Docker
        Invoke-Certs $Rest
    }
    'up' {
        Assert-Docker
        Assert-Env
        Assert-HttpsPort
        Assert-Pki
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
