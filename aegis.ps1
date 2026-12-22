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
    [ValidateSet('help', 'up', 'down', 'ps', 'logs', 'restart', 'status', 'reset', 'config', 'audit', 'audit:baseline')]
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

function Get-DotEnvValue {
    param([string]$Name)
    if (-not (Test-Path -LiteralPath $EnvFile)) {
        return $null
    }
    foreach ($line in Get-Content -LiteralPath $EnvFile) {
        if ($line -match ('^\s*' + [regex]::Escape($Name) + '\s*=\s*(.*?)\s*$')) {
            $value = $Matches[1]
            if (($value.StartsWith('"') -and $value.EndsWith('"')) -or ($value.StartsWith("'") -and $value.EndsWith("'"))) {
                $value = $value.Substring(1, $value.Length - 2)
            }
            return $value
        }
    }
    return $null
}

function Get-PythonCommand {
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python --version 1>$null 2>$null
        if ($LASTEXITCODE -eq 0) {
            return @{ Exe = 'python'; Prefix = @() }
        }
    }
    if (Get-Command py -ErrorAction SilentlyContinue) {
        & py -3 --version 1>$null 2>$null
        if ($LASTEXITCODE -eq 0) {
            return @{ Exe = 'py'; Prefix = @('-3') }
        }
    }
    Fail 'Python 3 not found in PATH. Install Python 3.12+ (stdlib only, no pip packages).'
}

function Invoke-Audit {
    param([string[]]$AuditArgs)
    $py = Get-PythonCommand
    $script = Join-Path $Root 'audit\aegis_audit.py'
    $saved = @{}
    $keys = @('API_TOKEN', 'EDGE_HTTP_PORT', 'EDGE_HTTPS_PORT', 'BASTION_SSH_PORT', 'RATE_LIMIT_BURST')
    foreach ($key in $keys) {
        $existing = [System.Environment]::GetEnvironmentVariable($key, 'Process')
        $saved[$key] = $existing
        if ([string]::IsNullOrEmpty($existing)) {
            $fromEnv = Get-DotEnvValue $key
            if (-not [string]::IsNullOrEmpty($fromEnv)) {
                [System.Environment]::SetEnvironmentVariable($key, $fromEnv, 'Process')
            }
        }
    }
    $exitCode = 2
    try {
        $allArgs = @($py.Prefix) + @($script) + @($AuditArgs)
        & $py.Exe @allArgs
        $exitCode = $LASTEXITCODE
    }
    finally {
        foreach ($key in $keys) {
            [System.Environment]::SetEnvironmentVariable($key, $saved[$key], 'Process')
        }
    }
    exit $exitCode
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
  config          Print the resolved compose configuration
  audit           Run compliance audit (writes reports/after.json and reports/after.md)
  audit:baseline  Placeholder for Phase 6 baseline audit orchestration
  reset           down -v: also remove named volumes (destructive)
  help            Show this help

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
    'audit' {
        Invoke-Audit $Rest
    }
    'audit:baseline' {
        Write-Host 'ERROR: audit:baseline stack orchestration is implemented in Phase 6 (compose.baseline.yaml).' -ForegroundColor Red
        exit 2
    }
    'up' {
        Assert-Docker
        Assert-Env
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
