<#
.SYNOPSIS
    Control-flow tests for the aegis.ps1 tunnel commands on Windows PowerShell 5.1.

.DESCRIPTION
    Runs a copy of aegis.ps1 in a child powershell.exe (always 5.1) against a fake
    docker CLI placed first on PATH, with its output redirected as in CI. Covers the
    first start of each tunnel mode, when the other tunnel's container does not exist
    yet, switching between the modes, a real Docker failure while removing the other
    tunnel, and a stack that is not running. Needs no Docker.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test-aegis-tunnel.ps1
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repo = Split-Path -Parent $PSScriptRoot
$Work = Join-Path ([IO.Path]::GetTempPath()) ('aegis-tunnel-test-' + [guid]::NewGuid().ToString('N'))
$Bin = Join-Path $Work 'bin'
$Stack = Join-Path $Work 'stack'
$State = Join-Path $Work 'state'
New-Item -ItemType Directory -Force -Path $Bin, $Stack, $State | Out-Null

# aegis.ps1 resolves its files next to itself, so a copy runs against an empty stack
# folder. Assert-Env only checks that the dotenv file exists.
Copy-Item -LiteralPath (Join-Path $Repo 'aegis.ps1') -Destination $Stack
Set-Content -LiteralPath (Join-Path $Stack '.env') -Value 'API_TOKEN=test-only' -Encoding ascii

# The fake docker: a .cmd shim so aegis.ps1 runs a real native process, as it would
# with docker.exe. One file per container in $State stands for "it exists".
Set-Content -LiteralPath (Join-Path $Bin 'docker.cmd') -Encoding ascii -Value @'
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0fake-docker.ps1" %*
exit /b %ERRORLEVEL%
'@
Set-Content -LiteralPath (Join-Path $Bin 'fake-docker.ps1') -Encoding ascii -Value @'
$state = $env:AEGIS_FAKE_STATE
Add-Content -LiteralPath (Join-Path $state 'calls.log') -Value ($args -join ' ')
switch ($args[0]) {
    'info' { exit 0 }
    'inspect' {
        if ($env:AEGIS_FAKE_EDGE -eq 'down') {
            [Console]::Error.WriteLine('Error: No such object: aegis-edge')
            exit 1
        }
        'healthy'
        exit 0
    }
    'rm' {
        $name = $args[$args.Count - 1]
        if ($env:AEGIS_FAKE_RM -eq 'fail') {
            [Console]::Error.WriteLine('permission denied while trying to connect to the Docker daemon socket')
            exit 1
        }
        $file = Join-Path $state $name
        if (Test-Path -LiteralPath $file) {
            Remove-Item -LiteralPath $file
            $name
            exit 0
        }
        [Console]::Error.WriteLine("Error response from daemon: No such container: $name")
        exit 1
    }
    'compose' {
        if ($args -contains 'up') {
            $name = 'aegis-' + $args[$args.Count - 1]
            New-Item -ItemType File -Force -Path (Join-Path $state $name) | Out-Null
            [Console]::Error.WriteLine(" Container $name  Started")
        }
        exit 0
    }
    'logs' {
        [Console]::Error.WriteLine('INF |  https://fake-tunnel-address.trycloudflare.com  |')
        exit 0
    }
}
exit 0
'@

$script:Failures = 0

function Assert-That {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        Write-Host "ok    $Message"
    } else {
        Write-Host "FAIL  $Message" -ForegroundColor Red
        $script:Failures++
    }
}

function Reset-Fake {
    Get-ChildItem -LiteralPath $State | Remove-Item -Force
    $env:AEGIS_FAKE_RM = ''
    $env:AEGIS_FAKE_EDGE = ''
}

function Test-Container {
    param([string]$Name)
    return (Test-Path -LiteralPath (Join-Path $State $Name))
}

function Get-Calls {
    $log = Join-Path $State 'calls.log'
    if (Test-Path -LiteralPath $log) { return (Get-Content -LiteralPath $log) -join "`n" }
    return ''
}

# Output is piped, so the child's streams are redirected exactly as in CI.
function Invoke-Aegis {
    param([string]$Command)
    $ErrorActionPreference = 'Continue'
    $output = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Stack 'aegis.ps1') $Command 2>&1 | Out-String
    $result = @{ Code = $LASTEXITCODE; Output = $output }
    Write-Host "--- aegis.ps1 $Command (exit $($result.Code))"
    return $result
}

$savedPath = $env:PATH
$env:PATH = "$Bin;$savedPath"
$env:AEGIS_FAKE_STATE = $State
$env:CF_TUNNEL_TOKEN = 'test-only-not-a-token'

try {
    Write-Host '# First quick tunnel on a clean stack'
    Reset-Fake
    $r = Invoke-Aegis 'tunnel-quick'
    Assert-That ($r.Code -eq 0) 'tunnel-quick exits 0 when the named tunnel container does not exist'
    Assert-That ((Get-Calls) -match 'up -d --no-deps tunnel-quick') 'Compose starts tunnel-quick'
    Assert-That ($r.Output -match 'fake-tunnel-address\.trycloudflare\.com') 'the public address is printed'

    Write-Host '# Switch from the quick tunnel to the named tunnel'
    $r = Invoke-Aegis 'tunnel-up'
    Assert-That ($r.Code -eq 0) 'tunnel-up exits 0 while the quick tunnel runs'
    Assert-That (-not (Test-Container 'aegis-tunnel-quick')) 'the quick tunnel container is removed'
    Assert-That (Test-Container 'aegis-tunnel') 'the named tunnel container is started'

    Write-Host '# Switch back to the quick tunnel'
    $r = Invoke-Aegis 'tunnel-quick'
    Assert-That ($r.Code -eq 0) 'tunnel-quick exits 0 while the named tunnel runs'
    Assert-That (-not (Test-Container 'aegis-tunnel')) 'the named tunnel container is removed'
    Assert-That (Test-Container 'aegis-tunnel-quick') 'the quick tunnel container is started'

    Write-Host '# First named tunnel on a clean stack'
    Reset-Fake
    $r = Invoke-Aegis 'tunnel-up'
    Assert-That ($r.Code -eq 0) 'tunnel-up exits 0 when the quick tunnel container does not exist'
    Assert-That ((Get-Calls) -match 'up -d --no-deps tunnel(\s|$)') 'Compose starts the named tunnel'

    foreach ($cmd in @('tunnel-quick', 'tunnel-up')) {
        Write-Host "# A real Docker failure while $cmd removes the other tunnel"
        Reset-Fake
        $env:AEGIS_FAKE_RM = 'fail'
        $r = Invoke-Aegis $cmd
        Assert-That ($r.Code -ne 0) "$cmd fails"
        Assert-That ((Get-Calls) -notmatch ' up ') "$cmd does not start a tunnel"
        Assert-That ($r.Output -match 'permission denied') "$cmd shows the Docker error"

        Write-Host "# $cmd when the stack is not running"
        Reset-Fake
        $env:AEGIS_FAKE_EDGE = 'down'
        $r = Invoke-Aegis $cmd
        Assert-That ($r.Code -eq 1) "$cmd exits 1"
        Assert-That ($r.Output -match 'The stack is not running') "$cmd says to start the stack first"
    }
} finally {
    $env:PATH = $savedPath
    Remove-Item -LiteralPath $Work -Recurse -Force -ErrorAction SilentlyContinue
}

if ($script:Failures -gt 0) {
    Write-Host "$($script:Failures) check(s) failed" -ForegroundColor Red
    exit 1
}
Write-Host 'All tunnel command checks passed'
# Explicit: the last child run exits 1 on purpose, and CI reads $LASTEXITCODE.
exit 0
