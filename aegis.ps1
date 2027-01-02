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
    [ValidateSet('help', 'certs', 'up', 'up-release', 'down', 'ps', 'logs', 'restart', 'status', 'reset', 'config', 'keys', 'ssh', 'brute', 'unban', 'audit', 'audit:baseline', 'baseline', 'evidence', 'traffic', 'obs-up', 'obs-down', 'obs-status', 'tunnel-quick', 'tunnel-up', 'tunnel-down', 'tunnel-status')]
    [string]$Command = 'help',

    [Parameter(Position = 1, ValueFromRemainingArguments = $true)]
    [string[]]$Rest = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root = $PSScriptRoot
$ComposeFile = Join-Path $Root 'compose.yaml'
$EnvFile = Join-Path $Root '.env'
$ObsFile = Join-Path $Root 'compose.observability.yaml'
$TunnelFile = Join-Path $Root 'compose.tunnel.yaml'
$ReleaseFile = Join-Path $Root 'compose.release.yaml'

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

# The log viewer is its own Compose project (aegis-obs).
function Invoke-ObsCompose {
    param([string[]]$ComposeArgs)
    $ErrorActionPreference = 'Continue'
    & docker compose -f $ObsFile @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        Fail ("docker compose (obs) {0} failed (exit {1})" -f ($ComposeArgs -join ' '), $LASTEXITCODE)
    }
}

# The published images (compose.release.yaml) are layered on compose.yaml (same project).
function Invoke-ReleaseCompose {
    param([string[]]$ComposeArgs)
    $ErrorActionPreference = 'Continue'
    & docker compose -f $ComposeFile -f $ReleaseFile @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        Fail ("docker compose (release) {0} failed (exit {1})" -f ($ComposeArgs -join ' '), $LASTEXITCODE)
    }
}

# The optional Cloudflare Tunnel is layered on compose.yaml (same project).
function Invoke-TunnelCompose {
    param([string[]]$ComposeArgs)
    $ErrorActionPreference = 'Continue'
    & docker compose -f $ComposeFile -f $TunnelFile --profile tunnel --profile tunnel-quick @ComposeArgs
    if ($LASTEXITCODE -ne 0) {
        Fail ("docker compose (tunnel) {0} failed (exit {1})" -f ($ComposeArgs -join ' '), $LASTEXITCODE)
    }
}

# The tunnel joins a running stack and never recreates it (that would restart the app
# and drop its in-memory items), so it starts with --no-deps after this check.
function Assert-EdgeRunning {
    $ErrorActionPreference = 'Continue'
    $health = & docker inspect -f '{{.State.Health.Status}}' aegis-edge 2>$null
    if ($LASTEXITCODE -ne 0 -or "$health" -ne 'healthy') {
        Fail 'The stack is not running: .\aegis.ps1 up first.'
    }
}

# Only one tunnel runs at a time, so each start first removes the other one. On a
# clean stack it does not exist yet: that is a no-op, any other Docker error stops.
function Remove-TunnelContainer {
    param([string]$Name)
    $ErrorActionPreference = 'Continue'
    $output = & docker rm -f $Name 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0 -and $output -notmatch 'No such container') {
        Fail ("docker rm -f {0} failed (exit {1}): {2}" -f $Name, $LASTEXITCODE, $output.Trim())
    }
}

function Get-QuickTunnelUrl {
    $ErrorActionPreference = 'Continue'
    $logs = & docker logs aegis-tunnel-quick 2>&1 | Out-String
    $found = [regex]::Matches($logs, 'https://[a-z0-9-]+\.trycloudflare\.com')
    if ($found.Count -gt 0) { return $found[$found.Count - 1].Value }
    return ''
}

# Grafana is the only obs image with a shell and wget, so it checks Loki and
# Alloy over obs-net (neither is published for this).
function Show-ObsStatus {
    $running = & docker inspect -f '{{.State.Running}}' aegis-grafana 2>$null
    if ($LASTEXITCODE -ne 0 -or "$running" -ne 'true') {
        Write-Host 'aegis-grafana is not running: readiness checks skipped. Run: .\aegis.ps1 obs-up' -ForegroundColor Yellow
        return
    }
    $ErrorActionPreference = 'Continue'
    $checks = @(
        @('loki   ', 'http://loki:3100/ready'),
        @('alloy  ', 'http://alloy:12345/-/ready'),
        @('grafana', 'http://127.0.0.1:3000/api/health')
    )
    Write-Step 'Readiness'
    foreach ($check in $checks) {
        & docker exec aegis-grafana wget -q -T 5 -O /dev/null $check[1] 2>$null
        if ($LASTEXITCODE -eq 0) { $state = 'ready' } else { $state = 'NOT READY' }
        Write-Host ("{0} : {1}" -f $check[0], $state)
    }
    Write-Host ("Grafana: http://127.0.0.1:{0}  (user admin, password GRAFANA_ADMIN_PASSWORD)" -f (Get-EnvValue 'GRAFANA_PORT' '3002'))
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
    # Docker creates a directory at a missing bind-mount source; never write into it.
    if (Test-Path -LiteralPath $authFile -PathType Container) {
        Fail "pki/out/authorized_keys is a directory (Docker creates one when the file is missing at start). Remove it, then rerun: Remove-Item -Recurse pki\out\authorized_keys"
    }

    # The private key is the lab identity: it is never deleted or replaced here.
    $hasKey = Test-Path -LiteralPath $keyFile -PathType Leaf
    $hasPub = Test-Path -LiteralPath $pubFile -PathType Leaf
    $ErrorActionPreference = 'Continue'
    if (-not $hasKey -and -not $hasPub) {
        Write-Step 'Generating lab SSH key (ed25519, no passphrase) in pki/out'
        # PS 5.1 drops an empty native argument; '""' passes an empty passphrase.
        & ssh-keygen -q -t ed25519 -N '""' -C 'aegis-lab' -f $keyFile
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $pubFile)) {
            Fail 'ssh-keygen failed.'
        }
    }
    elseif ($hasKey -and -not $hasPub) {
        Write-Step 'Public key missing: recovering it from the existing private key'
        $derived = @(& ssh-keygen -y -f $keyFile)
        if ($LASTEXITCODE -ne 0 -or $derived.Count -eq 0) {
            Fail 'Could not derive the public key from pki/out/id_ed25519 (unreadable or not an SSH key). Nothing was changed.'
        }
        # Recent OpenSSH prints the key's own comment; add one only if it is absent.
        $line = "$($derived[0])".Trim()
        if (($line -split ' ').Count -lt 3) { $line += ' aegis-lab' }
        [System.IO.File]::WriteAllText($pubFile, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
    }
    elseif (-not $hasKey -and $hasPub) {
        Fail 'pki/out/id_ed25519.pub exists but the private key is missing, so nobody can log in with it. Restore id_ed25519 from backup, or delete id_ed25519.pub to create a new lab key.'
    }

    # Validate before touching authorized_keys: one ed25519 key that belongs to the private key.
    $pub = (Get-Content -LiteralPath $pubFile -Raw).Trim()
    # Key material is case-sensitive: -c* operators throughout (PowerShell's
    # default -match/-ne ignore case, so a case-only typo would pass).
    if ($pub -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( \S.*)?$') {
        Fail 'pki/out/id_ed25519.pub is not a single ssh-ed25519 public key. Nothing was changed.'
    }
    # Capture all output first: Select-Object -First in the pipeline would stop
    # ssh-keygen early and leave a non-zero exit code under PS 5.1.
    $derivedOut = @(& ssh-keygen -y -f $keyFile)
    $derivedExit = $LASTEXITCODE
    $derivedKey = $null
    if ($derivedOut.Count -gt 0) { $derivedKey = ("$($derivedOut[0])".Trim() -split ' ')[1] }
    if ($derivedExit -ne 0 -or $derivedKey -cne ($pub -split ' ')[1]) {
        Fail 'pki/out/id_ed25519.pub does not match pki/out/id_ed25519. Nothing was changed.'
    }

    # LF endings, no BOM: sshd inside the Linux container rejects CRLF key lines.
    # Written via a temp file, and only when the content changes.
    $content = $pub + "`n"
    $current = $null
    if (Test-Path -LiteralPath $authFile -PathType Leaf) {
        $current = [System.IO.File]::ReadAllText($authFile)
    }
    if ($current -cne $content) {
        $tmp = $authFile + '.tmp'
        [System.IO.File]::WriteAllText($tmp, $content, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmp -Destination $authFile -Force
        Write-Step 'authorized_keys written from id_ed25519.pub'
    }
    else {
        Write-Step 'Lab SSH key and authorized_keys already valid (kept)'
    }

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
    # ssh prints warnings on stderr; under 'Stop' PS 5.1 aborts on them when redirected.
    $ErrorActionPreference = 'Continue'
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

# HTTPS is fixed at 8443 (port contract): the HTTP redirect targets 8443, so
# publishing HTTPS anywhere else would send clients to a closed port.
function Assert-HttpsPort {
    $port = Get-EnvValue 'EDGE_HTTPS_PORT' '8443'
    if ($port -ne '8443') {
        Fail "EDGE_HTTPS_PORT=$port is not supported. HTTPS is fixed at 8443 because the HTTP redirect points there. Remove EDGE_HTTPS_PORT from your env file."
    }
}

# The edge needs ca.crt, edge/edge.crt and edge/edge.key. If any is missing, gen-certs.sh
# reissues the leaf from an intact CA, or stops with recovery steps when the CA
# itself is incomplete (it never replaces a CA silently).
function Assert-Pki {
    $out = Join-Path $Root 'pki\out'
    $missing = @('ca.crt', 'edge\edge.crt', 'edge\edge.key') | Where-Object { -not (Test-Path -LiteralPath (Join-Path $out $_)) }
    if ($missing) {
        Write-Step ("PKI incomplete (missing: {0})" -f ($missing -join ', '))
        Invoke-Certs @()
    }
}

function Invoke-Certs {
    param([string[]]$CertArgs)
    $pkiDir = Join-Path $Root 'pki'
    $flags = ($CertArgs | Where-Object { $_ -eq '--force' }) -join ' '
    Write-Step 'Generating lab PKI in pki/out (alpine:3.24 + openssl)'
    $ErrorActionPreference = 'Continue'
    & docker run --rm -v "${pkiDir}:/pki" alpine:3.24 sh -c "apk add --no-cache openssl >/dev/null && sh /pki/gen-certs.sh $flags"
    if ($LASTEXITCODE -ne 0) {
        Fail "certificate generation failed (exit $LASTEXITCODE)."
    }
}

# Shared by up and restart (mirrors `make prepare`): HTTPS port contract, then
# PKI, then SSH key files. Invoke-Keys is a no-op when the files are valid;
# without authorized_keys, Docker would bind-mount a directory in its place.
function Invoke-Prerequisites {
    Assert-HttpsPort
    Assert-Pki
    Invoke-Keys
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

function Invoke-EvidenceRunner {
    param([string[]]$RunnerArgs)
    $py = Get-PythonCommand
    $script = Join-Path $Root 'audit\evidence_runner.py'
    $allArgs = @($py.Prefix) + @($script) + @($RunnerArgs)
    & $py.Exe @allArgs
    exit $LASTEXITCODE
}

function Invoke-PythonScript {
    param([string]$Name, [string[]]$ScriptArgs)
    $py = Get-PythonCommand
    $allArgs = @($py.Prefix) + @((Join-Path $Root "audit\$Name")) + @($ScriptArgs)
    & $py.Exe @allArgs
    exit $LASTEXITCODE
}

# Certificate days left and last audit verdict. Best effort: status still
# prints the containers and bastion when Python is missing.
function Show-EdgeStatus {
    $py = $null
    if (Get-Command python -ErrorAction SilentlyContinue) {
        & python --version 1>$null 2>$null
        if ($LASTEXITCODE -eq 0) { $py = @{ Exe = 'python'; Prefix = @() } }
    }
    if ($null -eq $py -and (Get-Command py -ErrorAction SilentlyContinue)) {
        & py -3 --version 1>$null 2>$null
        if ($LASTEXITCODE -eq 0) { $py = @{ Exe = 'py'; Prefix = @('-3') } }
    }
    Write-Step 'Edge and audit'
    if ($null -eq $py) {
        Write-Host 'Python 3 not found: certificate and audit lines skipped.' -ForegroundColor Yellow
        return
    }
    $allArgs = @($py.Prefix) + @((Join-Path $Root 'audit\status_info.py'))
    & $py.Exe @allArgs
}

function Show-Help {
    @'
Aegis - hardened web server edge (Windows entrypoint)

Usage: .\aegis.ps1 <command> [args]

Commands:
  certs     Generate the lab CA + edge TLS certificate in pki/out (add --force to rotate the leaf)
  up        Build and start the stack in the background
  up-release  Start the stack from the published, signed images (set AEGIS_VERSION, default latest)
  down      Stop and remove containers and networks (volumes kept)
  ps        Show container status
  logs      Follow logs (optional service: edge | app | bastion)
  restart   Start/recreate containers without rebuilding images
  status    One-screen summary: container health, certificate days left, fail2ban, last audit
  traffic   Summarize the edge access log into reports/traffic.md (add --since 2h, --file <log>)
  obs-up      Start the opt-in log viewer: Loki, Alloy, Grafana on 127.0.0.1:3002 (needs GRAFANA_ADMIN_PASSWORD)
  obs-down    Stop and remove the log viewer containers (log data kept)
  obs-status  Log viewer containers and readiness
  tunnel-quick   Public *.trycloudflare.com address via a quick tunnel (testing only; changes each start)
  tunnel-up      Named Cloudflare Tunnel on your own domain (needs CF_TUNNEL_TOKEN, see docs/TUNNEL.md)
  tunnel-down    Stop the tunnel; the stack keeps running on 127.0.0.1
  tunnel-status  Tunnel container and, for a quick tunnel, its address
  config    Print the resolved compose configuration
  keys      Generate or check the lab SSH keypair + authorized_keys in pki/out (kept if valid)
  ssh       Open a shell on the bastion as ops (or run: ssh <command>)
  brute     Brute-force demo: 5 bad logins, then show the fail2ban ban
  unban     Lift bans: unban <ip> | unban (all)
  audit           Run compliance audit (writes reports/after.json and reports/after.md)
  baseline        Run isolated insecure baseline lab and capture reports/before.{json,md}
  audit:baseline  Alias for baseline
  evidence        Run baseline, clean teardown, hardened audit, and generate reports/score.md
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
    'audit' {
        Invoke-Audit $Rest
    }
    'baseline' {
        Invoke-EvidenceRunner (@('baseline') + $Rest)
    }
    'audit:baseline' {
        Invoke-EvidenceRunner (@('baseline') + $Rest)
    }
    'evidence' {
        Invoke-EvidenceRunner (@('evidence') + $Rest)
    }
    'certs' {
        Assert-Docker
        Invoke-Certs $Rest
    }
    'up' {
        Assert-Docker
        Assert-Env
        Invoke-Prerequisites
        Write-Step 'Starting Aegis (build + detach)'
        Invoke-Compose @('up', '-d', '--build')
        Invoke-Compose @('ps')
    }
    'up-release' {
        Assert-Docker
        Assert-Env
        Invoke-Prerequisites
        Write-Step 'Starting Aegis from the published images (pull, no build)'
        Invoke-ReleaseCompose @('pull', 'edge', 'app', 'bastion')
        Invoke-ReleaseCompose @('up', '-d', '--no-build')
        Invoke-ReleaseCompose @('ps')
    }
    'down' {
        Assert-Docker
        Assert-Env
        Invoke-Compose @('down', '--remove-orphans')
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
        Invoke-Prerequisites
        # No --build: restart reuses the existing images.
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
        Show-EdgeStatus
        Show-BastionStatus
    }
    'traffic' {
        Invoke-PythonScript 'logwatch.py' $Rest
    }
    'obs-up' {
        Assert-Docker
        Assert-Env
        Write-Step 'Starting the log viewer (Loki, Alloy, Grafana)'
        Invoke-ObsCompose @('up', '-d')
        Invoke-ObsCompose @('ps')
        Write-Host ("Grafana: http://127.0.0.1:{0}  (dashboard: Aegis > Aegis edge)" -f (Get-EnvValue 'GRAFANA_PORT' '3002'))
    }
    'obs-down' {
        Assert-Docker
        Assert-Env
        Invoke-ObsCompose @('down')
    }
    'obs-status' {
        Assert-Docker
        Assert-Env
        Invoke-ObsCompose @('ps')
        Show-ObsStatus
    }
    'tunnel-quick' {
        Assert-Docker
        Assert-Env
        Assert-EdgeRunning
        Remove-TunnelContainer 'aegis-tunnel'
        Write-Step 'Starting a quick tunnel (testing only)'
        Invoke-TunnelCompose @('up', '-d', '--no-deps', 'tunnel-quick')
        $url = ''
        for ($i = 0; $i -lt 30 -and -not $url; $i++) {
            Start-Sleep -Seconds 2
            $url = Get-QuickTunnelUrl
        }
        if (-not $url) { Fail 'No tunnel address yet. Run: .\aegis.ps1 tunnel-status' }
        Write-Host "Public address: $url"
    }
    'tunnel-up' {
        Assert-Docker
        Assert-Env
        if (-not $env:CF_TUNNEL_TOKEN -and -not (Get-EnvValue 'CF_TUNNEL_TOKEN' '')) {
            Fail 'CF_TUNNEL_TOKEN is not set: create a tunnel in Cloudflare Zero Trust and put its token in .env (docs/TUNNEL.md).'
        }
        Assert-EdgeRunning
        Remove-TunnelContainer 'aegis-tunnel-quick'
        Write-Step 'Starting the named tunnel'
        Invoke-TunnelCompose @('up', '-d', '--no-deps', 'tunnel')
        Invoke-TunnelCompose @('ps', 'tunnel')
    }
    'tunnel-down' {
        Assert-Docker
        Assert-Env
        Invoke-TunnelCompose @('rm', '-sf', 'tunnel', 'tunnel-quick')
    }
    'tunnel-status' {
        Assert-Docker
        & docker ps -a --filter 'name=aegis-tunnel' --format 'table {{.Names}}\t{{.Status}}'
        $url = Get-QuickTunnelUrl
        if ($url) { Write-Host "Quick tunnel address: $url" }
    }
    'reset' {
        Assert-Docker
        Assert-Env
        Write-Host 'WARNING: reset removes containers, networks and named volumes.' -ForegroundColor Yellow
        Invoke-Compose @('down', '-v', '--remove-orphans')
    }
}

exit 0
