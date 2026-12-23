# Regression checks for `aegis.ps1 keys` (Windows mirror of pki/test-ensure-keys.sh).
# Each case runs a copy of aegis.ps1 in a temp folder, so the real pki\out is never
# touched. Needs the Windows OpenSSH client (ssh-keygen). Run from the repo root:
#   powershell -ExecutionPolicy Bypass -File pki\test-keys.ps1
$ErrorActionPreference = 'Continue'
$script:Pass = 0; $script:Fail = 0
$repo = Split-Path -Parent $PSScriptRoot

function Test-Case([string]$Name, [bool]$Ok) {
    if ($Ok) { $script:Pass++; "PASS  $Name" } else { $script:Fail++; "FAIL  $Name" }
}
function New-Lab {
    $script:Lab = Join-Path ([IO.Path]::GetTempPath()) ('aegis-keys-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $script:Lab | Out-Null
    Copy-Item (Join-Path $repo 'aegis.ps1') $script:Lab
    $script:Out = Join-Path $script:Lab 'pki\out'
    $script:Key = Join-Path $script:Out 'id_ed25519'
    $script:Pub = "$script:Key.pub"
    $script:Auth = Join-Path $script:Out 'authorized_keys'
}
function Invoke-LabKeys {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $script:Lab 'aegis.ps1') keys *>&1 | Out-Null
    $LASTEXITCODE
}
function Get-Hash([string]$Path) {
    if (Test-Path -LiteralPath $Path -PathType Leaf) { (Get-FileHash -LiteralPath $Path).Hash } else { '-' }
}
function Test-ValidAuth {
    (Test-Path -LiteralPath $script:Auth -PathType Leaf) -and
    ([IO.File]::ReadAllText($script:Auth) -ceq ([IO.File]::ReadAllText($script:Pub).Trim() + "`n"))
}
function Set-Utf8NoBom([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding($false)))
}
# Toggle the case of the last letter in the key field (field 2) of a public key line.
function Switch-KeyCase([string]$Line) {
    $f = $Line.Trim() -split ' '
    $c = $f[1].ToCharArray()
    for ($i = $c.Length - 1; $i -ge 0; $i--) {
        if ([char]::IsLower($c[$i])) { $c[$i] = [char]::ToUpper($c[$i]); break }
        if ([char]::IsUpper($c[$i])) { $c[$i] = [char]::ToLower($c[$i]); break }
    }
    $f[1] = -join $c
    ($f -join ' ') + "`n"
}

if (-not (Get-Command ssh-keygen -ErrorAction SilentlyContinue)) {
    'SKIP  ssh-keygen not found (install the Windows OpenSSH Client)'; exit 0
}

# 1. Fresh: key pair and authorized_keys created; rerun rewrites nothing.
New-Lab
Test-Case 'fresh: succeeds' ((Invoke-LabKeys) -eq 0)
Test-Case 'fresh: authorized_keys matches the public key' (Test-ValidAuth)
$k = Get-Hash $Key; $t = (Get-Item $Auth).LastWriteTimeUtc
Invoke-LabKeys | Out-Null
Test-Case 'fresh: rerun keeps key and does not rewrite authorized_keys' (($k -eq (Get-Hash $Key)) -and ($t -eq (Get-Item $Auth).LastWriteTimeUtc))

# 2. Public half missing: recovered, private key and authorized_keys unchanged.
$k = Get-Hash $Key; $a = Get-Hash $Auth; Remove-Item $Pub
Test-Case 'pub missing: succeeds' ((Invoke-LabKeys) -eq 0)
Test-Case 'pub missing: private key unchanged, pub recovered, authorized_keys unchanged' (($k -eq (Get-Hash $Key)) -and (Test-Path $Pub) -and ($a -eq (Get-Hash $Auth)))

# 3. Public half missing and a one-byte authorized_keys: repaired.
Remove-Item $Pub; Set-Utf8NoBom $Auth "`n"
Test-Case 'pub missing + 1-byte authorized_keys: repaired' (((Invoke-LabKeys) -eq 0) -and (Test-ValidAuth))

# 4. Private key missing: refused, nothing changed, no new key.
$p = Get-Hash $Pub; $a = Get-Hash $Auth; Remove-Item $Key
Test-Case 'private key missing: refused, nothing changed' (((Invoke-LabKeys) -ne 0) -and ($p -eq (Get-Hash $Pub)) -and ($a -eq (Get-Hash $Auth)) -and -not (Test-Path $Key))

# 5. Corrupt public key: refused, authorized_keys unchanged.
New-Lab; Invoke-LabKeys | Out-Null; $a = Get-Hash $Auth; $good = [IO.File]::ReadAllText($Pub)
Set-Utf8NoBom $Pub "not a key`n"
Test-Case 'corrupt pub: refused, authorized_keys unchanged' (((Invoke-LabKeys) -ne 0) -and ($a -eq (Get-Hash $Auth)))

# 6. Case-only differences (key material is case-sensitive).
Set-Utf8NoBom $Pub (Switch-KeyCase $good)
Test-Case 'case-only pub mismatch: refused, authorized_keys unchanged' (((Invoke-LabKeys) -ne 0) -and ($a -eq (Get-Hash $Auth)))
Set-Utf8NoBom $Pub $good
Set-Utf8NoBom $Pub ($good -replace '^ssh-ed25519', 'SSH-ED25519')
Test-Case 'case-only key type (SSH-ED25519): refused' ((Invoke-LabKeys) -ne 0)
Set-Utf8NoBom $Pub $good; Set-Utf8NoBom $Auth (Switch-KeyCase $good)
Test-Case 'case-only stale authorized_keys: rewritten' (((Invoke-LabKeys) -eq 0) -and (Test-ValidAuth))

# 7. authorized_keys is a directory (what Docker creates): refused, left alone.
New-Lab; New-Item -ItemType Directory -Path $Auth -Force | Out-Null
Test-Case 'authorized_keys directory: refused and left in place' (((Invoke-LabKeys) -ne 0) -and (Test-Path $Auth -PathType Container))

Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'aegis-keys-*' -Directory | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
'---'
"passed $script:Pass, failed $script:Fail"
if ($script:Fail -gt 0) { exit 1 }
