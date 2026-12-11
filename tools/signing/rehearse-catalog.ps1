<#
.SYNOPSIS
  Rehearses the catalog trust lifecycle with DISPOSABLE keys: sign v1, verify, sign v2 with a revocation, verify, then tamper, wrong-root and expiry checks.
.DESCRIPTION
  Run from a clean checkout. Keys are made in a new folder under the temp directory (never inside a Git working tree) and deleted at the end.
  This is practice with test material. It never reads or writes the owner's production keys and never
  changes EngineHostTrustConfig. Rotation, replay and rollback refusal are enforced by the verifier state machines and proven by the automated suites listed by the automated suites.
#>
[CmdletBinding()]
param([string]$WorkDirectory)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if (-not $WorkDirectory) { $WorkDirectory = Join-Path ([IO.Path]::GetTempPath()) ('revifox-trust-rehearsal-' + [guid]::NewGuid().ToString('N')) }
$WorkDirectory = [IO.Path]::GetFullPath($WorkDirectory)
if ($WorkDirectory.StartsWith($repo.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Keep the rehearsal keys outside the checkout.' }
$keys = New-Item -ItemType Directory -Path (Join-Path $WorkDirectory 'keys') -Force
$v1 = Join-Path $WorkDirectory 'v1'; $v2 = Join-Path $WorkDirectory 'v2'
New-Item -ItemType Directory -Path $v1, $v2 | Out-Null
$sign = @('run', '--project', (Join-Path $repo 'tools/catalog-sign'), '-c', 'Release', '--no-build', '--')
function Step([string]$name, [scriptblock]$body) { Write-Host "==> $name"; & $body; if ($LASTEXITCODE -ne 0) { throw "$name failed ($LASTEXITCODE)" } }
function MustFail([string]$name, [scriptblock]$body) { Write-Host "==> $name (must be refused)"; & $body *> $null; if ($LASTEXITCODE -eq 0) { throw "$name was accepted: the verifier is not refusing what it must refuse." } }

try {
    Step 'build signer' { dotnet build (Join-Path $repo 'tools/catalog-sign') -c Release -warnaserror --nologo -v q | Out-Null }
    Step 'disposable root key' { dotnet @sign keygen --private (Join-Path $keys 'root.pem') --public (Join-Path $keys 'root.hex') }
    Step 'disposable catalog key' { dotnet @sign keygen --private (Join-Path $keys 'catalog.pem') --public (Join-Path $keys 'catalog.hex') }
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $month = 30 * 24 * 3600   # key list validity
$week = 7 * 24 * 3600     # the verifier treats a catalog timestamp valid for more than 8 days as unconfirmed
    foreach ($release in @(@{ Dir = $v1; Version = 1; Revoke = @() }, @{ Dir = $v2; Version = 2; Revoke = @('--entry', 'rehearsal-entry:Unsafe:RecommendUndo') })) {
        $d = $release.Dir; $n = $release.Version
        Step "assemble v$n" { dotnet @sign assemble --entries (Join-Path $repo 'catalog/entries') --version $n --out (Join-Path $d 'catalog.json') }
        Step "key list v$n" { dotnet @sign keylist --root-key (Join-Path $keys 'root.pem') --catalog-public (Join-Path $keys 'catalog.hex') --version $n --not-before ($now - 86400) --expires ($now + $month) --out (Join-Path $d 'keylist.json') }
        Step "manifest v$n" { dotnet @sign manifest --catalog-key (Join-Path $keys 'catalog.pem') --catalog (Join-Path $d 'catalog.json') --out (Join-Path $d 'manifest.json') }
        Step "revocations v$n" { dotnet @sign revocations --catalog-key (Join-Path $keys 'catalog.pem') --version $n @($release.Revoke) --out (Join-Path $d 'revocations.json') }
        Step "timestamp v$n (7-day lifetime)" { dotnet @sign timestamp --catalog-key (Join-Path $keys 'catalog.pem') --manifest (Join-Path $d 'manifest.json') --revocations-version $n --issued $now --expires ($now + $week) --out (Join-Path $d 'timestamp.json') }
        Step "verify v$n" { dotnet @sign verify --dir $d --root-public (Join-Path $keys 'root.hex') --engine 1.0.0 --now ($now + 60) }
    }
    $tampered = Join-Path $WorkDirectory 'tampered'; Copy-Item -LiteralPath $v2 -Destination $tampered -Recurse
    $bytes = [IO.File]::ReadAllBytes((Join-Path $tampered 'catalog.json')); $bytes[$bytes.Length / 2] = $bytes[$bytes.Length / 2] -bxor 1
    [IO.File]::WriteAllBytes((Join-Path $tampered 'catalog.json'), $bytes)
    MustFail 'verify one flipped byte' { dotnet @sign verify --dir $tampered --root-public (Join-Path $keys 'root.hex') --engine 1.0.0 --now ($now + 60) }
    # An offline PC keeps its verified fixes after the timestamp lapses; it is told freshness is unconfirmed instead of being cut off.
    Write-Host '==> verify after the timestamp expired (accepted with a freshness warning)'
    $late = (dotnet @sign verify --dir $v2 --root-public (Join-Path $keys 'root.hex') --engine 1.0.0 --now ($now + $week + 3600)) -join ' '
    if ($LASTEXITCODE -ne 0 -or $late -notmatch 'CatalogFreshnessUnconfirmed') { throw "An expired timestamp must be accepted with CatalogFreshnessUnconfirmed, got: $late" }
    $wrong = Join-Path $WorkDirectory 'wrong-root.hex'
    Step 'second disposable root (a stranger)' { dotnet @sign keygen --private (Join-Path $keys 'stranger.pem') --public $wrong }
    MustFail 'verify against a root that did not sign it' { dotnet @sign verify --dir $v2 --root-public $wrong --engine 1.0.0 --now ($now + 60) }
    Write-Host 'Trust lifecycle rehearsal passed: sign, verify, tamper, expiry and wrong-root refusals all behaved.'
}
finally { Remove-Item -LiteralPath $WorkDirectory -Recurse -Force -ErrorAction SilentlyContinue }
exit 0   # the last signer call is an expected refusal; do not report its code
