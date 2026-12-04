<#
.SYNOPSIS
  Builds the two public release artifacts from ONE clean commit: the full-engine installer (MSI) and the scan-and-diagnose-only portable ZIP.
.DESCRIPTION
  The two are different builds, not one build with a runtime switch: the ZIP is compiled with PrivateDiagnosisOnly and never contains the elevated
  engine host, the engine assemblies, the watcher or its task XML, so extracting it under Program Files cannot offer changes.
  Refuses a dirty Git working tree (the checksums and embedded revision must name a real commit); an exported source archive has no Git and records its
  commit in SOURCE-COMMIT. Unsigned unless -CertThumbprint or -PfxPath is given (owner decision D4; see sign-files.ps1 for the difference).
  A signed build also refuses to run unless the engine pins that certificate and a catalog root key, and catalog\signed holds a bundle that verifies
  against that root and matches catalog\entries. The version defaults to Directory.Build.props.
  Everything is written under -OutRoot (default artifacts\release\<version>, gitignored; it is deleted first). Nothing is installed on this PC.
#>
param(
    [string]$ProductVersion,
    [string]$OutRoot,
    [string]$CertThumbprint,
    [string]$PfxPath,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$EnableTimestamp,
    [switch]$AllowDirty,
    [switch]$EnableDevModes,
    # win-arm64 needs the MSVC ARM64 build tools; its default -OutRoot is artifacts\release\<version>-arm64.
    [ValidateSet('win-x64', 'win-arm64')][string]$Runtime = 'win-x64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$arch = $Runtime -replace '^win-', ''
$ProductVersion = & (Join-Path $PSScriptRoot 'product-version.ps1') -Version $ProductVersion
if (-not $OutRoot) { $OutRoot = Join-Path $repoRoot "artifacts\release\$ProductVersion$(if ($arch -ne 'x64') { "-$arch" })" }
& (Join-Path $PSScriptRoot 'assert-toolchain.ps1') -Runtime $Runtime

$isCheckout = Test-Path -LiteralPath (Join-Path $repoRoot '.git')
if ($isCheckout -and -not $AllowDirty -and (& git -C $repoRoot status --porcelain)) { throw 'Working tree is not clean: commit first so the artifacts name a real commit (or pass -AllowDirty for a throwaway build).' }
$sha = & (Join-Path $PSScriptRoot 'source-commit.ps1') -RepoRoot $repoRoot
if ($CertThumbprint -and $PfxPath) { throw 'Pass only one of -CertThumbprint or -PfxPath.' }
$signing = if ($CertThumbprint) {
    @{ CertThumbprint = $CertThumbprint; TimestampUrl = $TimestampUrl }
} elseif ($PfxPath) {
    $h = @{ PfxPath = $PfxPath; TimestampUrl = $TimestampUrl }
    if ($EnableTimestamp) { $h.EnableTimestamp = $true }
    $h
} else { $null }

# Release trust checks, before anything is built or removed.
$trust = Get-Content -Raw -LiteralPath (Join-Path $repoRoot 'src\Revifox.Engine.Host\EngineHostTrustConfig.cs')
$rootHex = [regex]::Match($trust, 'ProductionRootPublicKeyHex\s*=\s*"([0-9A-Fa-f]*)"').Groups[1].Value
$signedCatalog = Join-Path $repoRoot 'catalog\signed'
if ($signing) {
    if ($CertThumbprint) {
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My | Where-Object Thumbprint -eq $CertThumbprint | Select-Object -First 1
        if (-not $cert) { throw "Certificate $CertThumbprint is not in the personal certificate store." }
    }
    else {
        $password = (Get-Content -Raw -LiteralPath "$PfxPath.password").Trim()
        $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new((Resolve-Path -LiteralPath $PfxPath).Path, $password, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet)
        if ($cert.NotAfter -lt (Get-Date)) { throw 'The signing certificate has expired.' }
    }
    $pin =-join ([System.Security.Cryptography.SHA256]::Create().ComputeHash($cert.RawData) | ForEach-Object { $_.ToString('x2') })
    $pins = [regex]::Match($trust, 'ProductionPublisherThumbprints\s*=\s*\[([^\]]*)\]').Groups[1].Value
    if ($pins -notmatch $pin) { throw "EngineHostTrustConfig.ProductionPublisherThumbprints does not contain this certificate's SHA-256 ($pin): the engine would refuse the signed app." }
    if (-not $rootHex) { throw 'EngineHostTrustConfig.ProductionRootPublicKeyHex is empty: Apply could never open.' }
    if (-not (Test-Path -LiteralPath $signedCatalog)) { throw 'catalog\signed is missing: a clean install would have no signed catalog.' }
}
if (Test-Path -LiteralPath $signedCatalog) {
    if (-not $rootHex) { throw 'catalog\signed exists but no production root key is pinned.' }
    $check = Join-Path ([IO.Path]::GetTempPath()) ('revifox-catalog-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $check | Out-Null
    try {
        $shipped = Join-Path $signedCatalog 'catalog.json'
        $version = (Get-Content -Raw -LiteralPath $shipped | ConvertFrom-Json).version
        $signer = Join-Path $repoRoot 'tools\catalog-sign'
        & dotnet run --project $signer -- assemble --entries (Join-Path $repoRoot 'catalog\entries') --version $version --out (Join-Path $check 'catalog.json')
        if ($LASTEXITCODE -ne 0) { throw 'catalog assemble failed' }
        if ((Get-FileHash -LiteralPath $shipped).Hash -ne (Get-FileHash -LiteralPath (Join-Path $check 'catalog.json')).Hash) { throw 'catalog\signed\catalog.json does not match catalog\entries: assemble and sign again.' }
        Set-Content -LiteralPath (Join-Path $check 'root.hex') -Value $rootHex
        & dotnet run --project $signer -- verify --dir $signedCatalog --root-public (Join-Path $check 'root.hex') --engine 1.0.0 --now ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
        if ($LASTEXITCODE -ne 0) { throw 'catalog\signed does not verify against the pinned root key.' }
    }
    finally { Remove-Item -LiteralPath $check -Recurse -Force }
}

if (Test-Path -LiteralPath $OutRoot) { Remove-Item -LiteralPath $OutRoot -Recurse -Force }
$work = Join-Path $OutRoot '_work'
$full = Join-Path $work 'full'
$diag = Join-Path $work 'scan-only'
New-Item -ItemType Directory -Path $work -Force | Out-Null

$pkgExtra = @{}
if ($EnableDevModes) { $pkgExtra.EnableDevModes = $true }
& (Join-Path $PSScriptRoot 'build-package.ps1') -OutRoot $full -ProductVersion $ProductVersion -Runtime $Runtime -SkipZip @pkgExtra
& (Join-Path $PSScriptRoot 'build-package.ps1') -OutRoot $diag -ProductVersion $ProductVersion -Runtime $Runtime -PrivateDiagnosisOnly -SkipZip @pkgExtra

$msi = Join-Path $OutRoot "Revifox-$ProductVersion-$arch.msi"
$msiArgs = @{ StageDir = (Join-Path $full 'stage'); OutMsi = $msi; ProductVersion = $ProductVersion; Runtime = $Runtime }
if ($signing) { $msiArgs += $signing } else { $msiArgs.AllowUnsignedForLocalTest = $true }
& (Join-Path $PSScriptRoot 'build-msi.ps1') @msiArgs

$zip = Join-Path $OutRoot "Revifox-$ProductVersion-portable-$Runtime.zip"
$diagStage = Join-Path $diag 'stage'
if ($signing) { & (Join-Path $PSScriptRoot 'sign-files.ps1') @signing -Stage $diagStage }
Compress-Archive -Path (Join-Path $diagStage '*') -DestinationPath $zip -CompressionLevel Optimal

# The scan-only ZIP must not contain anything that can make changes; the MSI stage must contain the full engine.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$names = [System.IO.Compression.ZipFile]::OpenRead($zip).Entries.FullName
foreach ($forbidden in @('Revifox.Engine.Host.exe', 'Revifox.Watcher.exe', 'task/RevifoxWatcherTask.xml')) {
    if ($names -contains $forbidden) { throw "Scan-only ZIP contains $forbidden" }
}
if (@($names | Where-Object { $_ -like 'Revifox.Engine.*' }).Count -gt 0) { throw 'Scan-only ZIP contains engine assemblies' }
$requiredDocs = @(
    'LICENSE',
    'LICENSE-EXCEPTION.txt',
    'THIRD-PARTY-NOTICES.txt',
    'licenses/README.txt',
    'licenses/MICROSOFT-DOTNET-LIBRARY-LICENSE.txt',
    'licenses/MICROSOFT-WINDOWS-SDK-LICENSE.txt'
)
$normalizedNames = @($names | ForEach-Object { $_ -replace '\\', '/' })
foreach ($doc in $requiredDocs) {
    if ($normalizedNames -notcontains $doc) { throw "Scan-only ZIP is missing $doc" }
    $fullDoc = Join-Path (Join-Path $full 'stage') ($doc -replace '/', '\')
    if (-not (Test-Path -LiteralPath $fullDoc -PathType Leaf)) { throw "MSI stage is missing $doc" }
}
if ((Get-Content -LiteralPath (Join-Path $diag 'package-summary.txt')) -notcontains 'Profile          : ScanAndDiagnose') { throw 'ZIP profile is not ScanAndDiagnose' }
if ((Get-Content -LiteralPath (Join-Path $full 'package-summary.txt')) -notcontains 'Profile          : FullEngine') { throw 'MSI profile is not FullEngine' }

Copy-Item -LiteralPath (Join-Path $full 'sbom.json') -Destination (Join-Path $OutRoot 'sbom.json')
$signedLabel = if ($CertThumbprint) {
    "True (store certificate, RFC 3161 timestamped via $TimestampUrl)"
} elseif ($PfxPath -and $EnableTimestamp) {
    "True (private certificate, RFC 3161 timestamped via $TimestampUrl)"
} elseif ($PfxPath) {
    'True (private self-signed certificate, no timestamp)'
} else {
    'False'
}
$summary = @("Commit         : $sha", "ProductVersion : $ProductVersion", "Runtime        : $Runtime", "Signed         : $signedLabel", '',
    '[installer / FullEngine]') + (Get-Content (Join-Path $full 'package-summary.txt')) + @('', '[portable ZIP / ScanAndDiagnose]') + (Get-Content (Join-Path $diag 'package-summary.txt'))
[System.IO.File]::WriteAllLines((Join-Path $OutRoot 'package-summary.txt'), $summary, (New-Object System.Text.UTF8Encoding($false)))

$sums = foreach ($f in @($msi, $zip, (Join-Path $OutRoot 'sbom.json'))) { "$((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant())  $(Split-Path -Leaf $f)" }
[System.IO.File]::WriteAllLines((Join-Path $OutRoot 'SHA256SUMS.txt'), $sums, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Release artifacts in $OutRoot (commit $sha)"; $sums | ForEach-Object { Write-Host $_ }
