<#
.SYNOPSIS
  The one native packaging recipe for the real release and for CI (with disposable roots). Two steps, with signing between them.
.DESCRIPTION
  Build (default): from a clean checkout, the Native AOT host and verifier and the app; layout\full and layout\helper (what gets signed); and in assets\ the
  verifier, both portable ZIPs, the source ZIP and the SBOM. No private key is read here: signing is tools\signing\sign-release.ps1, in its own protected job
  Signing keys never reach this step.
  Assemble (-SignedBundle): adds the signed bundle under its published names and writes SHA256SUMS.txt, refusing anything missing, extra or inconsistent.
  Without the two -Disposable files this is the public build: it uses the production roots compiled into the source and runs the production catalog gate.
  Everything is written under -OutRoot (default artifacts\release\<version>). Nothing is installed on this PC.
#>
param(
    [string]$ProductVersion,
    [string]$OutRoot,
    [string]$SignedCatalog,
    [string]$DisposableReleaseRootPublicFile,
    [string]$DisposableCatalogRootPublicFile,
    [string]$SignedBundle
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$ProductVersion = & (Join-Path $PSScriptRoot 'product-version.ps1') -Version $ProductVersion
$core = ($ProductVersion -split '-')[0]
if (-not $OutRoot) { $OutRoot = Join-Path $repo "artifacts\release\$ProductVersion" }
$OutRoot = [IO.Path]::GetFullPath($OutRoot)
$assets = Join-Path $OutRoot 'assets'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$zips = "Revifox-$ProductVersion-portable-helper-win-x64.zip", "Revifox-$ProductVersion-portable-diagnosis-only-win-x64.zip"
# The one download an ordinary user needs. It is assembled after signing, from the other files.
$setup = 'Revifox-Setup-x64.exe'
$built = @('Revifox.NativeInstall.exe') + $zips + "Revifox-$ProductVersion-source.zip" + 'sbom.json'
# The names Settings > Updates and the install guide ask for.
$signedNames = [ordered]@{ 'checkpoint.json' = 'checkpoint-x64.json'; 'release.json' = 'release-x64.json'; 'inner-manifest.json' = 'inner-manifest-x64.json'; 'payload.rvfx' = 'payload-x64.rvfx' }

function Get-Sha256([string]$path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() }

if ($SignedBundle) {
    foreach ($name in $signedNames.Keys) { Copy-Item -LiteralPath (Join-Path $SignedBundle $name) -Destination (Join-Path $assets $signedNames[$name]) }
    $payloadOf = { param($name) (Get-Content -Raw -LiteralPath (Join-Path $assets $name) | ConvertFrom-Json).payload }
    $checkpoint = & $payloadOf 'checkpoint-x64.json'
    $release = & $payloadOf 'release-x64.json'
    if (@($checkpoint.approvedVerifiers.sha256) -notcontains (Get-Sha256 (Join-Path $assets 'Revifox.NativeInstall.exe'))) { throw 'The signed checkpoint does not approve this verifier.' }
    if ($release.version -ne $ProductVersion) { throw "The signed release is $($release.version), not $ProductVersion." }
    if ($release.artifactSha256 -ne (Get-Sha256 (Join-Path $assets 'payload-x64.rvfx'))) { throw 'The release record does not match the payload.' }
    if ($release.innerManifestSha256 -ne (Get-Sha256 (Join-Path $assets 'inner-manifest-x64.json'))) { throw 'The release record does not match the inner manifest.' }
    $asset = { param($name) Join-Path $assets $name }
    & (Join-Path $PSScriptRoot 'pack-setup.ps1') -Program (Join-Path $OutRoot 'layout\setup\Revifox.Setup.exe') -Verifier (& $asset 'Revifox.NativeInstall.exe') `
        -Checkpoint (& $asset 'checkpoint-x64.json') -Release (& $asset 'release-x64.json') -InnerManifest (& $asset 'inner-manifest-x64.json') -Payload (& $asset 'payload-x64.rvfx') `
        -Out (& $asset $setup)
    $expected = @($built) + @($signedNames.Values) + $setup | Sort-Object
    $actual = @(Get-ChildItem -LiteralPath $assets -File | Where-Object Name -ne 'SHA256SUMS.txt').Name | Sort-Object
    if (Compare-Object $expected $actual) { throw "The release folder must hold exactly: $($expected -join ', ')" }
    $sums = foreach ($name in $expected) { "$(Get-Sha256 (Join-Path $assets $name))  $name" }
    [IO.File]::WriteAllLines((Join-Path $assets 'SHA256SUMS.txt'), [string[]]$sums, $utf8)
    $sums
    return
}

& (Join-Path $PSScriptRoot 'assert-toolchain.ps1') -Runtime win-x64
if (git -C $repo status --porcelain --untracked-files=normal) { throw 'Working tree is not clean: commit first so the files name a real commit.' }
if (Test-Path -LiteralPath $OutRoot) { throw "Use a fresh output folder; $OutRoot exists." }
$rehearsal = [bool]($DisposableReleaseRootPublicFile -or $DisposableCatalogRootPublicFile)
if ($rehearsal -and -not ($DisposableReleaseRootPublicFile -and $DisposableCatalogRootPublicFile)) { throw 'A rehearsal needs both disposable public root files.' }
if (-not $SignedCatalog) { $SignedCatalog = Join-Path $repo 'catalog\signed' }
if (-not (Test-Path -LiteralPath (Join-Path $SignedCatalog 'manifest.json'))) { throw 'There is no signed catalog to package.' }
$vs = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
if (Test-Path -LiteralPath $vs) { $env:PATH = "$vs;$env:PATH" }

$roots = (New-Item -ItemType Directory -Force (Join-Path $OutRoot 'roots')).FullName
New-Item -ItemType Directory -Force $assets | Out-Null
$releaseSpki = Join-Path $roots 'release.spki'; $catalogSpki = Join-Path $roots 'catalog.spki'
if ($rehearsal) {
    Copy-Item -LiteralPath $DisposableReleaseRootPublicFile -Destination $releaseSpki
    Copy-Item -LiteralPath $DisposableCatalogRootPublicFile -Destination $catalogSpki
}
else {
    $trust = Get-Content -Raw -LiteralPath (Join-Path $repo 'src\Revifox.Engine.Host\EngineHostTrustConfig.cs')
    foreach ($pair in @(@('ProductionReleaseRootPublicKeyHex', $releaseSpki), @('ProductionRootPublicKeyHex', $catalogSpki))) {
        $hex = [regex]::Match($trust, "$($pair[0])\s*=\s*`"([0-9A-Fa-f]+)`"").Groups[1].Value
        if (-not $hex) { throw "$($pair[0]) is not pinned." }
        [IO.File]::WriteAllBytes($pair[1], [Convert]::FromHexString($hex))
    }
}

$options = @('-c', 'Release', '-r', 'win-x64', '-warnaserror', '-m:1', '--disable-build-servers', '-p:RestoreLockedMode=true')
$version = @("-p:Version=$ProductVersion", "-p:FileVersion=$core.0", "-p:AssemblyVersion=$core.0")
$setupDir = (New-Item -ItemType Directory -Force (Join-Path $OutRoot 'layout\setup')).FullName
$app = Join-Path $OutRoot '_build\app'; $strict = Join-Path $OutRoot '_build\strict'; $hostOut = Join-Path $OutRoot '_build\host'
$full = (New-Item -ItemType Directory -Force (Join-Path $OutRoot 'layout\full')).FullName
$helper = (New-Item -ItemType Directory -Force (Join-Path $OutRoot 'layout\helper')).FullName

Push-Location $repo
try {
    # The signed catalog must pass the production gate before anything is built from it.
    $gate = Join-Path $OutRoot '_build\gate'
    New-Item -ItemType Directory -Force $gate | Out-Null
    foreach ($role in 'release', 'catalog') { [IO.File]::WriteAllText((Join-Path $gate "$role.hex"), [Convert]::ToHexString([IO.File]::ReadAllBytes((Join-Path $roots "$role.spki")))) }
    dotnet run --project tools/catalog-sign -c Release -- verify-production --dir $SignedCatalog --entries (Join-Path $repo 'catalog\entries') --root-public (Join-Path $gate 'catalog.hex') --release-root-public (Join-Path $gate 'release.hex') --engine $core

    # A public build compiles only if production trust is really open (EngineHostTrustConfig); reading the source text cannot tell which #if branch ships.
    # @( ) keeps a single option an array; splatting a bare string passes it one letter at a time.
    $hostPins = @(if ($rehearsal) { "-p:CandidateReleaseRoot=$releaseSpki", "-p:CandidateCatalogRoot=$catalogSpki" } else { '-p:RevifoxPublicRelease=true' })
    dotnet publish src/Revifox.Engine.Host/Revifox.Engine.Host.csproj @options @version -p:NativeHost=true -p:ProductionRelease=true -p:DebugType=none -p:DebugSymbols=false @hostPins -o $hostOut
    # The script a second machine runs to compare the verifier. A child process, so its linker settings stay out of the other builds.
    pwsh -NoProfile -File (Join-Path $PSScriptRoot 'publish-verifier.ps1') -ReleaseRoot $releaseSpki -CatalogRoot $catalogSpki
    if ($LASTEXITCODE) { throw 'The verifier did not build.' }
    Copy-Item -LiteralPath (Join-Path $repo 'tools\native-install\bin\Release\net10.0-windows\win-x64\publish\Revifox.NativeInstall.exe') -Destination $assets
    $setupBuild = Join-Path $OutRoot '_build\setup'
    $online = @(if (-not $rehearsal) { '-p:SetupFetchesCheckpoint=true' })
    dotnet publish tools/setup/Revifox.Setup.csproj @options @version -p:ProductionRelease=true -p:DebugType=none -p:DebugSymbols=false @online -o $setupBuild
    Copy-Item -LiteralPath (Join-Path $setupBuild 'Revifox.Setup.exe') -Destination $setupDir
    $appArgs = $options + $version + @('--self-contained', 'true', '-p:ProductionRelease=true', '-p:DebugType=none', '-p:DebugSymbols=false')
    dotnet publish src/Revifox.App/Revifox.App.csproj @appArgs -o $app
    # The diagnosis-only edition is a separate build that can never use a host.
    dotnet publish src/Revifox.App/Revifox.App.csproj @appArgs -p:PrivateDiagnosisOnly=true --artifacts-path (Join-Path $OutRoot '_build\strict-artifacts') -o $strict
}
finally { Pop-Location }

$licenseDocs = 'LICENSE', 'LICENSE-EXCEPTION.txt', 'THIRD-PARTY-NOTICES.txt'
function Copy-Licenses([string]$to) {
    foreach ($doc in $licenseDocs) { Copy-Item -LiteralPath (Join-Path $repo $doc) -Destination $to -Force }
    Copy-Item -Path (Join-Path $repo 'licenses\*.txt') -Destination (New-Item -ItemType Directory -Force (Join-Path $to 'licenses')).FullName -Force
}

Get-ChildItem -LiteralPath $app | Where-Object Extension -NE '.pdb' | Copy-Item -Destination $full -Recurse
foreach ($name in 'Revifox.Engine.Host.exe', 'e_sqlite3.dll') { foreach ($layout in $full, $helper) { Copy-Item -LiteralPath (Join-Path $hostOut $name) -Destination $layout -Force } }
Copy-Licenses $full
Copy-Item -Path (Join-Path $repo 'catalog\entries\*.json') -Destination (New-Item -ItemType Directory -Force (Join-Path $full 'catalog\entries')).FullName
Copy-Item -Path (Join-Path $SignedCatalog '*.json') -Destination (New-Item -ItemType Directory -Force (Join-Path $full 'catalog\signed')).FullName
Get-ChildItem -LiteralPath $strict -Recurse -File -Filter '*.pdb' | Remove-Item -Force
Copy-Licenses $strict
Copy-Item -Path (Join-Path $repo 'catalog\entries\*.json') -Destination (New-Item -ItemType Directory -Force (Join-Path $strict 'catalog\entries')).FullName

# No development or lab text and no build-machine path may ship.
$forbidden = 'DevelopmentLabOnly', 'DevelopmentRecoveryInterruption', 'development lab', 'consent-trace', 'Revifox.Lab.', '--interrupt-at', 'REVIFOX_DEVELOPMENT'
foreach ($binary in (Join-Path $hostOut 'Revifox.Engine.Host.exe'), (Join-Path $assets 'Revifox.NativeInstall.exe'), (Join-Path $setupDir 'Revifox.Setup.exe')) {
    $bytes = [IO.File]::ReadAllBytes($binary)
    foreach ($text in @([Text.Encoding]::Latin1.GetString($bytes), [Text.Encoding]::Unicode.GetString($bytes))) {
        foreach ($f in $forbidden) { if ($text.Contains($f)) { throw "$(Split-Path -Leaf $binary) contains development text '$f'." } }
    }
}
$leaks = @(Get-ChildItem -LiteralPath $full, $helper, $strict, $assets, $setupDir -Recurse -File -Include 'Revifox*.exe', 'Revifox*.dll' |
    Where-Object { [Text.Encoding]::Latin1.GetString([IO.File]::ReadAllBytes($_.FullName)).Contains($repo, [StringComparison]::OrdinalIgnoreCase) })
if ($leaks.Count) { throw "The build folder's path is inside: $($leaks.Name -join ', ')" }

# The helper-capable ZIP is the full layout minus everything privileged: byte-identical files, exactly the set the installed host admits.
$privileged = '^(Revifox\.Engine\.|Revifox\.Watcher\.|task\\)'
$portable = Join-Path $OutRoot '_build\portable'
foreach ($file in Get-ChildItem -LiteralPath $full -Recurse -File) {
    $rel = [IO.Path]::GetRelativePath($full, $file.FullName)
    if ($rel -match $privileged) { continue }
    $dest = Join-Path $portable $rel
    New-Item -ItemType Directory -Force (Split-Path -Parent $dest) | Out-Null
    Copy-Item -LiteralPath $file.FullName -Destination $dest
}
Compress-Archive -Path (Join-Path $portable '*') -DestinationPath (Join-Path $assets $zips[0]) -CompressionLevel Optimal
Compress-Archive -Path (Join-Path $strict '*') -DestinationPath (Join-Path $assets $zips[1]) -CompressionLevel Optimal

Add-Type -AssemblyName System.IO.Compression.FileSystem
$requiredDocs = @(
    'LICENSE',
    'LICENSE-EXCEPTION.txt',
    'THIRD-PARTY-NOTICES.txt',
    'licenses/README.txt',
    'licenses/MICROSOFT-DOTNET-LIBRARY-LICENSE.txt',
    'licenses/MICROSOFT-WINDOWS-SDK-LICENSE.txt'
)
foreach ($zip in $zips) {
    $archive = [IO.Compression.ZipFile]::OpenRead((Join-Path $assets $zip))
    try { $names = @($archive.Entries.FullName | ForEach-Object { $_ -replace '\\', '/' }) } finally { $archive.Dispose() }
    foreach ($doc in $requiredDocs) { if ($names -notcontains $doc) { throw "Scan-only ZIP is missing $doc : $zip" } }
    if ($names | Where-Object { $_ -match '^(Revifox\.Engine\.|Revifox\.Watcher\.|task/)' }) { throw "$zip contains privileged files." }
}
foreach ($doc in $requiredDocs) { if (-not (Test-Path -LiteralPath (Join-Path $full $doc))) { throw "Full layout is missing $doc" } }

& (Join-Path $PSScriptRoot 'make-source-snapshot.ps1') -ProductVersion $ProductVersion -OutZip (Join-Path $assets "Revifox-$ProductVersion-source.zip")

# What ships, from the app's deps.json. shortcut: the Native AOT host and verifier have none; their packages are a subset of the app's.
$libraries = (Get-Content -Raw -LiteralPath (Join-Path $app 'Revifox.App.deps.json') | ConvertFrom-Json).libraries.PSObject.Properties |
    Where-Object { $_.Value.type -in 'package', 'runtimepack' } | ForEach-Object Name | Sort-Object
$components = @(foreach ($library in $libraries) {
    $name, $number = $library -split '/', 2
    $name = $name -replace '^runtimepack\.', ''
    [ordered]@{ type = 'library'; name = $name; version = $number; purl = "pkg:nuget/$name@$number" }
})
if (-not $components) { throw 'No shipped libraries found.' }
$commit = & (Join-Path $PSScriptRoot 'source-commit.ps1') -RepoRoot $repo
$sbom = [ordered]@{ bomFormat = 'CycloneDX'; specVersion = '1.5'; version = 1; metadata = [ordered]@{ component = [ordered]@{ type = 'application'; name = 'Revifox'; version = "$ProductVersion+$commit" } }; components = $components }
[IO.File]::WriteAllText((Join-Path $assets 'sbom.json'), ($sbom | ConvertTo-Json -Depth 6), $utf8)

Write-Host "Built from $commit$(if ($rehearsal) { ' with DISPOSABLE roots: not a public release' })"
Write-Host "Next: tools\signing\sign-release.ps1 signs layout\full and layout\helper and assembles assets\."
Write-Host "Verifier SHA-256: $(Get-Sha256 (Join-Path $assets 'Revifox.NativeInstall.exe'))"
