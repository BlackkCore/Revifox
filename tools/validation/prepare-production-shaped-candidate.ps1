# Builds ONE production-shaped candidate from a clean checkout with DISPOSABLE trust: the production environment and stable channel, the native Native AOT host
# without any lab hook, a production-profile verifier, a signed full/helper payload, a fresh disposable-signed catalog that passes the production catalog gate, and the
# portable and strict ZIPs derived from the same layout. It never touches the real production pins (they stay empty and fail closed), never reads or writes a real key,
# and installs nothing: the install is exercised only inside Windows Sandbox.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    # Disposable key custody. It must be outside both the checkout and the output, and is never copied into the transfer package.
    [Parameter(Mandatory)][string]$OfflineKeyDirectory,
    [string]$Version = '1.1.0',
    # A previous release's disposable keys and bundle, to build the NEXT version under the SAME disposable roots (an update test). Optional.
    [string]$ReuseKeySet,
    [long]$Monotonic = 1,
    [long]$Sequence = 1,
    # A root-recovery rehearsal: new keys (no -ReuseKeySet) that continue another candidate's checkpoint chain, with higher catalog versions.
    [string]$PreviousCheckpoint = 'none',
    [string]$PreviousReleasePublic,
    [int]$CatalogGeneration = 1
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$source = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
if (git -C $source status --porcelain --untracked-files=normal) { throw 'Use a clean reviewed checkout.' }
$revision = (git -C $source rev-parse HEAD).Trim()
$keys = (Get-Item -LiteralPath $OfflineKeyDirectory).FullName
$root = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $root) { throw 'Use a fresh output directory.' }
foreach ($a in @($root, $source)) {
    if ($a.Equals($keys, [StringComparison]::OrdinalIgnoreCase) -or $keys.StartsWith($a.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or $a.StartsWith($keys.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Keep disposable key custody separate from both the checkout and the transfer package.'
    }
}
$vs = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
if (Test-Path -LiteralPath $vs) { $env:PATH = "$vs;$env:PATH" }
if ($ReuseKeySet) { $keySet = (Get-Item -LiteralPath $ReuseKeySet).FullName }
else { $keySet = [IO.Directory]::CreateDirectory((Join-Path $keys ('candidate-' + [guid]::NewGuid().ToString('N')))).FullName }
$package = [IO.Directory]::CreateDirectory((Join-Path $root 'package')).FullName
$build = Join-Path $root 'build'
$options = @('-c', 'Release', '-warnaserror', '-m:1', '--disable-build-servers', '-p:RestoreLockedMode=true')
$core = ($Version -split '-')[0]

Push-Location $source
try {
    dotnet build tools/catalog-sign/catalog-sign.csproj @options --artifacts-path $build
    $sign = Join-Path $build 'bin/catalog-sign/release/catalog-sign.dll'
    if (-not $ReuseKeySet) {
        foreach ($role in 'release', 'catalog', 'signer') {
            $hex = Join-Path $keySet "$role.hex"
            dotnet $sign keygen --private (Join-Path $keySet "$role.pem") --public $hex
            [IO.File]::WriteAllBytes((Join-Path $keySet "$role.spki"), [Convert]::FromHexString((Get-Content -LiteralPath $hex -Raw).Trim()))
        }
    }
    foreach ($role in 'release', 'catalog') { Copy-Item -LiteralPath (Join-Path $keySet "$role.spki") -Destination $package }   # PUBLIC keys only travel
    $releaseSpki = Join-Path $keySet 'release.spki'; $catalogSpki = Join-Path $keySet 'catalog.spki'

    # Fresh disposable-signed catalog; build-release accepts it only if it passes the very same production gate the real release uses.
    $issued = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); $expires = $issued + 7 * 86400
    $signed = [IO.Directory]::CreateDirectory((Join-Path $root 'signed-catalog')).FullName
    $entries = Join-Path $source 'catalog/entries'
    $catalog = Join-Path $signed 'catalog.json'; $manifest = Join-Path $signed 'manifest.json'
    dotnet $sign assemble --entries $entries --version ($CatalogGeneration + 1) --out $catalog
    dotnet $sign keylist --root-key (Join-Path $keySet 'catalog.pem') --catalog-public (Join-Path $keySet 'signer.hex') --version $CatalogGeneration --not-before $issued --expires ($issued + 365 * 86400) --out (Join-Path $signed 'keylist.json')
    dotnet $sign manifest --catalog-key (Join-Path $keySet 'signer.pem') --catalog $catalog --out $manifest
    dotnet $sign revocations --catalog-key (Join-Path $keySet 'signer.pem') --version $CatalogGeneration --out (Join-Path $signed 'revocations.json')
    dotnet $sign timestamp --catalog-key (Join-Path $keySet 'signer.pem') --manifest $manifest --revocations-version $CatalogGeneration --issued $issued --expires $expires --out (Join-Path $signed 'timestamp.json')
    # Newer freshness metadata over the same catalog: what the in-app catalog refresh row serves from its guest-only feed.
    $refresh = [IO.Directory]::CreateDirectory((Join-Path $package 'catalog-refresh')).FullName
    dotnet $sign revocations --catalog-key (Join-Path $keySet 'signer.pem') --version ($CatalogGeneration + 1) --out (Join-Path $refresh 'revocations.json')
    dotnet $sign timestamp --catalog-key (Join-Path $keySet 'signer.pem') --manifest $manifest --revocations-version ($CatalogGeneration + 1) --issued ($issued + 1) --expires ($expires + 3600) --out (Join-Path $refresh 'timestamp.json')

    # The release's own build recipe, here with the candidate's disposable public pins.
    $release = Join-Path $root 'release'
    & (Join-Path $source 'tools/packaging/build-release.ps1') -OutRoot $release -ProductVersion $Version -SignedCatalog $signed -DisposableReleaseRootPublicFile $releaseSpki -DisposableCatalogRootPublicFile $catalogSpki
    $full = Join-Path $release 'layout/full'; $helper = Join-Path $release 'layout/helper'
    $image = Join-Path $release 'assets/Revifox.NativeInstall.exe'
    Copy-Item -Path (Join-Path $release "assets/Revifox-$Version-portable-*.zip") -Destination $package

    # The next release rebuilds the host, as a real one does: an update must replace the program that reads the journal.
    $nextVersion = ($core -replace '\d+$', ([int]($core -split '\.')[-1] + 1))
    dotnet publish src/Revifox.Engine.Host/Revifox.Engine.Host.csproj @options -r win-x64 -p:NativeHost=true -p:ProductionRelease=true "-p:CandidateReleaseRoot=$releaseSpki" "-p:CandidateCatalogRoot=$catalogSpki" "-p:Version=$nextVersion" "-p:FileVersion=$nextVersion.0" "-p:AssemblyVersion=$nextVersion.0" -p:DebugType=none -p:DebugSymbols=false --artifacts-path (Join-Path $root 'build-next')
    $nextEngine = Join-Path $root 'build-next/publish/Revifox.Engine.Host/release_win-x64'
    # The next release also ships its own verifier, as a real one does: the update and the renewal are proven with two different binaries.
    dotnet publish tools/native-install/Revifox.NativeInstall.csproj @options -r win-x64 -p:NativeChannel=Production -p:ProductionRelease=true "-p:ProductionReleaseRoot=$releaseSpki" "-p:ProductionCatalogRoot=$catalogSpki" "-p:Version=$nextVersion" "-p:FileVersion=$nextVersion.0" --artifacts-path (Join-Path $root 'build-next-verifier')
    $nextImage = Join-Path $package 'Revifox.NativeInstall-next.exe'
    Copy-Item -LiteralPath (Join-Path $root 'build-next-verifier/publish/Revifox.NativeInstall/release_win-x64/Revifox.NativeInstall.exe') -Destination $nextImage
    if ((Get-FileHash -LiteralPath $nextImage).Hash -eq (Get-FileHash -LiteralPath $image).Hash) { throw 'The next verifier is not a different binary.' }

    # the real-NTFS quarantine peer-identity tests, self-contained, so the supported guest can run them without a.NET install. Not part of any user package.
    dotnet publish tests/Revifox.Quarantine.Windows.Tests/Revifox.Quarantine.Windows.Tests.csproj @options -r win-x64 --self-contained true -o (Join-Path $package 'cv-i08')

    $bundle = Join-Path $package 'bundle'
    $previousPublic = if ($PreviousReleasePublic) { @('--previous-release-public', $PreviousReleasePublic) } else { @() }
    Copy-Item -LiteralPath $image -Destination (Join-Path $package 'Revifox.NativeInstall.exe')
    dotnet $sign native-lab --profile Production --full $full --helper $helper --verifier (Join-Path $package 'Revifox.NativeInstall.exe') --release-key (Join-Path $keySet 'release.pem') `
        --catalog-public (Join-Path $keySet 'signer.hex') --architecture X64 --version $Version --revision $revision --epoch 1 --monotonic $Monotonic --sequence $Sequence --issued $issued --interpreter-version $core --previous-checkpoint $PreviousCheckpoint @previousPublic --out $bundle
    # The NEXT signed release over the same layout (higher version, monotonic counter and sequence): the update, rollback-refusal and recovery inputs.
    $fullNext = Join-Path $root 'layout-next/full'; $helperNext = Join-Path $root 'layout-next/helper'
    [IO.Directory]::CreateDirectory((Join-Path $root 'layout-next')) | Out-Null
    Copy-Item -LiteralPath $full -Destination $fullNext -Recurse; Copy-Item -LiteralPath $helper -Destination $helperNext -Recurse
    foreach ($layout in $fullNext, $helperNext) { Copy-Item -LiteralPath (Join-Path $nextEngine 'Revifox.Engine.Host.exe') -Destination $layout -Force }
    $bundle2 = Join-Path $package 'bundle-next'
    dotnet $sign native-lab --profile Production --full $fullNext --helper $helperNext --verifier $nextImage --release-key (Join-Path $keySet 'release.pem') `
        --catalog-public (Join-Path $keySet 'signer.hex') --architecture X64 --version $nextVersion --revision $revision --epoch 1 --monotonic ($Monotonic + 1) --sequence ($Sequence + 1) --issued $issued --previous-checkpoint (Join-Path $bundle 'checkpoint.json') --out $bundle2
    foreach ($signedBundle in $bundle, $bundle2) {
        if ([IO.File]::ReadAllText((Join-Path $signedBundle 'inner-manifest.json')) -notmatch '"journalDecoderVersion"') { throw "The signed manifest in $signedBundle does not declare which journal format its host reads." }
    }
    Set-Content -LiteralPath (Join-Path $package 'checkpoint-next.sha256.txt') -Value (Get-FileHash -LiteralPath (Join-Path $bundle2 'checkpoint.json')).Hash -NoNewline
    $checkpointPin = (Get-FileHash -LiteralPath (Join-Path $bundle 'checkpoint.json')).Hash
    Set-Content -LiteralPath (Join-Path $package 'checkpoint.sha256.txt') -Value $checkpointPin -NoNewline
    Set-Content -LiteralPath (Join-Path $package 'verifier.sha256.txt') -Value (Get-FileHash -LiteralPath (Join-Path $package 'Revifox.NativeInstall.exe')).Hash -NoNewline

    # A checkpoint renewed without a release, over the next bundle: what the owner publishes every few weeks.
    $renewed = Join-Path $package 'bundle-renewed'
    Copy-Item -LiteralPath $bundle2 -Destination $renewed -Recurse
    Remove-Item -LiteralPath (Join-Path $renewed 'checkpoint.json')
    dotnet $sign checkpoint --profile Production --release-key (Join-Path $keySet 'release.pem') --previous (Join-Path $bundle2 'checkpoint.json') --out (Join-Path $renewed 'checkpoint.json')
    Set-Content -LiteralPath (Join-Path $package 'checkpoint-renewed.sha256.txt') -Value (Get-FileHash -LiteralPath (Join-Path $renewed 'checkpoint.json')).Hash -NoNewline
    Set-Content -LiteralPath (Join-Path $package 'verifier-next.sha256.txt') -Value (Get-FileHash -LiteralPath $nextImage).Hash -NoNewline

    # A later renewal that withdraws the first verifier.
    $revoked = Join-Path $package 'bundle-revoked'
    Copy-Item -LiteralPath $renewed -Destination $revoked -Recurse
    Remove-Item -LiteralPath (Join-Path $revoked 'checkpoint.json')
    dotnet $sign checkpoint --profile Production --release-key (Join-Path $keySet 'release.pem') --previous (Join-Path $renewed 'checkpoint.json') --revoke-verifier (Get-FileHash -LiteralPath $image).Hash.ToLowerInvariant() --out (Join-Path $revoked 'checkpoint.json')
    Set-Content -LiteralPath (Join-Path $package 'checkpoint-revoked.sha256.txt') -Value (Get-FileHash -LiteralPath (Join-Path $revoked 'checkpoint.json')).Hash -NoNewline

    # The release's assemble step over the first signed bundle: exact asset names and checksums.
    & (Join-Path $source 'tools/packaging/build-release.ps1') -OutRoot $release -ProductVersion $Version -SignedBundle $bundle
    Copy-Item -LiteralPath (Join-Path $release 'assets/Revifox-Setup-x64.exe') -Destination $package

    [ordered]@{
        evidenceScope = 'ProductionShapedDisposableTrust'; sourceRevision = $revision; version = $Version; monotonic = $Monotonic; sequence = $Sequence
        notAPublicRelease = $true; productionPinsStillEmpty = $true; catalogExpiresUtc = [DateTimeOffset]::FromUnixTimeSeconds($expires).ToString('o')
        checkpointSha256 = $checkpointPin
        sha256 = @(Get-ChildItem -LiteralPath $package -File -Recurse | Get-FileHash | ForEach-Object { @{ name = [IO.Path]::GetRelativePath($package, $_.Path); sha256 = $_.Hash } })
    } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $package 'candidate-inputs.json')
    Write-Host "Production-shaped candidate package: $package"
    Write-Host "Disposable key custody (keep out of the package): $keySet"
    $package
} finally { Pop-Location }
