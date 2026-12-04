<#
.SYNOPSIS
  Stages the Revifox release payload for -Runtime (win-x64 by default, or win-arm64), builds the portable diagnosis-only ZIP, computes SHA-256 checksums,
  and generates a CycloneDX 1.5 JSON SBOM without modifying the host Windows installation.
.DESCRIPTION
  Publishes:
    - Revifox.App + Revifox.Probes (Release, win-x64, self-contained, ReadyToRun + Native AOT probes)
    - Revifox.Engine.Host (Release, win-x64, self-contained, ReadyToRun — elevated on-demand engine & maintenance host)
    - Revifox.Watcher (Release, win-x64, Native AOT)
    - Reviewed catalog entries (catalog/entries/*.json)
    - Watcher scheduled task XML (installer/task/RevifoxWatcherTask.xml)
  Writes outputs strictly under -OutRoot (default <repo>\artifacts\m7, gitignored). Never installs anything on the host PC.
#>
param(
    [string]$OutRoot = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'artifacts\m7'),
    [string]$Configuration = 'Release',
    [string]$ProductVersion,
    [switch]$PrivateDiagnosisOnly,
    [switch]$EnableDevModes,
    [switch]$SkipZip,
    [ValidateSet('win-x64', 'win-arm64')][string]$Runtime = 'win-x64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$ProductVersion = & (Join-Path $PSScriptRoot 'product-version.ps1') -Version $ProductVersion
$coreVersion = ($ProductVersion -split '-')[0]
$stageDir = Join-Path $OutRoot 'stage'
$zipPath = Join-Path $OutRoot "Revifox-portable-$Runtime.zip"
$sumsPath = Join-Path $OutRoot 'SHA256SUMS.txt'
$sbomPath = Join-Path $OutRoot 'sbom.json'
$summaryPath = Join-Path $OutRoot 'package-summary.txt'

# Ensure Visual Studio C++ build tools are discoverable for Native AOT (Revifox.Probes + Revifox.Watcher).
$vsInstaller = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
if (Test-Path -LiteralPath $vsInstaller) {
    $env:PATH = "$vsInstaller;$env:PATH"
}

& (Join-Path $PSScriptRoot 'assert-toolchain.ps1') -Runtime $Runtime

if (Test-Path -LiteralPath $stageDir) {
    Remove-Item -LiteralPath $stageDir -Recurse -Force
}
New-Item -ItemType Directory -Path $stageDir -Force | Out-Null

$gitSha = & (Join-Path $PSScriptRoot 'source-commit.ps1') -RepoRoot $repoRoot

Write-Host "1/6 Publishing Revifox.App + Revifox.Probes ($Configuration, $Runtime, ReadyToRun, v$ProductVersion, diagnosisOnly=$([bool]$PrivateDiagnosisOnly))..."
$appPublishArgs = @(
    (Join-Path $repoRoot 'src\Revifox.App\Revifox.App.csproj'),
    '-c', $Configuration, '-r', $Runtime, '--self-contained', 'true', '-p:PublishReadyToRun=true',
    "-p:Version=$ProductVersion", "-p:FileVersion=$coreVersion.0", "-p:AssemblyVersion=$coreVersion.0",
    '-p:DebugType=none', '-p:DebugSymbols=false',
    '-o', $stageDir, '-warnaserror', '--nologo'
)
if ($PrivateDiagnosisOnly) { $appPublishArgs += '-p:PrivateDiagnosisOnly=true' }
if (-not $EnableDevModes) { $appPublishArgs += '-p:ProductionRelease=true' }
dotnet publish @appPublishArgs
if ($LASTEXITCODE -ne 0) { throw "Revifox.App publish failed with exit code $LASTEXITCODE" }

# The scan-and-diagnose profile (portable ZIP) never ships the elevated engine host, its assemblies or the watcher.
if (-not $PrivateDiagnosisOnly) {
    Write-Host "2/6 Publishing Revifox.Engine.Host ($Configuration, $Runtime, ReadyToRun, v$ProductVersion)..."
    $engineHostOut = Join-Path $OutRoot 'engine-host-publish'
    if (Test-Path -LiteralPath $engineHostOut) { Remove-Item -LiteralPath $engineHostOut -Recurse -Force }
    dotnet publish (Join-Path $repoRoot 'src\Revifox.Engine.Host\Revifox.Engine.Host.csproj') `
        -c $Configuration -r $Runtime --self-contained true -p:PublishReadyToRun=true `
        -p:Version=$ProductVersion -p:FileVersion="$coreVersion.0" -p:AssemblyVersion="$coreVersion.0" `
        -p:DebugType=none -p:DebugSymbols=false `
        -o $engineHostOut -warnaserror --nologo
    if ($LASTEXITCODE -ne 0) { throw "Revifox.Engine.Host publish failed with exit code $LASTEXITCODE" }

    # Merge Engine.Host binaries and any Engine/Catalog/Updater assemblies not already present in stage (shares identical .NET 10 runtime).
    foreach ($f in Get-ChildItem -LiteralPath $engineHostOut -File) {
        $dst = Join-Path $stageDir $f.Name
        if ($f.Name -like 'Revifox.Engine*' -or $f.Name -like 'Revifox.Catalog*' -or $f.Name -like 'Revifox.Updater*' -or (-not (Test-Path -LiteralPath $dst))) {
            Copy-Item -LiteralPath $f.FullName -Destination $dst -Force
        }
    }
    Remove-Item -LiteralPath $engineHostOut -Recurse -Force

    Write-Host "3/6 Publishing Revifox.Watcher ($Configuration, $Runtime, Native AOT, v$ProductVersion)..."
    $watcherOut = Join-Path $OutRoot 'watcher-publish'
    if (Test-Path -LiteralPath $watcherOut) { Remove-Item -LiteralPath $watcherOut -Recurse -Force }
    dotnet publish (Join-Path $repoRoot 'src\Revifox.Watcher\Revifox.Watcher.csproj') `
        -c $Configuration -r $Runtime `
        -p:Version=$ProductVersion -p:FileVersion="$coreVersion.0" -p:AssemblyVersion="$coreVersion.0" `
        -p:DebugType=none -p:DebugSymbols=false `
        -o $watcherOut -warnaserror --nologo
    if ($LASTEXITCODE -ne 0) { throw "Revifox.Watcher publish failed with exit code $LASTEXITCODE" }

    Copy-Item -LiteralPath (Join-Path $watcherOut 'Revifox.Watcher.exe') -Destination (Join-Path $stageDir 'Revifox.Watcher.exe') -Force
    Remove-Item -LiteralPath $watcherOut -Recurse -Force

    # The installer's folder checks, embedded in the MSI (not part of the installed files).
    dotnet publish (Join-Path $repoRoot 'src\Revifox.SetupActions\Revifox.SetupActions.csproj') `
        -c $Configuration -r $Runtime `
        -p:Version=$ProductVersion -p:FileVersion="$coreVersion.0" -p:AssemblyVersion="$coreVersion.0" `
        -p:DebugType=none -p:DebugSymbols=false `
        -o (Join-Path $OutRoot 'setup') -warnaserror --nologo
    if ($LASTEXITCODE -ne 0) { throw "Revifox.SetupActions publish failed with exit code $LASTEXITCODE" }
}

# Both profiles ship the project licence (GPL-3.0-only), the GPL linking exception, third-party notices,
# and the accompanying Microsoft redistribution license texts (H4).
foreach ($doc in @('LICENSE', 'LICENSE-EXCEPTION.txt', 'THIRD-PARTY-NOTICES.txt')) {
    Copy-Item -LiteralPath (Join-Path $repoRoot $doc) -Destination $stageDir -Force
}
$licensesSrc = Join-Path $repoRoot 'licenses'
$licensesDst = Join-Path $stageDir 'licenses'
if (-not (Test-Path -LiteralPath $licensesSrc -PathType Container)) {
    throw "Required licenses directory missing: $licensesSrc"
}
New-Item -ItemType Directory -Path $licensesDst -Force | Out-Null
Copy-Item -Path (Join-Path $licensesSrc '*.txt') -Destination $licensesDst -Force

# Strip any leftover .pdb files from staged release payload.
Get-ChildItem -LiteralPath $stageDir -Recurse -File -Filter '*.pdb' | Remove-Item -Force

# No build-machine path may ship: a Native AOT binary records its PDB path unless symbols are off.
$latin = [System.Text.Encoding]::Latin1
$leaks = @(Get-ChildItem -LiteralPath $stageDir -Recurse -File -Include 'Revifox*.exe', 'Revifox*.dll' |
    Where-Object { $latin.GetString([System.IO.File]::ReadAllBytes($_.FullName)).Contains($repoRoot, [System.StringComparison]::OrdinalIgnoreCase) })
if ($leaks.Count) { throw "The build folder's path is inside: $($leaks.Name -join ', ')" }

Write-Host "4/6 Copying catalog entries and watcher task XML..."
$catalogDst = Join-Path $stageDir 'catalog\entries'
$taskDst = Join-Path $stageDir 'task'
New-Item -ItemType Directory -Path $catalogDst -Force | Out-Null
New-Item -ItemType Directory -Path $taskDst -Force | Out-Null
Copy-Item -Path (Join-Path $repoRoot 'catalog\entries\*.json') -Destination $catalogDst -Force
$signedCatalog = Join-Path $repoRoot 'catalog\signed'
if (-not $PrivateDiagnosisOnly -and (Test-Path -LiteralPath $signedCatalog)) { Copy-Item -LiteralPath $signedCatalog -Destination (Join-Path $stageDir 'catalog') -Recurse }
if ($PrivateDiagnosisOnly) { Remove-Item -LiteralPath $taskDst -Force }
else { Copy-Item -LiteralPath (Join-Path $repoRoot 'installer\task\RevifoxWatcherTask.xml') -Destination (Join-Path $taskDst 'RevifoxWatcherTask.xml') -Force }

# Verify required staged files exist.
$licenseFiles = @(
    'LICENSE',
    'LICENSE-EXCEPTION.txt',
    'THIRD-PARTY-NOTICES.txt',
    'licenses\README.txt',
    'licenses\MICROSOFT-DOTNET-LIBRARY-LICENSE.txt',
    'licenses\MICROSOFT-WINDOWS-SDK-LICENSE.txt'
)
$required = if ($PrivateDiagnosisOnly) {
    @('Revifox.App.exe', 'Revifox.Probes.exe') + $licenseFiles
} else {
    @('Revifox.App.exe', 'Revifox.Probes.exe', 'Revifox.Watcher.exe', 'Revifox.Engine.Host.exe', 'task\RevifoxWatcherTask.xml') + $licenseFiles
}
foreach ($req in $required) {
    $p = Join-Path $stageDir $req
    if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
        throw "Required staged artifact missing: $req"
    }
}

Write-Host "5/6 Creating compressed portable archive (diagnosis-only mode outside Program Files)..."
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
if (-not $SkipZip) { Compress-Archive -Path (Join-Path $stageDir '*') -DestinationPath $zipPath -CompressionLevel Optimal -Force }

Write-Host "6/6 Computing SHA-256 checksums and CycloneDX 1.5 SBOM..."
$stageFiles = @(Get-ChildItem -LiteralPath $stageDir -Recurse -File | Sort-Object FullName)
$uncompressedBytes = ($stageFiles | Measure-Object Length -Sum).Sum
$zipBytes = if ($SkipZip) { 0 } else { (Get-Item -LiteralPath $zipPath).Length }

$sumLines = New-Object System.Collections.Generic.List[string]
$zipHash = if ($SkipZip) { 'none' } else { (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant() }
if (-not $SkipZip) { $sumLines.Add("$zipHash  Revifox-portable-$Runtime.zip") }

foreach ($exe in @('Revifox.App.exe', 'Revifox.Probes.exe', 'Revifox.Watcher.exe', 'Revifox.Engine.Host.exe', 'e_sqlite3.dll')) {
    $fp = Join-Path $stageDir $exe
    if (Test-Path -LiteralPath $fp -PathType Leaf) {
        $h = (Get-FileHash -LiteralPath $fp -Algorithm SHA256).Hash.ToLowerInvariant()
        $sumLines.Add("$h  stage/$exe")
    }
}
[System.IO.File]::WriteAllLines($sumsPath, $sumLines, (New-Object System.Text.UTF8Encoding($false)))

# Generate CycloneDX 1.5 JSON SBOM: what actually ships (from the staged deps.json files) plus the pinned build tool (threat T13).
# shortcut: the Native AOT watcher and probes have no deps.json; their packages are a subset of the app's. Revisit if they gain their own.
$libraries = @{}
foreach ($deps in Get-ChildItem -LiteralPath $stageDir -File -Filter '*.deps.json') {
    foreach ($lib in (Get-Content -Raw -LiteralPath $deps.FullName | ConvertFrom-Json).libraries.PSObject.Properties) {
        if ($lib.Value.type -in 'package', 'runtimepack') { $libraries[$lib.Name] = $true }
    }
}
if ($libraries.Count -eq 0) { throw 'No shipped libraries found in the staged deps.json files.' }
$components = @()
foreach ($key in $libraries.Keys | Sort-Object) {
    $name, $version = $key -split '/', 2
    $name = $name -replace '^runtimepack\.', ''
    $components += [ordered]@{
        type    = 'library'
        name    = $name
        version = $version
        purl    = "pkg:nuget/$name@$version"
    }
}
$toolManifestPath = Join-Path $repoRoot '.config\dotnet-tools.json'
if (-not (Test-Path -LiteralPath $toolManifestPath)) {
    $toolManifestPath = Join-Path $repoRoot 'dotnet-tools.json'
}
if (Test-Path -LiteralPath $toolManifestPath) {
    $toolJson = Get-Content -LiteralPath $toolManifestPath -Raw | ConvertFrom-Json
    foreach ($prop in $toolJson.tools.PSObject.Properties) {
        $components += [ordered]@{
            type    = 'application'
            name    = [string]$prop.Name
            version = [string]$prop.Value.version
            purl    = "pkg:nuget/$($prop.Name)@$($prop.Value.version)"
        }
    }
}
$sbom = [ordered]@{
    bomFormat    = 'CycloneDX'
    specVersion  = '1.5'
    version      = 1
    metadata     = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString('o')
        component = [ordered]@{
            type    = 'application'
            name    = 'Revifox'
            version = "$ProductVersion+$gitSha"
        }
    }
    components   = $components
}
$sbomJson = $sbom | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($sbomPath, $sbomJson, (New-Object System.Text.UTF8Encoding($false)))

$summaryLines = @(
    "Commit           : $gitSha"
    "ProductVersion   : $ProductVersion"
    "Profile          : $(if ($PrivateDiagnosisOnly) { 'ScanAndDiagnose' } else { 'FullEngine' })"
    "Configuration    : $Configuration ($Runtime)"
    "File count       : $($stageFiles.Count)"
    ("Uncompressed MiB : {0:N2}" -f ($uncompressedBytes / 1MB))
)
if (-not $SkipZip) { $summaryLines += ("Portable ZIP MiB : {0:N2}" -f ($zipBytes / 1MB)), "Portable SHA-256 : $zipHash" }
[System.IO.File]::WriteAllLines($summaryPath, $summaryLines, (New-Object System.Text.UTF8Encoding($false)))
$summaryLines | ForEach-Object { Write-Host $_ }
