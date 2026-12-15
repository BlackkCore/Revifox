<#
.SYNOPSIS
  Builds the Revifox Portable-Only Windows 11 x64 ZIP distribution (Revifox-<version>-win-x64.zip) and SHA256SUMS.txt.
.DESCRIPTION
  Publishes a self-contained ProductionRelease build of Revifox.App, includes all required
  GPL-3.0-only license notices, strips all .pdb symbols, verifies zero build-machine path leaks, and emits ONLY
  Revifox-<version>-win-x64.zip and SHA256SUMS.txt. Never generates an Installer EXE.
#>
param(
    [string]$ProductVersion = (& (Join-Path $PSScriptRoot 'product-version.ps1')),
    [string]$OutRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $OutRoot) { $OutRoot = Join-Path $repo "artifacts\release-v$ProductVersion" }
$OutRoot = [IO.Path]::GetFullPath($OutRoot)

$stageDir = Join-Path $OutRoot "Revifox-$ProductVersion-win-x64"
$zipName = "Revifox-$ProductVersion-win-x64.zip"
$zipPath = Join-Path $OutRoot $zipName
$sumsPath = Join-Path $OutRoot 'SHA256SUMS.txt'

if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
New-Item -ItemType Directory -Force $stageDir | Out-Null

# Locate dotnet 10 SDK (user-local or system PATH)
$userDotnet = Join-Path $env:USERPROFILE '.dotnet'
if (Test-Path -LiteralPath (Join-Path $userDotnet 'dotnet.exe')) {
    $env:PATH = "$userDotnet;$env:PATH"
}
$vs = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer"
if (Test-Path -LiteralPath $vs) { $env:PATH = "$vs;$env:PATH" }

$core = ($ProductVersion -split '-')[0]
Push-Location $repo
try {
    & dotnet publish src/Revifox.App/Revifox.App.csproj `
        -c Release -r win-x64 --self-contained true `
        -warnaserror -m:1 --disable-build-servers `
        -p:RestoreLockedMode=true `
        -p:ProductionRelease=true `
        -p:DebugType=none `
        -p:DebugSymbols=false `
        "-p:Version=$ProductVersion" `
        "-p:FileVersion=$core.0" `
        "-p:AssemblyVersion=$core.0" `
        -o $stageDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE." }
}
finally {
    Pop-Location
}

# Remove any stray PDB symbols so production portable ZIP ships zero debug files
Get-ChildItem -LiteralPath $stageDir -Recurse -File -Filter '*.pdb' | Remove-Item -Force

# Include required GPL-3.0-only license and third-party notices
foreach ($doc in 'LICENSE', 'LICENSE-EXCEPTION.txt', 'THIRD-PARTY-NOTICES.txt') {
    Copy-Item -LiteralPath (Join-Path $repo $doc) -Destination $stageDir -Force
}
$licensesOut = (New-Item -ItemType Directory -Force (Join-Path $stageDir 'licenses')).FullName
Copy-Item -Path (Join-Path $repo 'licenses\*.txt') -Destination $licensesOut -Force

# Verify required files are present
foreach ($req in 'Revifox.App.exe', 'e_sqlite3.dll', 'fa\Revifox.App.resources.dll', 'LICENSE', 'LICENSE-EXCEPTION.txt', 'THIRD-PARTY-NOTICES.txt') {
    if (-not (Test-Path -LiteralPath (Join-Path $stageDir $req))) {
        throw "Portable staging directory is missing required file: $req"
    }
}

# Verify zero .pdb files and zero build-machine path leaks in Revifox binaries
$pdbs = @(Get-ChildItem -LiteralPath $stageDir -Recurse -File -Filter '*.pdb')
if ($pdbs.Count -gt 0) { throw "Unexpected PDB files in portable layout: $($pdbs.Name -join ', ')" }

$latin1 = [Text.Encoding]::GetEncoding('iso-8859-1')
$leaks = @(Get-ChildItem -LiteralPath $stageDir -Recurse -File -Include 'Revifox*.exe', 'Revifox*.dll' |
    Where-Object { $latin1.GetString([IO.File]::ReadAllBytes($_.FullName)).IndexOf($repo, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
if ($leaks.Count -gt 0) { throw "Build machine path leaked into: $($leaks.Name -join ', ')" }

# Verify no installer EXE is emitted
$installers = @(Get-ChildItem -LiteralPath $stageDir -Recurse -File -Filter '*Setup*.exe')
if ($installers.Count -gt 0) { throw "Portable distribution must not contain an installer EXE." }

Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Compression.ZipFile]::CreateFromDirectory($stageDir, $zipPath, [IO.Compression.CompressionLevel]::Optimal, $false)
Remove-Item -LiteralPath $stageDir -Recurse -Force

$sha = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$utf8 = New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText($sumsPath, "$sha  $zipName`n", $utf8)

Write-Host "Built portable ZIP: $zipPath"
Write-Host "SHA-256: $sha"
