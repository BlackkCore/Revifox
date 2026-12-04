<#
.SYNOPSIS
  Compiles the Revifox per-machine MSI (x64 by default, arm64 with -Runtime win-arm64) using the repo-pinned local WiX v5 CLI tool (M7-3 / D4).
.DESCRIPTION
  Compiles installer/wix/Revifox.wxs from a staged payload created by tools/packaging/build-package.ps1.
  Uses the pinned local WiX CLI from .config/dotnet-tools.json ('dotnet tool run wix') so no global host install is needed.
  Production Authenticode signing remains strictly opt-in via -CertThumbprint (owner decision D4).
#>
param(
    [Parameter(Mandatory = $true)][string]$StageDir,
    [Parameter(Mandatory = $true)][string]$OutMsi,
    [string]$ProductVersion,
    # The folder-check DLL build-package.ps1 publishes next to the stage.
    [string]$SetupActionsDll = (Join-Path (Split-Path -Parent $StageDir) 'setup\Revifox.SetupActions.dll'),
    [string]$CertThumbprint,
    [string]$PfxPath,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$EnableTimestamp,
    [switch]$AllowUnsignedForLocalTest,
    [ValidateSet('win-x64', 'win-arm64')][string]$Runtime = 'win-x64'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $StageDir -PathType Container)) {
    throw "StageDir not found: $StageDir"
}
$StageDir = (Resolve-Path -LiteralPath $StageDir).Path
$OutMsi = [System.IO.Path]::GetFullPath($OutMsi)
if (-not (Test-Path -LiteralPath $SetupActionsDll -PathType Leaf)) { throw "Setup actions DLL not found: $SetupActionsDll" }
$SetupActionsDll = (Resolve-Path -LiteralPath $SetupActionsDll).Path

$signing = if ($CertThumbprint) {
    @{ CertThumbprint = $CertThumbprint; TimestampUrl = $TimestampUrl }
} elseif ($PfxPath) {
    $h = @{ PfxPath = $PfxPath; TimestampUrl = $TimestampUrl }
    if ($EnableTimestamp) { $h.EnableTimestamp = $true }
    $h
} else { $null }
if (-not $signing -and -not $AllowUnsignedForLocalTest) {
    throw "Refusing to build an unsigned release MSI without -CertThumbprint or -PfxPath (owner decision D4). Pass -AllowUnsignedForLocalTest only for unsigned local builds."
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$wxsPath = Join-Path $repoRoot 'installer\wix\Revifox.wxs'
$ProductVersion = & (Join-Path $PSScriptRoot 'product-version.ps1') -Version $ProductVersion
$coreVersion = ($ProductVersion -split '-')[0]

$sign = Join-Path $PSScriptRoot 'sign-files.ps1'
if ($signing) {
    & $sign @signing -Stage $StageDir
    & $sign @signing -Files $SetupActionsDll
}

$outDir = Split-Path -Parent $OutMsi
if ($outDir -and -not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

Push-Location $repoRoot
try {
    dotnet tool restore --verbosity quiet
    if ($LASTEXITCODE -ne 0) { throw "dotnet tool restore failed with exit code $LASTEXITCODE" }

    $wixVersion = (& dotnet tool run wix -- --version).Trim()
    Write-Host "Using pinned local WiX CLI: $wixVersion"

    # The wizard dialogs come from the WiX UI extension, pinned to the CLI's version.
    $uiExtension = "WixToolset.UI.wixext/$($wixVersion -replace '\+.*', '')"
    & dotnet tool run wix -- extension add $uiExtension
    if ($LASTEXITCODE -ne 0) { throw "wix extension add failed with exit code $LASTEXITCODE" }

    & dotnet tool run wix -- build $wxsPath (Join-Path $repoRoot 'installer\wix\RevifoxUI.wxs') -ext $uiExtension -culture en-US `
        -d "ArtDir=$(Join-Path $repoRoot 'installer\wix')" -d "SetupActionsDll=$SetupActionsDll" -arch ($Runtime -replace '^win-', '') -wx -d "StageDir=$StageDir" -d "ProductVersion=$coreVersion" -d "SemVer=$ProductVersion" -d "IconFile=$(Join-Path $repoRoot 'assets\branding\revifox.ico')" -o $OutMsi
    if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }
}
finally {
    Pop-Location
}

if ($signing) { & $sign @signing -Files $OutMsi }

$msiItem = Get-Item -LiteralPath $OutMsi
$msiHash = (Get-FileHash -LiteralPath $OutMsi -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Host "Built MSI      : $OutMsi"
Write-Host ("MSI Size (MiB) : {0:N2}" -f ($msiItem.Length / 1MB))
Write-Host "ProductVersion : $ProductVersion"
Write-Host "SHA-256        : $msiHash"
Write-Host "Signed         : $([bool]$signing)"
