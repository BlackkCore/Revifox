<#
.SYNOPSIS
  Builds the self-contained M7 Windows Sandbox E2E verification bundle and generates a strictly ReadOnly,
  networking-disabled .wsb configuration (Owner Decision D1).
.DESCRIPTION
  Publishes tools/sandbox-m7/Revifox.M7SandboxLab.csproj and copies the built 1.0.0 and 1.1.0 MSIs plus
  portable ZIP from artifacts/m7 into a single read-only staging folder mapped to C:\RevifoxM7Lab inside
  Windows Sandbox. Zero writable host folders are mapped; sanitized logs are retrieved cleanly via wsb exec.
#>
[CmdletBinding()]
param(
    [string]$ArtifactsRoot = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'artifacts\m7'),
    [string]$OutRoot = (Join-Path $env:TEMP 'revifox-m7-sandbox-lab'),
    [switch]$VerifyThreeFixes,
    [switch]$VerifyUiLiveApply,
    [switch]$VerifyInteractiveUac,
    [switch]$UacCancel,
    # Install, launch and scan only: -ArtifactsRoot holds Revifox-1.0.0-x64.msi and the portable ZIP. The guest shuts itself down.
    [switch]$VerifyScanOnly,
    # The three installer checks take the signed -Msi and the public -Certificate; each guest restarts once and shuts itself down.
    # Clean default install, unsafe folders refused, scan, apply, undo, uninstall (-PortableZip too).
    [switch]$VerifyDelivery,
    # The setup wizard into a custom folder, launch, apply, uninstall with revert.
    [switch]$VerifyWizard,
    [switch]$VerifyAudit101,
    # The installed app run by a standard user; a person types an administrator password at the UAC prompt. Takes -Msi and -Certificate.
    [switch]$VerifyStandardUser,
    # The closing-review fixes: -Msi (1.0.1), -Msi100 and -Certificate. One boot, nobody needed.
    [switch]$VerifyClosing,
    [string]$MsiRc,
    [string]$Msi,
    [string]$Msi100,
    [string]$PortableZip,
    [string]$Certificate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$project = Join-Path $repoRoot 'tools\sandbox-m7\Revifox.M7SandboxLab.csproj'
$buildDir = Join-Path $OutRoot 'build'
$logSinkDir = Join-Path $OutRoot 'out'
$wsbPath = Join-Path $OutRoot 'launch-m7-sandbox-lab.wsb'

if (-not $Msi100) { $Msi100 = Join-Path $ArtifactsRoot 'Revifox-1.0.0-x64.msi' }
$msi110 = Join-Path $ArtifactsRoot 'test-upgrade\Revifox-1.1.0-x64.msi'
$legacyZip = Join-Path $ArtifactsRoot 'Revifox-portable-win-x64.zip'
if (-not (Test-Path -LiteralPath $legacyZip)) { $legacyZip = Join-Path $ArtifactsRoot 'Revifox-1.0.0-portable-win-x64.zip' }

$installerCheck = $VerifyDelivery -or $VerifyWizard -or $VerifyStandardUser -or $VerifyClosing
if ($installerCheck -and (-not $Msi -or -not $Certificate)) { throw 'This check needs -Msi and -Certificate (the public .cer).' }
if ($VerifyDelivery -and -not $PortableZip) { throw '-VerifyDelivery needs -PortableZip.' }
if (@($VerifyDelivery, $VerifyWizard, $VerifyUiLiveApply, $VerifyThreeFixes, $VerifyInteractiveUac, $VerifyScanOnly, $VerifyAudit101, $VerifyStandardUser, $VerifyClosing).Where({ $_ }).Count -gt 1) { throw "Choose one verification mode." }
if ($VerifyAudit101 -and (-not $Msi -or -not $Msi100 -or -not $PortableZip -or -not $MsiRc -or -not $Certificate)) { throw '-VerifyAudit101 needs -Msi (1.0.1), -Msi100 (1.0.0), -MsiRc (1.0.1-rc.1), -PortableZip and -Certificate.' }
$required = if ($VerifyAudit101) { @($Msi, $Msi100, $MsiRc, $PortableZip, $Certificate) } elseif ($VerifyDelivery) { @($Msi, $PortableZip, $Certificate) } elseif ($VerifyWizard -or $VerifyStandardUser) { @($Msi, $Certificate) } elseif ($VerifyClosing) { @($Msi, $Msi100, $Certificate) } elseif ($VerifyUiLiveApply -or $VerifyInteractiveUac) { @($msi100) } elseif ($VerifyScanOnly) { @($msi100, $legacyZip) } else { @($msi100, $msi110, $legacyZip) }
foreach ($req in $required) {
    if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
        throw "Required M7 artifact missing: $req"
    }
}

if (($installerCheck -or $VerifyUiLiveApply -or $VerifyInteractiveUac -or $VerifyScanOnly) -and ((Test-Path -LiteralPath $buildDir) -or (Test-Path -LiteralPath $logSinkDir))) { throw "Use a fresh OutRoot for installed UI evidence." }
if (Test-Path -LiteralPath $buildDir) {
    Remove-Item -LiteralPath $buildDir -Recurse -Force
}
if (Test-Path -LiteralPath $logSinkDir) {
    Remove-Item -LiteralPath $logSinkDir -Recurse -Force
}
New-Item -ItemType Directory -Path $buildDir -Force | Out-Null
New-Item -ItemType Directory -Path $logSinkDir -Force | Out-Null

Write-Host "Publishing self-contained M7 Windows Sandbox E2E verifier to $buildDir ..."
dotnet publish $project -c Release -r win-x64 --self-contained true -o $buildDir --nologo
if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE"
}

$msiDir = Join-Path $buildDir 'payload'
New-Item -ItemType Directory -Path $msiDir -Force | Out-Null
if ($VerifyAudit101) {
    Copy-Item -LiteralPath $Msi -Destination (Join-Path $msiDir 'Revifox-1.0.1-x64.msi') -Force
    Copy-Item -LiteralPath $Msi100 -Destination (Join-Path $msiDir 'Revifox-1.0.0-x64.msi') -Force
    Copy-Item -LiteralPath $PortableZip -Destination (Join-Path $msiDir 'Revifox-portable-win-x64.zip') -Force
    Copy-Item -LiteralPath $MsiRc -Destination (Join-Path $msiDir 'Revifox-1.0.1-rc.1-x64.msi') -Force
    Copy-Item -LiteralPath $Certificate -Destination (Join-Path $msiDir 'revifox-private-release.cer') -Force
}
elseif ($installerCheck) {
    Copy-Item -LiteralPath $Msi -Destination (Join-Path $msiDir 'new.msi')
    Copy-Item -LiteralPath $Certificate -Destination (Join-Path $msiDir 'revifox-private-release.cer')
    if ($VerifyClosing) { Copy-Item -LiteralPath $Msi100 -Destination (Join-Path $msiDir 'old.msi') }
    if ($VerifyDelivery) { Copy-Item -LiteralPath $PortableZip -Destination (Join-Path $msiDir 'portable.zip') }
    if ($VerifyWizard -or $VerifyClosing) { Copy-Item -LiteralPath (Join-Path $repoRoot 'catalog\entries') -Destination (Join-Path $msiDir 'entries') -Recurse }
}
else { Copy-Item -LiteralPath $msi100 -Destination (Join-Path $msiDir 'Revifox-1.0.0-x64.msi') -Force }
if ($VerifyScanOnly) { Copy-Item -LiteralPath $legacyZip -Destination (Join-Path $msiDir 'Revifox-portable-win-x64.zip') -Force }
elseif (!$VerifyAudit101 -and !$installerCheck -and !$VerifyUiLiveApply -and !$VerifyInteractiveUac) {
    Copy-Item -LiteralPath $msi110 -Destination (Join-Path $msiDir 'Revifox-1.1.0-x64.msi') -Force
    Copy-Item -LiteralPath $legacyZip -Destination (Join-Path $msiDir 'Revifox-portable-win-x64.zip') -Force
}

$escapedBuildDir = [System.Security.SecurityElement]::Escape($buildDir)
$escapedLogSinkDir = [System.Security.SecurityElement]::Escape($logSinkDir)
$labArgs = if ($VerifyAudit101) { ' --verify-audit-101' } elseif ($VerifyDelivery) { ' --verify-delivery' } elseif ($VerifyWizard) { ' --verify-wizard' } elseif ($VerifyStandardUser) { ' --verify-standard-user' } elseif ($VerifyClosing) { ' --verify-closing' } elseif ($VerifyInteractiveUac) { if ($UacCancel) { ' --uac-auto --uac-cancel' } else { ' --uac-auto' } } elseif ($VerifyUiLiveApply) { ' --verify-ui-live-apply &amp; shutdown.exe /s /t 2' } elseif ($VerifyThreeFixes) { ' --verify-three-fixes' } elseif ($VerifyScanOnly) { ' --verify-scan-only &amp; shutdown.exe /s /t 2' } else { '' }
# A LogonCommand's own console is hidden; this check needs the owner to read it and press Enter, so it gets a visible window.
$labStart = if ($VerifyStandardUser) { 'start "Revifox N4"' } else { '' }
$wsb = @"
<Configuration>
  <Networking>Disable</Networking>
  <ClipboardRedirection>Disable</ClipboardRedirection>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$escapedBuildDir</HostFolder>
      <SandboxFolder>C:\RevifoxM7Lab</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$escapedLogSinkDir</HostFolder>
      <SandboxFolder>C:\RevifoxM7Out</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>cmd.exe /c $labStart C:\RevifoxM7Lab\Revifox.M7SandboxLab.exe$labArgs</Command>
  </LogonCommand>
</Configuration>
"@

[System.IO.File]::WriteAllText($wsbPath, $wsb, (New-Object System.Text.UTF8Encoding($false)))

# Self-verify generated .wsb: payload strictly ReadOnly, Networking=Disable (D1), empty temp log sink only.
[xml]$parsed = Get-Content -LiteralPath $wsbPath -Raw
$folders = @($parsed.Configuration.MappedFolders.MappedFolder)
if ($folders.Count -ne 2 -or $folders[0].HostFolder -ne $buildDir -or $folders[0].ReadOnly -ne 'true' -or $folders[1].HostFolder -ne $logSinkDir) {
    throw "Generated .wsb failed mapping verification."
}
if ($parsed.Configuration.Networking -ne 'Disable') {
    throw "Generated .wsb must disable networking."
}

Write-Host "Ready."
Write-Host "  Self-contained bundle (RO): $buildDir"
Write-Host "  Sandbox config            : $wsbPath"
