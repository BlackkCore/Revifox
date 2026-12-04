<#
.SYNOPSIS
  Stops a packaging run early, before anything is removed, when this PC cannot link the Native AOT probes and watcher for -Runtime.
  There is deliberately no non-AOT fallback: the responsiveness probe times process start-up, so a JIT build would change what it measures.
#>
param([Parameter(Mandatory = $true)][ValidateSet('win-x64', 'win-arm64')][string]$Runtime)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$component = if ($Runtime -eq 'win-arm64') { 'Microsoft.VisualStudio.Component.VC.Tools.ARM64' } else { 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' }
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path -LiteralPath $vswhere)) { throw "Visual Studio Build Tools are not installed; $Runtime needs the component $component." }
if (-not (& $vswhere -latest -products * -requires $component -property installationPath)) {
    throw "$Runtime cannot be built on this PC: the Visual Studio component $component is not installed (Visual Studio Installer > Modify > Individual components)."
}
