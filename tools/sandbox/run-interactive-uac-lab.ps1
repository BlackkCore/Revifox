<#
.SYNOPSIS
  Interactive UAC check from an unelevated app (D1: Windows Sandbox only; payload read-only, networking and clipboard off, one empty writable evidence folder).
.DESCRIPTION
  Phase 1 (guest, UAC off as Sandbox ships it): install the MSI, provision disposable guest-only signing and a signed catalog store. The lab then turns
  UAC on IN THE GUEST ONLY and restarts the guest. Phase 2 (guest, UAC on): launches the installed app from the unelevated split token.
    -Mode Yes    (default): drives the Settings opt-in and the Review plan; an operator answers Yes to both real consent prompts; then applies and undoes one fix.
    -Mode Cancel: an operator CANCELS the engine-launch consent prompt; the lab checks that the engine host stayed off and the setting did not change.
  Each prompt waits for an operator go-file (GO-*.txt in the printed out folder) so the Sandbox window can be put in front first.
  Every run uses a fresh temp folder, and only the Sandbox session this run launched is stopped at the end. Nothing on this PC is touched; the guest is discarded.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ArtifactsRoot,   # folder holding Revifox-1.0.0-x64.msi
    [ValidateSet('Yes', 'Cancel')][string]$Mode = 'Yes',
    [string]$OutRoot = (Join-Path $env:TEMP ('revifox-uac-lab-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '-' + [guid]::NewGuid().ToString('N').Substring(0, 6))),
    [string]$EvidenceDir = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'docs\verification\rc1'),
    [int]$TimeoutMinutes = 20
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (Test-Path -LiteralPath $OutRoot) { throw "Use a fresh OutRoot; it already exists: $OutRoot" }
$buildArgs = @{ ArtifactsRoot = $ArtifactsRoot; OutRoot = $OutRoot; VerifyInteractiveUac = $true }
if ($Mode -eq 'Cancel') { $buildArgs.UacCancel = $true }
& (Join-Path $PSScriptRoot 'build-m7-sandbox-lab.ps1') @buildArgs
& (Join-Path $OutRoot 'build\Revifox.M7SandboxLab.exe') | Out-Null
if ($LASTEXITCODE -ne 4) { throw "Host guard did not refuse with exit 4 (got $LASTEXITCODE)" }

function Get-SandboxIds { @(((& wsb.exe list --raw) | ConvertFrom-Json).WindowsSandboxEnvironments | ForEach-Object { $_.Id }) }
$before = @(Get-SandboxIds)
if ($before.Count -ne 0) { throw 'An existing Windows Sandbox session is active; close it yourself first (this script never stops a session it did not launch).' }

$sink = Join-Path $OutRoot 'out'
$launcher = Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList "`"$(Join-Path $OutRoot 'launch-m7-sandbox-lab.wsb')`"" -PassThru
Write-Host "Launched Windows Sandbox (visible), mode $Mode. Out folder: $sink"
Write-Host "Waiting up to $TimeoutMinutes min for DONE.txt. When READY-*.txt appears there, put the Sandbox window in front, then create the matching GO-*.txt (for example GO-ENGINE.txt)."
$done = Join-Path $sink 'DONE.txt'
$mine = @()
try {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline -and -not (Test-Path -LiteralPath $done)) {
        Start-Sleep -Seconds 3
        $mine = @(Get-SandboxIds | Where-Object { $before -notcontains $_ })   # ids that appeared after this run's launch
    }
}
finally {
    $mine = @(Get-SandboxIds | Where-Object { $before -notcontains $_ }) + $mine | Select-Object -Unique
    foreach ($id in $mine) { try { & wsb.exe stop --id $id | Out-Null } catch { } }
    if ($launcher -and -not $launcher.HasExited) { try { $launcher.CloseMainWindow() | Out-Null } catch { } }
}
$status = if (Test-Path -LiteralPath $done) { (Get-Content -LiteralPath $done -Raw).Trim() } else { 'TIMEOUT' }
New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
$ev = Join-Path $sink 'interactive-uac-evidence.txt'
$name = if ($Mode -eq 'Cancel') { 'interactive-uac-sandbox-cancel-evidence.txt' } else { 'interactive-uac-sandbox-evidence.txt' }
if (Test-Path -LiteralPath $ev) { Copy-Item -LiteralPath $ev -Destination (Join-Path $EvidenceDir $name) -Force }
Write-Host "Interactive UAC lab status ($Mode): $status. Evidence: $(Join-Path $EvidenceDir $name)"
if ($status -ne 'PASS') { exit 1 }
