<#
.SYNOPSIS
  Verifies the fail-closed host guard (exit code 4), launches an isolated Windows Sandbox (D1: payload ReadOnly=true,
  Networking=Disable, ClipboardRedirection=Disable, empty ephemeral temp log sink), waits for all 24 real E2E checks
  to complete, archives the sanitized log under artifacts\m7\sandbox-logs\, and stops the Sandbox cleanly via wsb stop.
#>
[CmdletBinding()]
param(
    [string]$OutRoot = (Join-Path $env:TEMP 'revifox-m7-sandbox-lab'),
    [string]$LogOutDir = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'artifacts\m7\sandbox-logs'),
    [string]$LogFileName = 'm7-sandbox-e2e.txt',
    [int]$TimeoutMinutes = 12
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$labExe = Join-Path $OutRoot 'build\Revifox.M7SandboxLab.exe'
$logSinkDir = Join-Path $OutRoot 'out'
$liveLog = Join-Path $logSinkDir 'm7-sandbox-e2e.txt'
$doneFile = Join-Path $logSinkDir 'DONE.txt'
$wsb = Join-Path $OutRoot 'launch-m7-sandbox-lab.wsb'

if (-not (Test-Path -LiteralPath $labExe -PathType Leaf)) { throw "Lab exe missing: $labExe" }
if (-not (Test-Path -LiteralPath $wsb -PathType Leaf)) { throw "Sandbox .wsb missing: $wsb" }

# 1. Fail-closed host guard check (must refuse with exit code 4 and zero changes).
& $labExe
$guardRc = $LASTEXITCODE
Write-Host "Host guard exit code: $guardRc (expected 4)"
if ($guardRc -ne 4) {
    throw "Host guard did not refuse with exit code 4 (got $guardRc)"
}

# The focused UI and scan-only guests shut themselves down after writing evidence. Never attach to or stop an existing guest.
$uiLiveOnly = (Get-Content -LiteralPath $wsb -Raw) -match '--verify-ui-live-apply|--verify-scan-only'
if ($uiLiveOnly) {
    $inventory = & wsb.exe list --raw
    if ($LASTEXITCODE -ne 0) { throw "Cannot inventory Windows Sandbox sessions." }
    if (@(($inventory | ConvertFrom-Json).WindowsSandboxEnvironments).Count -ne 0) { throw "An existing Windows Sandbox session is active." }
    if (@(Get-ChildItem -LiteralPath $logSinkDir -Force).Count) { throw "The UI evidence folder must be empty." }
} else {
    try {
        $existing = (& wsb list --raw | ConvertFrom-Json).WindowsSandboxEnvironments
        foreach ($envItem in @($existing)) {
            if ($envItem.Id) { & wsb stop --id $envItem.Id 2>&1 | Out-Null }
        }
    } catch { }
}

# 2. Launch isolated Windows Sandbox so interactive WDAGUtilityAccount session runs LogonCommand cleanly.
$proc = Start-Process -FilePath 'C:\Windows\System32\WindowsSandbox.exe' -ArgumentList "`"$wsb`"" -WindowStyle Hidden -PassThru
Write-Host "Launched Windows Sandbox (PID $($proc.Id)). Waiting up to $TimeoutMinutes min for the selected checks..."

try {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 3
        if (Test-Path -LiteralPath $doneFile -PathType Leaf) {
            Start-Sleep -Seconds 1
            break
        }
    }
}
finally {
    if (!$uiLiveOnly) {
        Write-Host "Stopping Windows Sandbox cleanly via wsb stop..."
        try {
            $running = (& wsb list --raw | ConvertFrom-Json).WindowsSandboxEnvironments
            foreach ($envItem in @($running)) {
                if ($envItem.Id) { & wsb stop --id $envItem.Id 2>&1 | Out-Null }
            }
        } catch { }
        Get-Process -Name 'WindowsSandboxClient','WindowsSandbox','WindowsSandboxServer','WindowsSandboxRemoteSession' -ErrorAction SilentlyContinue |
            Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
    }
}

$captured = if (Test-Path -LiteralPath $liveLog -PathType Leaf) { Get-Content -LiteralPath $liveLog -Raw } else { '' }
$doneStatus = if (Test-Path -LiteralPath $doneFile -PathType Leaf) { (Get-Content -LiteralPath $doneFile -Raw).Trim() } else { 'TIMEOUT' }

New-Item -ItemType Directory -Path $LogOutDir -Force | Out-Null
$outFile = Join-Path $LogOutDir $LogFileName
if ($captured) {
    [System.IO.File]::WriteAllText($outFile, $captured, (New-Object System.Text.UTF8Encoding($false)))
    Write-Host "Saved M7 Sandbox E2E report to $outFile (status=$doneStatus)"
    Write-Host $captured
}

if ($doneStatus -ne 'PASS') {
    throw "M7 Windows Sandbox E2E did not pass (status=$doneStatus)."
}
