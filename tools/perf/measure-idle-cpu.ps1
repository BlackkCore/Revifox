<#
.SYNOPSIS
  Measures the idle CPU of the Revifox UI: launches it, lets it settle, then reports the CPU time it used over a quiet window.
.DESCRIPTION
  Evidence for "idle CPU 0" (spec section 8: nothing animates at idle). The app is started with the given arguments and left alone (no input is sent).
  After -SettleSeconds the script samples Process.TotalProcessorTime, waits -WindowSeconds, samples again and prints the CPU time used in the window,
  that as a percentage of ONE core and of the whole machine, and the working set (MiB, 1048576 bytes). The process is closed at the end.
  Writes nothing. The database path should point at a missing file or a throwaway database, never the real dev database.
.EXAMPLE
  .\measure-idle-cpu.ps1 -Exe <publish>\Revifox.App.exe -Arguments "--fixture=finding" -WindowSeconds 20
#>
param([string]$Exe, [string]$Arguments = '', [int]$SettleSeconds = 6, [int]$WindowSeconds = 20, [string]$Database)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Exe -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { [Console]::Error.WriteLine('Usage: measure-idle-cpu.ps1 -Exe <Revifox.App.exe> [-Arguments "..."] [-SettleSeconds n] [-WindowSeconds n] [-Database <file>]'); exit 1 }
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path -LiteralPath $Exe).Path
$psi.Arguments = $Arguments
$psi.UseShellExecute = $false
if ($Database) { $psi.EnvironmentVariables['REVIFOX_DB'] = $Database }
$p = [System.Diagnostics.Process]::Start($psi)
try {
    Start-Sleep -Seconds $SettleSeconds
    if ($p.HasExited) { throw 'The app exited before the measurement.' }
    $p.Refresh(); $cpu0 = $p.TotalProcessorTime; $t0 = [DateTime]::UtcNow
    Start-Sleep -Seconds $WindowSeconds
    $p.Refresh(); $cpu1 = $p.TotalProcessorTime; $t1 = [DateTime]::UtcNow
    $used = ($cpu1 - $cpu0).TotalMilliseconds; $wall = ($t1 - $t0).TotalMilliseconds
    $cores = [Environment]::ProcessorCount
    Write-Host ('CPU time used in the {0:0.0} s window: {1:0.0} ms' -f ($wall / 1000), $used)
    Write-Host ('Idle CPU: {0:0.00} % of one core, {1:0.000} % of the whole machine ({2} logical processors)' -f (100 * $used / $wall), (100 * $used / $wall / $cores), $cores)
    Write-Host ('Working set while idle: {0:0.0} MiB; threads: {1}' -f ($p.WorkingSet64 / 1MB), $p.Threads.Count)
} finally {
    if (-not $p.HasExited) { [void]$p.CloseMainWindow(); if (-not $p.WaitForExit(5000)) { $p.Kill() } }
    $p.Dispose()
}
