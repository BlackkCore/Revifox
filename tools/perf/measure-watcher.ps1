<#
.SYNOPSIS
  Measures the Revifox watcher footprint against the spec section 10 targets.
.DESCRIPTION
  Runs the watcher exe -Runs times against the database file given by -Db. Pass a
  path to a database file you do not need: at the start of every invocation the
  script deletes exactly three files, <Db>, <Db>-wal and <Db>-shm (never a
  directory), so run 1 includes database creation; runs 2..N are steady state.
  The parent directory is created if missing. -Db must resolve to a path under %TEMP%
  (checked on the full path, ordinal, case-insensitive); anything else, including the real
  dev database folder and any repository path, is refused with exit 1 before anything is
  created, deleted or started.
  A run that exceeds the 30 s deadline is killed and reported as FAILED (exit 4). Per run it records wall time,
  CPU time (TotalProcessorTime), peak working set (PeakWorkingSet64), and bytes
  written. "Bytes written" is the size delta of db + -wal + -shm before vs after
  the run (floored at 0), NOT an I/O counter; the process I/O write bytes
  (GetProcessIoCounters) are reported separately as io-write. PASS/MISS is
  computed on the worst run. Does not elevate; run it as whoever you want to measure.
.EXAMPLE
  .\measure-watcher.ps1 -Exe <repo>\src\Revifox.Watcher\bin\Release\net10.0-windows\win-x64\publish\Revifox.Watcher.exe -Db <temp>\revifox-perf\m.db -Runs 5
#>
# No [CmdletBinding()] / [Parameter()] on purpose: either makes the script "advanced", which adds
# common parameters whose -Db alias (Debug) collides with -Db. Validation is done by hand below.
param([string]$Exe, [string]$Db, [int]$Runs = 5)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Exe -or -not $Db -or $Runs -lt 1 -or $Runs -gt 100) {
    [Console]::Error.WriteLine('Usage: measure-watcher.ps1 -Exe <path> -Db <path> [-Runs 1..100]'); exit 1
}

# The ONE safety rule: this script deletes <Db>, <Db>-wal and <Db>-shm, so -Db must live under %TEMP%.
# [char]92 is a backslash, written this way so a tool or editor cannot silently drop it from the file.
$bs = [string][char]92
$Db = [System.IO.Path]::GetFullPath($Db)
$tempRoot = if ($env:TEMP) { [System.IO.Path]::GetFullPath($env:TEMP).TrimEnd([char]92) + $bs } else { $null }
if (-not $tempRoot -or -not $Db.StartsWith($tempRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
    [Console]::Error.WriteLine('Refusing -Db: it must be a file under %TEMP% (this script deletes it).'); exit 1
}
$dbShown = '<temp>' + $bs + $Db.Substring($tempRoot.Length)

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { [Console]::Error.WriteLine('Exe not found.'); exit 1 }
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$dbDir = Split-Path -Parent $Db
if (Test-Path -LiteralPath $Db -PathType Container) { [Console]::Error.WriteLine('-Db must be a file path, not a directory.'); exit 1 }

# spec section 10 targets
$MaxCpuSec = 2.0; $MaxPeakMb = 30.0; $MaxWrittenMb = 1.0
$RunTimeoutSec = 30   # a hung watcher is killed after this and the run is FAILED

if (-not ('RevifoxPerf.Io' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace RevifoxPerf {
  [StructLayout(LayoutKind.Sequential)]
  public struct IO_COUNTERS {
    public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
    public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
  }
  public static class Io {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessIoCounters(IntPtr h, out IO_COUNTERS c);
    public static long WriteBytes(IntPtr h) {
      IO_COUNTERS c;
      return GetProcessIoCounters(h, out c) ? (long)c.WriteTransferCount : -1;
    }
  }
}
'@
}

function Get-DbBytes([string]$path) {
    $sum = 0L
    foreach ($f in @($path, "$path-wal", "$path-shm")) {
        if (Test-Path -LiteralPath $f) { $sum += (Get-Item -LiteralPath $f).Length }
    }
    $sum
}

# Delete only the three database files (no directory deletes): run 1 therefore includes database creation.
foreach ($f in @($Db, "$Db-wal", "$Db-shm")) {
    if (Test-Path -LiteralPath $f -PathType Leaf) { Remove-Item -LiteralPath $f -Force }
}
if (-not (Test-Path -LiteralPath $dbDir -PathType Container)) { New-Item -ItemType Directory -Path $dbDir -Force | Out-Null }

Write-Host "Exe : <publish>$bs$(Split-Path -Leaf $Exe)"
Write-Host "Db  : $dbShown (db, -wal, -shm deleted first; run 1 includes database creation)"
Write-Host "Runs: $Runs"
Write-Host ''

$results = @()
for ($i = 1; $i -le $Runs; $i++) {
    $before = Get-DbBytes $Db
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.Arguments = '--db "' + $Db + '"'
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $p = [System.Diagnostics.Process]::Start($psi)
    $peak = 0L; $cpu = [TimeSpan]::Zero; $io = -1L; $timedOut = $false; $cpuOk = $false
    # Async reads so a chatty child can never block on a full pipe while we poll.
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    try {
        # Sample until exit; the handle stays open until Dispose, so the last
        # reads after exit still work. Keep the max / last good value.
        while ($true) {
            $exited = $p.HasExited
            try { $p.Refresh(); if ($p.PeakWorkingSet64 -gt $peak) { $peak = $p.PeakWorkingSet64 } } catch { }
            try { $c = $p.TotalProcessorTime; $cpuOk = $true; if ($c -gt $cpu) { $cpu = $c } } catch { }
            try { $w = [RevifoxPerf.Io]::WriteBytes($p.Handle); if ($w -gt $io) { $io = $w } } catch { }
            if ($exited) { break }
            if ($sw.Elapsed.TotalSeconds -gt $RunTimeoutSec) {
                $timedOut = $true
                try { $p.Kill() } catch { }
                $p.WaitForExit(5000) | Out-Null
                break
            }
            Start-Sleep -Milliseconds 10
        }
        $sw.Stop()
        $out = if ($outTask.Wait(5000)) { $outTask.Result.Trim() } else { '' }
        $err = if ($errTask.Wait(5000)) { $errTask.Result.Trim() } else { '' }
        $exit = if ($timedOut) { 'TIMEOUT' } else { $p.ExitCode }
    } finally { $p.Dispose() }

    $after = Get-DbBytes $Db
    $results += [pscustomobject]@{
        Run        = $i
        Kind       = $(if ($i -eq 1) { 'create' } else { 'steady' })
        ExitCode   = $exit
        WallMs     = [math]::Round($sw.Elapsed.TotalMilliseconds, 0)
        CpuOk      = $cpuOk
        CpuMs      = [math]::Round($cpu.TotalMilliseconds, 0)
        PeakMB     = [math]::Round($peak / 1MB, 1)
        WrittenKB  = [math]::Round([math]::Max(0, $after - $before) / 1KB, 1)
        DbAfterKB  = [math]::Round($after / 1KB, 1)
        IoWriteKB  = $(if ($io -ge 0) { [math]::Round($io / 1KB, 1) } else { -1 })
        Stdout     = $out
        Stderr     = $err
    }
}

$results | Format-Table Run, Kind, ExitCode, WallMs, CpuMs, PeakMB, WrittenKB, DbAfterKB, IoWriteKB -AutoSize
foreach ($r in $results) { Write-Host ("run {0} stdout: {1}{2}" -f $r.Run, $r.Stdout, $(if ($r.Stderr) { "  | stderr: $($r.Stderr)" } else { '' })) }
Write-Host ''
Write-Host 'WrittenKB = db+wal+shm size delta (not an I/O counter). IoWriteKB = process WriteTransferCount (-1 = unavailable).'

$failed = @($results | Where-Object { $_.ExitCode -eq 'TIMEOUT' })
if ($failed.Count -gt 0) {
    Write-Host ('FAILED: run(s) {0} exceeded {1} s and were killed; no PASS/MISS verdict is valid.' -f (($failed | ForEach-Object { $_.Run }) -join ','), $RunTimeoutSec)
    exit 4
}

$steady = @($results | Where-Object { $_.Run -gt 1 })
if ($steady.Count -gt 0) {
    Write-Host ('creation (run 1): cpu {0} ms, peak {1} MB, written {2} KB, io-write {3} KB' -f $results[0].CpuMs, $results[0].PeakMB, $results[0].WrittenKB, $results[0].IoWriteKB)
    Write-Host ('steady max (runs 2..{0}): cpu {1} ms, peak {2} MB, written {3} KB, io-write {4} KB' -f $Runs,
        ($steady | Measure-Object CpuMs -Maximum).Maximum, ($steady | Measure-Object PeakMB -Maximum).Maximum,
        ($steady | Measure-Object WrittenKB -Maximum).Maximum, ($steady | Measure-Object IoWriteKB -Maximum).Maximum)
    Write-Host ''
}

$worstCpu = ($results | Measure-Object CpuMs -Maximum).Maximum / 1000.0
$worstPeak = ($results | Measure-Object PeakMB -Maximum).Maximum
$worstWritten = ($results | Measure-Object WrittenKB -Maximum).Maximum / 1024.0
function Show-Verdict($name, $worst, $limit, $unit) {
    Write-Host ('{0,-5} {1,-24} worst of {2} = {3:N3} {4} (target <= {5} {4})' -f $(if ($worst -le $limit) { 'PASS' } else { 'MISS' }), $name, $Runs, $worst, $unit, $limit)
}
Show-Verdict 'CPU time' $worstCpu $MaxCpuSec 's'
Show-Verdict 'Peak working set' $worstPeak $MaxPeakMb 'MB'
Show-Verdict 'Bytes written (size delta)' $worstWritten $MaxWrittenMb 'MB'

# Sanity: implausible readings mean the sampling is broken, not that the watcher is free.
# (CPU of 0 ms is legitimate when the run used less than one ~15.6 ms clock tick; only a failed read is an error.)
if (@($results | Where-Object { -not $_.CpuOk -or $_.PeakMB -le 0 }).Count -gt 0) {
    Write-Warning 'Implausible reading (CPU read failed or peak = 0): sampling failed for at least one run.'
    exit 3
}
