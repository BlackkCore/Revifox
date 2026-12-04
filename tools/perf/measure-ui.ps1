<#
.SYNOPSIS
  Measures the Revifox app start time and memory against the spec section 10 targets.
.DESCRIPTION
  Launches the published app -Runs times with REVIFOX_MEASURE_STARTUP pointing at a timing file.
  On its first ContentRendered the app appends "renderedMs=<n> workingSetMB=<n> privateMB=<n>" to
  that file and exits. renderedMs is the time from process start (Process.StartTime) to the first
  ContentRendered; MB are MiB (1048576 bytes). The real window is shown briefly on each run.
  Run 1 (the first launch after a publish: cold disk cache, antivirus scan of new binaries) is
  reported separately from the warm runs 2..N. PASS/MISS: warm start (median of runs 2..N)
  <= 1500 ms and worst working set over all runs <= 150 MiB; private bytes are only reported.
  Fails (exit 4) if a run does not exit within 30 s (the process is killed), exits non-zero, or
  writes no timing line.
  Safety: the only file the script ever deletes is its own timing file,
  $env:TEMP\revifox-perf-ui\timing.txt. It never deletes directories and never writes elsewhere.
  The app opens its database read-only (SQLite may create -shm/-wal sidecars beside it). REVIFOX_DB defaults to a path that does not exist (the empty
  "no measurements yet" state, no chart is drawn); pass -Database to measure another database file,
  e.g. one with boots to include a rendered chart. A -Database under %LOCALAPPDATA%\Revifox-dev
  (the real dev database) is refused.
.EXAMPLE
  .\measure-ui.ps1 -Exe <repo>\src\Revifox.App\bin\Release\net10.0-windows\win-x64\publish\Revifox.App.exe -Runs 4
#>
# No [CmdletBinding()] / [Parameter()] on purpose (see measure-watcher.ps1): common parameters would add
# aliases that can collide with ours. Validation is done by hand below.
param([string]$Exe, [int]$Runs = 4, [string]$Database, [string]$Arguments)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Exe -or $Runs -lt 1 -or $Runs -gt 50) {
    [Console]::Error.WriteLine('Usage: measure-ui.ps1 -Exe <path to Revifox.App.exe> [-Runs 1..50] [-Database <path>] [-Arguments <command line>]'); exit 1
}
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { [Console]::Error.WriteLine('Exe not found.'); exit 1 }
$Exe = (Resolve-Path -LiteralPath $Exe).Path

$perfDir = Join-Path $env:TEMP 'revifox-perf-ui'
$timingFile = Join-Path $perfDir 'timing.txt'

if ($Database) {
    $Database = [System.IO.Path]::GetFullPath($Database)
    if ($env:LOCALAPPDATA) {
        $protected = [System.IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'Revifox-dev')).TrimEnd('\')
        if ($Database.Equals($protected, 'OrdinalIgnoreCase') -or $Database.StartsWith($protected + '\', 'OrdinalIgnoreCase')) {
            [Console]::Error.WriteLine('Refusing -Database under the dev database folder.'); exit 1
        }
    }
} else {
    $Database = Join-Path $perfDir 'no-such-database.db'
    if (Test-Path -LiteralPath $Database) { [Console]::Error.WriteLine('Unexpected file at the default missing-database path; pass -Database.'); exit 1 }
}

$MaxWarmStartMs = 1500.0; $MaxWorkingSetMb = 150.0
$RunTimeoutSec = 30

if (-not (Test-Path -LiteralPath $perfDir -PathType Container)) { New-Item -ItemType Directory -Path $perfDir -Force | Out-Null }

Write-Host "Exe     : <publish>\$(Split-Path -Leaf $Exe)"
Write-Host "Database: $(if (Test-Path -LiteralPath $Database -PathType Leaf) { 'given file (read-only use)' } else { 'missing file (empty state, no chart)' })"
Write-Host "Runs    : $Runs"
Write-Host ''

$results = @()
$failed = $false
for ($i = 1; $i -le $Runs; $i++) {
    # The one file this script deletes: its own timing file.
    if (Test-Path -LiteralPath $timingFile -PathType Leaf) { Remove-Item -LiteralPath $timingFile -Force }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.UseShellExecute = $false
    if ($Arguments) { $psi.Arguments = $Arguments }
    $psi.EnvironmentVariables['REVIFOX_MEASURE_STARTUP'] = $timingFile
    $psi.EnvironmentVariables['REVIFOX_DB'] = $Database

    $p = [System.Diagnostics.Process]::Start($psi)
    $status = 'ok'
    try {
        if (-not $p.WaitForExit($RunTimeoutSec * 1000)) {
            $status = 'TIMEOUT'
            try { $p.Kill() } catch { }
            $p.WaitForExit(5000) | Out-Null
        } elseif ($p.ExitCode -ne 0) {
            $status = "EXIT$($p.ExitCode)"
        }
    } finally { $p.Dispose() }

    $line = $null
    if (Test-Path -LiteralPath $timingFile -PathType Leaf) { $line = @(Get-Content -LiteralPath $timingFile)[-1] }
    $m = if ($line) { [regex]::Match($line, '^renderedMs=(\d+) workingSetMB=([\d.]+) privateMB=([\d.]+)(?: peakWorkingSetMB=([\d.]+))?(?: screensWorkingSetMB=([\d.]+) screensPeakMB=([\d.]+))?$') } else { $null }
    if ($status -eq 'ok' -and (-not $m -or -not $m.Success)) { $status = 'NO-TIMING-LINE' }

    if ($status -ne 'ok') {
        Write-Host ("run {0}: FAILED ({1})" -f $i, $status)
        $failed = $true
        break
    }
    $results += [pscustomobject]@{
        Run = $i
        Kind = $(if ($i -eq 1) { 'first' } else { 'warm' })
        RenderedMs = [double]$m.Groups[1].Value
        WorkingSetMB = [double]::Parse($m.Groups[2].Value, [System.Globalization.CultureInfo]::InvariantCulture)
        PrivateMB = [double]::Parse($m.Groups[3].Value, [System.Globalization.CultureInfo]::InvariantCulture)
        ScreensMB = $(if ($m.Groups[5].Success) { [double]::Parse($m.Groups[5].Value, [System.Globalization.CultureInfo]::InvariantCulture) } else { [double]::NaN })
        ScreensPeakMB = $(if ($m.Groups[6].Success) { [double]::Parse($m.Groups[6].Value, [System.Globalization.CultureInfo]::InvariantCulture) } else { [double]::NaN })
        PeakMB = $(if ($m.Groups[4].Success) { [double]::Parse($m.Groups[4].Value, [System.Globalization.CultureInfo]::InvariantCulture) } else { [double]::NaN })
    }
}
if (Test-Path -LiteralPath $timingFile -PathType Leaf) { Remove-Item -LiteralPath $timingFile -Force }

if ($failed) { Write-Host 'FAILED: no PASS/MISS verdict is valid.'; exit 4 }

$results | Format-Table Run, Kind, RenderedMs, WorkingSetMB, PrivateMB, PeakMB, ScreensMB, ScreensPeakMB -AutoSize

# Read-only size sums (no deletion anywhere near these lines).
$publishBytes = (Get-ChildItem -LiteralPath (Split-Path -Parent $Exe) -Recurse -File | Measure-Object Length -Sum).Sum
$pdbFiles = @(Get-ChildItem -LiteralPath (Split-Path -Parent $Exe) -Recurse -File -Filter '*.pdb')
$pdbBytes = if ($pdbFiles.Count -gt 0) { ($pdbFiles | Measure-Object Length -Sum).Sum } else { 0 }
Write-Host ('publish folder: {0:N1} MiB uncompressed ({1:N1} MiB without .pdb files)' -f ($publishBytes / 1MB), (($publishBytes - $pdbBytes) / 1MB))
Write-Host ('first run (run 1): {0} ms rendered, working set {1} MiB, private {2} MiB' -f $results[0].RenderedMs, $results[0].WorkingSetMB, $results[0].PrivateMB)

$warm = @($results | Where-Object { $_.Run -gt 1 })
if ($warm.Count -gt 0) {
    $sorted = @($warm | ForEach-Object { $_.RenderedMs } | Sort-Object)
    $mid = [int][math]::Floor($sorted.Count / 2)
    $median = if ($sorted.Count % 2 -eq 1) { $sorted[$mid] } else { ($sorted[$mid - 1] + $sorted[$mid]) / 2 }
    Write-Host ('warm (runs 2..{0}): median {1} ms, min {2} ms, max {3} ms' -f $Runs, $median, $sorted[0], $sorted[-1])
    Write-Host ('{0,-5} warm start (median)        = {1} ms (target <= {2} ms)' -f $(if ($median -le $MaxWarmStartMs) { 'PASS' } else { 'MISS' }), $median, $MaxWarmStartMs)
} else {
    Write-Host 'warm start: n/a (use -Runs 2 or more)'
}
$worstWs = ($results | Measure-Object WorkingSetMB -Maximum).Maximum
$worstPrivate = ($results | Measure-Object PrivateMB -Maximum).Maximum
Write-Host ('{0,-5} working set (worst of {1}) = {2} MiB (target <= {3} MiB)' -f $(if ($worstWs -le $MaxWorkingSetMb) { 'PASS' } else { 'MISS' }), $Runs, $worstWs, $MaxWorkingSetMb)
Write-Host ('info  private bytes (worst of {0}) = {1} MiB' -f $Runs, $worstPrivate)
$worstPeak = ($results | Where-Object { -not [double]::IsNaN($_.PeakMB) } | Measure-Object PeakMB -Maximum).PSObject.Properties['Maximum']?.Value
$worstScreens = ($results | Where-Object { -not [double]::IsNaN($_.ScreensPeakMB) } | Measure-Object ScreensPeakMB -Maximum).PSObject.Properties['Maximum']?.Value
if ($null -ne $worstScreens) { Write-Host ('{0,-5} working set after visiting all eight screens, worst peak of {1} = {2} MiB (target <= {3} MiB)' -f $(if ($worstScreens -le $MaxWorkingSetMb) { 'PASS' } else { 'MISS' }), $Runs, $worstScreens, $MaxWorkingSetMb) }
if ($null -ne $worstPeak) { Write-Host ('info  peak working set over the whole run (worst of {0}) = {1} MiB' -f $Runs, $worstPeak) }
Write-Host 'renderedMs = process start to first ContentRendered; MiB = 1048576 bytes.'
