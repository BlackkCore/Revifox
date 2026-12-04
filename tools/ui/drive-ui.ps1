<#
.SYNOPSIS
  Drives the real published Revifox.App.exe with real keyboard input and logs what UI Automation reports as focused after every key.
.DESCRIPTION
  Evidence for the keyboard and focus-return checks: launches the exe, brings ITS window to the foreground, sends keys with SendKeys, and after
  each step prints the focused element (name, control type), the app's open top-level windows and whether the key changed anything.
  Safety: keys are only sent while the launched process owns the foreground window; if it does not, the script stops and sends nothing.
  It only talks to the window it started, writes only the optional log and screenshots you name, and never touches Windows settings.
  Steps (comma separated): TAB, STAB (Shift+Tab), ENTER, SPACE, ESC, UP, DOWN, LEFT, RIGHT, CTRL+n (digit), WAIT=ms, SHOT=<png path>,
  expect:<text> (fails the run if the focused element's name does not contain the text), MEM (prints the app's working set, private bytes, threads and handles).
.EXAMPLE
  .\drive-ui.ps1 -Exe <publish>\Revifox.App.exe -Arguments "--gallery" -Steps "TAB,TAB,ENTER,WAIT=500,ESC"
#>
param([string]$Exe, [string]$Arguments = '', [string]$Steps, [string]$Log, [int]$Width = 1100, [int]$Height = 860)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Exe -or -not $Steps -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { [Console]::Error.WriteLine('Usage: drive-ui.ps1 -Exe <Revifox.App.exe> -Steps "TAB,ENTER,..." [-Arguments ...] [-Log file]'); exit 1 }
Add-Type -AssemblyName System.Drawing, System.Windows.Forms, UIAutomationClient, UIAutomationTypes
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Drv {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hgt, bool repaint);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern void SwitchToThisWindow(IntPtr h, bool altTab);
}
'@
[void][Drv]::SetProcessDPIAware()
$lines = New-Object System.Collections.Generic.List[string]
function Say([string]$text) { Write-Host $text; $lines.Add($text) }

$keys = @{ TAB = '{TAB}'; STAB = '+{TAB}'; ENTER = '{ENTER}'; SPACE = ' '; ESC = '{ESC}'; UP = '{UP}'; DOWN = '{DOWN}'; LEFT = '{LEFT}'; RIGHT = '{RIGHT}' }
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path -LiteralPath $Exe).Path
$psi.Arguments = $Arguments
$psi.UseShellExecute = $false
$p = [System.Diagnostics.Process]::Start($psi)
$failed = $false
try {
    for ($i = 0; $i -lt 100 -and $p.MainWindowHandle -eq [IntPtr]::Zero; $i++) { Start-Sleep -Milliseconds 100; $p.Refresh() }
    if ($p.MainWindowHandle -eq [IntPtr]::Zero) { throw 'The window did not appear.' }
    $hwnd = $p.MainWindowHandle
    [void][Drv]::MoveWindow($hwnd, 40, 20, $Width, $Height, $true)
    Start-Sleep -Milliseconds 1500
    # An ALT tap (and, if Windows still refuses, SwitchToThisWindow) lets this process take the foreground; nothing else on the desktop is touched.
    for ($try = 0; $try -lt 6; $try++) {
        [Drv]::keybd_event(0x12, 0, 0, [UIntPtr]::Zero); [void][Drv]::SetForegroundWindow($hwnd); [Drv]::keybd_event(0x12, 0, 2, [UIntPtr]::Zero)
        if ($try -ge 2) { [Drv]::SwitchToThisWindow($hwnd, $true) }
        Start-Sleep -Milliseconds 500
        $fgNow = [Drv]::GetForegroundWindow(); $fgNowPid = 0; [void][Drv]::GetWindowThreadProcessId($fgNow, [ref]$fgNowPid)
        if ($fgNowPid -eq $p.Id) { break }
    }

    function OwnsForeground { $fg = [Drv]::GetForegroundWindow(); $fgPid = 0; [void][Drv]::GetWindowThreadProcessId($fg, [ref]$fgPid); return ($fgPid -eq $p.Id) }
    function Focused {
        try { $f = [System.Windows.Automation.AutomationElement]::FocusedElement; if ($f.Current.ProcessId -ne $p.Id) { return 'outside the app' }
              return ('"{0}" [{1}]' -f $f.Current.Name, $f.Current.LocalizedControlType) } catch { return 'unknown' }
    }
    function AppWindows {
        $cond = New-Object System.Windows.Automation.PropertyCondition([System.Windows.Automation.AutomationElement]::ProcessIdProperty, $p.Id)
        $w = [System.Windows.Automation.AutomationElement]::RootElement.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
        return (@($w | ForEach-Object { $_.Current.Name }) -join ' | ')
    }

    Say ("start: focus = {0}; windows = {1}" -f (Focused), (AppWindows))
    $n = 0
    foreach ($step in ($Steps -split ',')) {
        $step = $step.Trim(); $n++
        if ($step -like 'WAIT=*') { Start-Sleep -Milliseconds ([int]$step.Substring(5)); continue }
        if ($step -like 'SHOT=*') {
            $r = New-Object Drv+RECT; [void][Drv]::GetWindowRect($hwnd, [ref]$r); $w = $r.Right - $r.Left; $h = $r.Bottom - $r.Top
            $bmp = New-Object System.Drawing.Bitmap $w, $h; $g = [System.Drawing.Graphics]::FromImage($bmp); $hdc = $g.GetHdc()
            [void][Drv]::PrintWindow($hwnd, $hdc, 2); $g.ReleaseHdc($hdc); $g.Dispose()
            if ($Arguments -match '--lang=fa') { $bmp.RotateFlip([System.Drawing.RotateFlipType]::RotateNoneFlipX) }
            $bmp.Save($step.Substring(5), [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose(); Say "step ${n}: screenshot saved"; continue
        }
        if ($step -eq 'MEM') {
            $p.Refresh(); Say ("step ${n}: memory working set {0:N1} MiB, private {1:N1} MiB, {2} threads, {3} handles (MiB = 1048576 bytes)" -f ($p.WorkingSet64 / 1MB), ($p.PrivateMemorySize64 / 1MB), $p.Threads.Count, $p.HandleCount); continue
        }
        if ($step -like 'expect:*') {
            $want = $step.Substring(7); $now = Focused
            if ($now -like "*$want*") { Say "step ${n}: expect '$want' OK ($now)" } else { Say "step ${n}: expect '$want' FAILED, focus is $now"; $failed = $true }
            continue
        }
        if ($step -like 'CTRL+*') { $send = '^' + $step.Substring(5) } elseif ($keys.ContainsKey($step)) { $send = $keys[$step] } else { throw "Unknown step '$step'." }
        if (-not (OwnsForeground)) { throw 'The app is not the foreground window; no keys were sent.' }
        [System.Windows.Forms.SendKeys]::SendWait($send)
        Start-Sleep -Milliseconds 350
        Say ("step {0}: {1,-6} -> focus = {2}; windows = {3}" -f $n, $step, (Focused), (AppWindows))
    }
} finally {
    if (-not $p.HasExited) { [void]$p.CloseMainWindow(); if (-not $p.WaitForExit(5000)) { $p.Kill() } }
    $p.Dispose()
    if ($Log) { Set-Content -LiteralPath $Log -Value $lines -Encoding UTF8 }
}
if ($failed) { exit 3 }
