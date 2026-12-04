<#
.SYNOPSIS
  Launches the real design-system gallery (Revifox.App.exe --gallery ...) and saves a screenshot of its own window.
.DESCRIPTION
  Evidence for M5-1: the published exe, a real window, real DWM rendering. The window is captured with PrintWindow (full content, even if
  another window covers it), so nothing else on the desktop is read and no keys or mouse input are sent. The gallery is closed at the end.
  Writes only the PNG given by -Out. Never touches Windows settings.
  Use -FlipX for right-to-left (--lang=fa) captures.
.EXAMPLE
  .\capture-gallery.ps1 -Exe <publish>\Revifox.App.exe -Arguments "--gallery --state=finding --theme=light --lang=fa" -Out fa-light.png
#>
param([string]$Exe, [string]$Arguments = '--gallery', [string]$Out, [int]$Width = 1100, [int]$Height = 860, [switch]$FlipX)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $Exe -or -not $Out -or -not (Test-Path -LiteralPath $Exe -PathType Leaf)) { [Console]::Error.WriteLine('Usage: capture-gallery.ps1 -Exe <Revifox.App.exe> -Out <png> [-Arguments "--gallery ..."] [-Width n] [-Height n]'); exit 1 }
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Win {
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h, int x, int y, int w, int hgt, bool repaint);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
}
'@
[void][Win]::SetProcessDPIAware()
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path -LiteralPath $Exe).Path
$psi.Arguments = $Arguments
$psi.UseShellExecute = $false
$p = [System.Diagnostics.Process]::Start($psi)
try {
    for ($i = 0; $i -lt 100 -and $p.MainWindowHandle -eq [IntPtr]::Zero; $i++) { Start-Sleep -Milliseconds 100; $p.Refresh() }
    if ($p.MainWindowHandle -eq [IntPtr]::Zero) { throw 'The gallery window did not appear.' }
    [void][Win]::MoveWindow($p.MainWindowHandle, 40, 20, $Width, $Height, $true)
    Start-Sleep -Milliseconds 1500
    $r = New-Object Win+RECT
    [void][Win]::GetWindowRect($p.MainWindowHandle, [ref]$r)
    $w = $r.Right - $r.Left; $h = $r.Bottom - $r.Top
    $bmp = New-Object System.Drawing.Bitmap $w, $h
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $hdc = $g.GetHdc()
    $ok = [Win]::PrintWindow($p.MainWindowHandle, $hdc, 2)   # PW_RENDERFULLCONTENT
    $g.ReleaseHdc($hdc); $g.Dispose()
    if (-not $ok) { throw 'PrintWindow failed.' }
    # PrintWindow of a right-to-left window (WS_EX_LAYOUTRTL) returns the bitmap mirrored; -FlipX undoes that for --lang=fa.
    if ($FlipX) { $bmp.RotateFlip([System.Drawing.RotateFlipType]::RotateNoneFlipX) }
    $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    Write-Host "saved $Out (${w}x${h})"
} finally {
    if (-not $p.HasExited) { [void]$p.CloseMainWindow(); if (-not $p.WaitForExit(5000)) { $p.Kill() } }
    $p.Dispose()
}
