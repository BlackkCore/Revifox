<#
.SYNOPSIS
  Derives the Revifox brand files from the approved artwork. Nothing is redrawn: the full logo is only scaled, the mark is a square crop of the emblem
  (fox, ring and check; no wordmark or tagline) on the artwork's own dark background with rounded corners, and the .ico holds that mark at every Windows icon size.
.EXAMPLE
  .\tools\branding\make-brand-assets.ps1 -Source "$env:USERPROFILE\Downloads\Revifox_ Optimize with Proof.png"
#>
param(
    [Parameter(Mandatory)][string]$Source,
    [string]$OutDir = (Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path 'assets\branding')
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
$src = [System.Drawing.Image]::FromFile((Resolve-Path -LiteralPath $Source).Path)
if ($src.Width -ne 1254 -or $src.Height -ne 1254) { throw "Unexpected artwork size $($src.Width)x$($src.Height); the emblem crop was measured on 1254x1254." }

function New-Canvas([int]$w, [int]$h) {
    $b = New-Object System.Drawing.Bitmap $w, $h, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($b)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    return @{ Bitmap = $b; Graphics = $g }
}

# Emblem crop measured on the 1254 px artwork: ring spans x 310..955, y 85..745; the wordmark starts below y 765.
$cropX = 287; $cropY = 70; $cropSide = 690

function New-Mark([int]$size) {
    $c = New-Canvas $size $size
    $radius = [math]::Max(2.0, $size * 0.22)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $radius * 2
    $path.AddArc(0, 0, $d, $d, 180, 90); $path.AddArc($size - $d, 0, $d, $d, 270, 90)
    $path.AddArc($size - $d, $size - $d, $d, $d, 0, 90); $path.AddArc(0, $size - $d, $d, $d, 90, 90); $path.CloseFigure()
    $c.Graphics.SetClip($path)
    $c.Graphics.DrawImage($src, (New-Object System.Drawing.Rectangle 0, 0, $size, $size), $cropX, $cropY, $cropSide, $cropSide, [System.Drawing.GraphicsUnit]::Pixel)
    $c.Graphics.Dispose(); $path.Dispose()
    return $c.Bitmap
}

# Full logo for the README: scaled only.
$logo = New-Canvas 800 800
$logo.Graphics.DrawImage($src, 0, 0, 800, 800); $logo.Graphics.Dispose()
$logo.Bitmap.Save((Join-Path $OutDir 'revifox-logo.png'), [System.Drawing.Imaging.ImageFormat]::Png); $logo.Bitmap.Dispose()

$mark = New-Mark 512
$mark.Save((Join-Path $OutDir 'revifox-mark.png'), [System.Drawing.Imaging.ImageFormat]::Png); $mark.Dispose()

# .ico with PNG frames at the sizes Windows asks for (taskbar, title bar, Start, Apps list, Explorer).
$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$frames = foreach ($s in $sizes) {
    $bmp = New-Mark $s
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    [pscustomobject]@{ Size = $s; Bytes = $ms.ToArray() }
}
$out = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter $out
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$frames.Count)
$offset = 6 + 16 * $frames.Count
foreach ($f in $frames) {
    $dim = if ($f.Size -ge 256) { 0 } else { $f.Size }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$f.Bytes.Length); $w.Write([uint32]$offset)
    $offset += $f.Bytes.Length
}
foreach ($f in $frames) { $w.Write($f.Bytes) }
$w.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $OutDir 'revifox.ico'), $out.ToArray())
$src.Dispose()
Get-ChildItem $OutDir | Select-Object Name, Length
