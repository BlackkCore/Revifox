<#
.SYNOPSIS
  Derives the two setup wizard bitmaps from the committed brand files; nothing is redrawn. The wizard writes black text over everything except the
  dialog's left panel, so the artwork sits in that panel and at the right end of the banner, on white.
#>
param([string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$logo = [System.Drawing.Image]::FromFile((Join-Path $Root 'assets\branding\revifox-logo.png'))
$mark = [System.Drawing.Image]::FromFile((Join-Path $Root 'assets\branding\revifox-mark.png'))

function Save-Bitmap([int]$width, [int]$height, [string]$name, [scriptblock]$draw) {
    $bitmap = New-Object System.Drawing.Bitmap $width, $height, ([System.Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::White)
    & $draw $g
    $g.Dispose()
    $bitmap.Save((Join-Path $Root "installer\wix\$name"), [System.Drawing.Imaging.ImageFormat]::Bmp)
    $bitmap.Dispose()
}

# Dialog (493x312): the logo on its own dark background fills the 164 px left panel.
Save-Bitmap 493 312 'dialog.bmp' {
    param($g)
    # Stretch the logo's own top and bottom background rows over the rest of the panel, so no edge shows.
    # Without mirrored edges, scaling blends the white canvas into the borders.
    $edges = New-Object System.Drawing.Imaging.ImageAttributes
    $edges.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
    foreach ($part in @(@(0, 90, 0, 4), @(222, 90, 796, 4), @(74, 164, 0, 800))) {
        $g.DrawImage($logo, (New-Object System.Drawing.Rectangle 0, $part[0], 164, $part[1]), 0, $part[2], 800, $part[3], [System.Drawing.GraphicsUnit]::Pixel, $edges)
    }
    $edges.Dispose()
}
# Banner (493x58): the mark at the right end; page titles are written on the left.
Save-Bitmap 493 58 'banner.bmp' { param($g) $g.DrawImage($mark, 439, 6, 46, 46) }

$logo.Dispose(); $mark.Dispose()
