# Builds DARK AC logo assets from the animated GIF logo.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\make_logo_assets.ps1 -Gif "C:\path\logo.gif"
param(
    [Parameter(Mandatory = $true)][string]$Gif
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$repo = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $repo 'src\assets'
$icons = Join-Path $repo 'src-tauri\icons'
New-Item -ItemType Directory -Path $assets -Force | Out-Null
New-Item -ItemType Directory -Path $icons -Force | Out-Null

# 1. Copy the animated GIF and pick the brightest frame as the static fallback.
Copy-Item -LiteralPath $Gif -Destination (Join-Path $assets 'logo-dark.gif') -Force
$img = [System.Drawing.Image]::FromFile($Gif)
$dim = New-Object System.Drawing.Imaging.FrameDimension($img.FrameDimensionsList[0])
$frames = $img.GetFrameCount($dim)

function Get-FrameBrightness([System.Drawing.Image]$image, [System.Drawing.Imaging.FrameDimension]$dimension, [int]$index) {
    $image.SelectActiveFrame($dimension, $index) | Out-Null
    $bmp = New-Object System.Drawing.Bitmap(64, 64)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.DrawImage($image, 0, 0, 64, 64)
    $g.Dispose()
    $sum = 0.0; $bright = 0
    for ($y = 0; $y -lt 64; $y += 2) {
        for ($x = 0; $x -lt 64; $x += 2) {
            $c = $bmp.GetPixel($x, $y)
            $l = 0.2126 * $c.R + 0.7152 * $c.G + 0.0722 * $c.B
            if ($l -gt 170) { $bright++ }
            $sum += $l
        }
    }
    $bmp.Dispose()
    return ($bright * 1000 + $sum)
}

$best = 0; $bestScore = -1.0
for ($i = 0; $i -lt $frames; $i++) {
    $score = Get-FrameBrightness $img $dim $i
    if ($score -gt $bestScore) { $bestScore = $score; $best = $i }
}
$img.SelectActiveFrame($dim, $best) | Out-Null
$frame = New-Object System.Drawing.Bitmap($img)
$img.Dispose()
Write-Output "GIF: $($frame.Width)x$($frame.Height), $frames frames, brightest frame = $best"

# 2. Static fallback PNG (same size as the GIF).
$frame.Save((Join-Path $assets 'logo-dark.png'), [System.Drawing.Imaging.ImageFormat]::Png)

# 3. Rasterise the chosen frame at each icon size (32-bit ARGB).
function New-IconBitmap([System.Drawing.Bitmap]$src, [int]$size) {
    $bmp = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::FromArgb(255, 7, 7, 10))
    $g.DrawImage($src, 0, 0, $size, $size)
    $g.Dispose()
    return $bmp
}

# 32-bit BGRA bottom-up DIB (BITMAPINFOHEADER + XOR pixels + 1bpp AND mask) -
# classic ICO payload required for sizes below 256.
function ConvertTo-IcoDib([System.Drawing.Bitmap]$bmp) {
    $s = $bmp.Width
    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]40)              # biSize
    $bw.Write([int32]$s)               # biWidth
    $bw.Write([int32]($s * 2))         # biHeight (XOR + AND)
    $bw.Write([uint16]1)               # biPlanes
    $bw.Write([uint16]32)              # biBitCount
    $bw.Write([uint32]0)               # biCompression = BI_RGB
    $bw.Write([uint32]($s * $s * 4))   # biSizeImage
    $bw.Write([int32]0); $bw.Write([int32]0)
    $bw.Write([uint32]0); $bw.Write([uint32]0)
    for ($y = $s - 1; $y -ge 0; $y--) {
        for ($x = 0; $x -lt $s; $x++) {
            $c = $bmp.GetPixel($x, $y)
            $bw.Write([byte]$c.B); $bw.Write([byte]$c.G); $bw.Write([byte]$c.R); $bw.Write([byte]$c.A)
        }
    }
    $rowBytes = [int]([math]::Floor(($s + 31) / 32) * 4)
    for ($y = 0; $y -lt $s; $y++) {
        $row = New-Object byte[] $rowBytes
        for ($x = 0; $x -lt $s; $x++) {
            $c = $bmp.GetPixel($x, $y)
            if ($c.A -eq 0) { $row[[int][math]::Floor($x / 8)] = $row[[int][math]::Floor($x / 8)] -bor (0x80 -shr ($x % 8)) }
        }
        $bw.Write($row)
    }
    $bw.Flush()
    $bytes = $ms.ToArray()
    $bw.Dispose(); $ms.Dispose()
    # Leading comma: return the byte[] as one object instead of unrolling it.
    return ,([byte[]]$bytes)
}

$tmp = Join-Path $env:TEMP ('darkac_icons_' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$bmp16 = New-IconBitmap $frame 16; $bmp16.Save((Join-Path $tmp '16.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp16.Dispose()
$bmp24 = New-IconBitmap $frame 24; $bmp24.Save((Join-Path $tmp '24.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp24.Dispose()
$bmp32 = New-IconBitmap $frame 32; $bmp32.Save((Join-Path $tmp '32.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp32.Dispose()
$bmp48 = New-IconBitmap $frame 48; $bmp48.Save((Join-Path $tmp '48.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp48.Dispose()
$bmp64 = New-IconBitmap $frame 64; $bmp64.Save((Join-Path $tmp '64.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp64.Dispose()
$bmp128 = New-IconBitmap $frame 128; $bmp128.Save((Join-Path $tmp '128.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp128.Dispose()
$bmp256 = New-IconBitmap $frame 256; $bmp256.Save((Join-Path $tmp '256.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp256.Dispose()

Copy-Item (Join-Path $tmp '32.png') (Join-Path $icons '32x32.png') -Force
Copy-Item (Join-Path $tmp '128.png') (Join-Path $icons '128x128.png') -Force
Copy-Item (Join-Path $tmp '256.png') (Join-Path $icons '128x128@2x.png') -Force
$bmp512 = New-IconBitmap $frame 512; $bmp512.Save((Join-Path $icons 'icon.png'), [System.Drawing.Imaging.ImageFormat]::Png); $bmp512.Dispose()

# 4. Multi-resolution icon.ico: 16..128 as classic 32-bit DIB entries and
#    256 as PNG (the only size where PNG compression is officially supported).
$icoPath = Join-Path $icons 'icon.ico'
$entries = @()
foreach ($s in @(16, 24, 32, 48, 64, 128)) {
    $b = New-IconBitmap $frame $s
    $dib = [byte[]](ConvertTo-IcoDib $b)
    $b.Dispose()
    $entries += [pscustomobject]@{ Size = $s; Bytes = $dib }
}
$png256 = [byte[]][System.IO.File]::ReadAllBytes((Join-Path $tmp '256.png'))
$entries += [pscustomobject]@{ Size = 256; Bytes = $png256 }

$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter($fs)
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$entries.Count)
$offset = 6 + 16 * $entries.Count
foreach ($e in $entries) {
    $dimByte = if ($e.Size -ge 256) { 0 } else { $e.Size }
    $bw.Write([byte]$dimByte); $bw.Write([byte]$dimByte)
    $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$e.Bytes.Length); $bw.Write([uint32]$offset)
    $offset += $e.Bytes.Length
}
foreach ($e in $entries) {
    $bytes = [byte[]]$e.Bytes
    $bw.Write($bytes, 0, $bytes.Length)
}
$bw.Flush(); $bw.Dispose(); $fs.Dispose()
Remove-Item $tmp -Recurse -Force

Write-Output "Wrote: src\assets\logo-dark.gif, src\assets\logo-dark.png, src-tauri\icons\{32x32.png,128x128.png,128x128@2x.png,icon.png,icon.ico(DIB 16-128 + PNG 256)}"
