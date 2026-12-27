# Generates res/DiskLight.ico (slate disk + electric-teal/amber light beam)
# Multi-size PNG-in-ICO: 16, 24, 32, 48, 256 px. Zero external assets.
param([string]$OutPath = "d:\Projects\DiskLight\res\DiskLight.ico")

Add-Type -AssemblyName System.Drawing

function New-DiskLightPng([int]$sz) {
    $bmp = New-Object System.Drawing.Bitmap($sz, $sz, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = $sz / 64.0

    # Rounded dark-slate chassis (sharp utility feel)
    $pad = 4.0 * $s
    $w = 56.0 * $s
    $h = 56.0 * $s
    $r = 10.0 * $s
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($pad, $pad, $d, $d, 180, 90)
    $path.AddArc($pad + $w - $d, $pad, $d, $d, 270, 90)
    $path.AddArc($pad + $w - $d, $pad + $h - $d, $d, $d, 0, 90)
    $path.AddArc($pad, $pad + $h - $d, $d, $d, 90, 90)
    $path.CloseFigure()

    $bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.PointF(0, 0)),
        (New-Object System.Drawing.PointF(0, $sz)),
        [System.Drawing.Color]::FromArgb(255, 42, 54, 68),
        [System.Drawing.Color]::FromArgb(255, 24, 33, 44)
    )
    $g.FillPath($bgBrush, $path)

    # Crisp platter ring (muted slate-silver)
    $cx = 32.0 * $s
    $cy = 31.0 * $s
    $pr = 18.0 * $s
    $platterBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 215, 224, 234))
    $g.FillEllipse($platterBrush, $cx - $pr, $cy - $pr, $pr * 2, $pr * 2)

    # Electric teal light beam wedge (reclaimed/safe space)
    $tealBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 0, 168, 178))
    $g.FillPie($tealBrush, $cx - $pr, $cy - $pr, $pr * 2, $pr * 2, -62, 118)

    # Small amber Quarantine accent wedge
    $amberBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 242, 176, 46))
    $g.FillPie($amberBrush, $cx - $pr, $cy - $pr, $pr * 2, $pr * 2, 56, 36)

    # Inner spindle hole (dark slate)
    $ir = 6.5 * $s
    $holeBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 28, 38, 49))
    $g.FillEllipse($holeBrush, $cx - $ir, $cy - $ir, $ir * 2, $ir * 2)

    # Subtle status bar at bottom edge
    $barPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 0, 196, 204), [Math]::Max(1.0, 2.5 * $s))
    $g.DrawLine($barPen, 16.0 * $s, 54.0 * $s, 40.0 * $s, 54.0 * $s)
    $ambPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 242, 176, 46), [Math]::Max(1.0, 2.5 * $s))
    $g.DrawLine($ambPen, 42.0 * $s, 54.0 * $s, 48.0 * $s, 54.0 * $s)

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $ms.ToArray()
    $ms.Dispose()
    $g.Dispose()
    $bmp.Dispose()
    return ,$bytes
}

$sizes = @(16, 24, 32, 48, 256)
$images = @()
foreach ($sz in $sizes) {
    $images += ,(New-DiskLightPng $sz)
}

$fs = [System.IO.File]::Create($OutPath)
$bw = New-Object System.IO.BinaryWriter($fs)
# ICONDIR header
$bw.Write([uint16]0)
$bw.Write([uint16]1)
$bw.Write([uint16]$sizes.Count)

$offset = 6 + (16 * $sizes.Count)
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]
    $data = $images[$i]
    $b = if ($sz -ge 256) { [byte]0 } else { [byte]$sz }
    $bw.Write($b)
    $bw.Write($b)
    $bw.Write([byte]0)
    $bw.Write([byte]0)
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]$data.Length)
    $bw.Write([uint32]$offset)
    $offset += $data.Length
}
for ($i = 0; $i -lt $images.Count; $i++) {
    $bw.Write($images[$i])
}
$bw.Close()
$fs.Close()
Write-Output "Generated $OutPath ($offset bytes)"
