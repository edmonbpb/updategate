Add-Type -AssemblyName System.Drawing

$size = 256
$bmp = New-Object System.Drawing.Bitmap($size, $size)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.Clear([System.Drawing.Color]::Transparent)

function New-RoundPath([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $p.AddArc($x, $y, $d, $d, 180, 90)
    $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
    $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
    $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
    $p.CloseFigure()
    return $p
}

$bg = New-RoundPath 8 8 240 240 54
$bgBrush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
    (New-Object System.Drawing.Rectangle(0, 0, 256, 256)),
    [System.Drawing.Color]::FromArgb(255, 22, 27, 35),
    [System.Drawing.Color]::FromArgb(255, 12, 15, 20),
    [System.Drawing.Drawing2D.LinearGradientMode]::ForwardDiagonal)
$g.FillPath($bgBrush, $bg)

$ring = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(46, 214, 118), 14)
$g.DrawPath($ring, $bg)

$green = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 46, 214, 118))
$g.FillEllipse($green, 78, 78, 100, 100)

$white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
$bar = New-RoundPath 98 123 60 12 6
$g.FillPath($white, $bar)

$g.Dispose()
$png = "C:\Users\edmon\.capy\work\updategate\app.png"
$bmp.Save($png, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()

$data = [System.IO.File]::ReadAllBytes($png)
$ico = "C:\Users\edmon\.capy\work\updategate\app.ico"
$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)
$bw.Write([UInt16]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]1)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([Byte]0)
$bw.Write([UInt16]1)
$bw.Write([UInt16]32)
$bw.Write([UInt32]$data.Length)
$bw.Write([UInt32]22)
$bw.Write($data)
$bw.Flush()
[System.IO.File]::WriteAllBytes($ico, $ms.ToArray())
$bw.Dispose()
$ms.Dispose()
Write-Output "icon written $ico"
