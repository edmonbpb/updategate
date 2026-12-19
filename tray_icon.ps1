Add-Type -AssemblyName System.Drawing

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

function New-GateBitmap([int]$size) {
    $u = $size / 16.0
    $bmp = New-Object System.Drawing.Bitmap($size, $size)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $bg = New-RoundPath (0.4 * $u) (0.4 * $u) ($size - 0.8 * $u) ($size - 0.8 * $u) (3.2 * $u)
    $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 43, 213, 118))
    $g.FillPath($brush, $bg)

    $white = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 255, 255, 255))
    $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255, 255, 255, 255), (2.0 * $u))
    $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $g.DrawArc($pen, (5.4 * $u), (2.6 * $u), (5.2 * $u), (5.6 * $u), 180, 180)

    $body = New-RoundPath (4.4 * $u) (6.4 * $u) (7.2 * $u) (6.6 * $u) (1.6 * $u)
    $g.FillPath($white, $body)

    if ($size -ge 24) {
        $hole = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255, 43, 213, 118))
        $g.FillEllipse($hole, (6.9 * $u), (8.4 * $u), (2.1 * $u), (2.1 * $u))
    }

    $g.Dispose()
    return $bmp
}

function Write-Ico([string]$path, [int[]]$sizes, [string]$tmpPrefix) {
    $frames = @()
    foreach ($size in $sizes) {
        $bmp = New-GateBitmap $size
        $tmp = "$tmpPrefix_$size.png"
        $bmp.Save($tmp, [System.Drawing.Imaging.ImageFormat]::Png)
        $bmp.Dispose()
        $frames += ,@{ size = $size; bytes = [System.IO.File]::ReadAllBytes($tmp) }
    }

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([UInt16]0)
    $bw.Write([UInt16]1)
    $bw.Write([UInt16]$frames.Count)

    $offset = 6 + 16 * $frames.Count
    foreach ($f in $frames) {
        $dim = if ($f.size -ge 256) { 0 } else { $f.size }
        $bw.Write([Byte]$dim)
        $bw.Write([Byte]$dim)
        $bw.Write([Byte]0)
        $bw.Write([Byte]0)
        $bw.Write([UInt16]1)
        $bw.Write([UInt16]32)
        $bw.Write([UInt32]$f.bytes.Length)
        $bw.Write([UInt32]$offset)
        $offset += $f.bytes.Length
    }
    foreach ($f in $frames) { $bw.Write($f.bytes) }
    $bw.Flush()
    [System.IO.File]::WriteAllBytes($path, $ms.ToArray())
    return $frames.Count
}

$base = "C:\Users\edmon\.capy\work\updategate"
$trayCount = Write-Ico "$base\tray.ico" @(16, 20, 24, 32, 48, 64) "$base\tray"
$appCount = Write-Ico "$base\app.ico" @(16, 20, 24, 32, 48, 64, 128, 256) "$base\app"
New-GateBitmap 256 | ForEach-Object { $_.Save("$base\app.png", [System.Drawing.Imaging.ImageFormat]::Png); $_.Dispose() }
"tray.ico frames=$trayCount app.ico frames=$appCount"
