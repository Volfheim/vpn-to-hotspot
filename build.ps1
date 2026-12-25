param(
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$module = ConvertFrom-StringData (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'module.prop') -Raw)
if ($module.version -notmatch '^\d+(?:\.\d+)+$') {
    throw "Invalid module version: $($module.version)"
}
if (-not $OutputPath) {
    $OutputPath = Join-Path $PSScriptRoot "dist/github/vpn-to-hotspot-$($module.version).zip"
}
$OutputPath = [IO.Path]::GetFullPath($OutputPath)

$payload = @(
    'module.prop'
    'service.sh'
    'uninstall.sh'
    'META-INF/com/google/android/update-binary'
    'META-INF/com/google/android/updater-script'
)
$sources = @{}
foreach ($path in $payload) {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot $path))
    $hasBom = $bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF
    if ($bytes.Length -eq 0 -or 13 -in $bytes -or $hasBom) {
        throw "Expected a non-empty LF file without a byte-order mark: $path"
    }
    $sources[$path] = $bytes
}

Add-Type -AssemblyName System.IO.Compression.FileSystem
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($OutputPath)) | Out-Null
$tempPath = "$OutputPath.$([guid]::NewGuid().ToString('N')).tmp"
try {
    $archive = [IO.Compression.ZipFile]::Open($tempPath, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($path in $payload) {
            $entry = $archive.CreateEntry($path, [System.IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
            $stream = $entry.Open()
            try {
                $bytes = $sources[$path]
                $stream.Write($bytes, 0, $bytes.Length)
            } finally {
                $stream.Dispose()
            }
        }
    } finally {
        $archive.Dispose()
    }
    Move-Item -LiteralPath $tempPath -Destination $OutputPath -Force
} finally {
    if (Test-Path -LiteralPath $tempPath) {
        Remove-Item -LiteralPath $tempPath -Force
    }
}

Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256
