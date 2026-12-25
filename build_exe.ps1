# build_exe.ps1 — Reproducible Standalone Portable ForensicForge.exe Builder (PyInstaller)
# Passes hidden imports required by the 24 embedded engines inside ForensicForge.py.
param(
    [string]$OutDir = "$PSScriptRoot\dist",
    [string]$WorkDir = "$env:TEMP\forensicforge_pyi_build"
)

$ErrorActionPreference = 'Stop'
$hidden = @(
    "concurrent", "concurrent.futures", "csv", "uuid", "codecs", "hmac", "secrets",
    "sqlite3", "zipfile", "zlib", "xml", "xml.etree", "xml.etree.ElementTree",
    "urllib", "urllib.parse", "urllib.request", "urllib.error", "http", "http.server",
    "base64", "binascii", "bz2", "lzma", "tarfile", "collections", "ctypes", "datetime", "gc", "hashlib",
    "io", "json", "math", "multiprocessing", "platform", "queue", "re", "shutil",
    "socket", "string", "struct", "subprocess", "tempfile", "threading", "time",
    "email", "email.policy", "html",
    "traceback", "cryptography", "cryptography.hazmat.primitives.asymmetric.ed25519",
    "cryptography.hazmat.primitives.serialization"
)
$hiArgs = @()
foreach ($h in $hidden) { $hiArgs += "--hidden-import=$h" }

Write-Host "[*] Building portable ForensicForge.exe -> $OutDir" -ForegroundColor Cyan
pyinstaller --onefile --clean --noconfirm --name ForensicForge `
    --distpath $OutDir --workpath $WorkDir --specpath $WorkDir `
    @hiArgs "$PSScriptRoot\ForensicForge.py"

$exe = Join-Path $OutDir "ForensicForge.exe"
if (-not (Test-Path $exe)) { throw "Build failed: $exe missing" }
$mb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
Write-Host "[+] Built $exe ($mb MB) — verifying --mode audit..." -ForegroundColor Green
& $exe --mode audit --no-banner
if ($LASTEXITCODE -ne 0) { throw "EXE audit failed with exit $LASTEXITCODE" }
Write-Host "[+] Verified standalone ForensicForge.exe OK!" -ForegroundColor Green
