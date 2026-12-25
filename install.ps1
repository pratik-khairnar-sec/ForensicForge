# install.ps1 — Windows DFIR Dependency Installer for ForensicForge v5.1.5
# Companion to install.sh (Kali/Linux). Installs official packages & wires User PATH.

$ErrorActionPreference = 'Continue'
$dfirRoot = Join-Path $env:USERPROFILE "Documents\DFIR Tools"
if (-not (Test-Path $dfirRoot)) { New-Item -ItemType Directory -Path $dfirRoot -Force | Out-Null }

Write-Host "[1/4] Installing Python DFIR packages (volatility3, pyinstaller, Pillow, cryptography)..." -ForegroundColor Cyan
python -m pip install --upgrade volatility3 pyinstaller Pillow cryptography

Write-Host "[2/4] Installing smartmontools & TestDisk/PhotoRec via winget..." -ForegroundColor Cyan
winget install --id smartmontools.smartmontools --exact --silent --accept-package-agreements --accept-source-agreements
winget install --id CGSecurity.TestDisk --exact --silent --accept-package-agreements --accept-source-agreements

Write-Host "[3/4] Downloading official SleuthKit & WinPmem releases..." -ForegroundColor Cyan
$tskDir = Join-Path $dfirRoot "sleuthkit"
if (-not (Test-Path $tskDir)) {
    $tskZip = Join-Path $dfirRoot "sleuthkit-4.15.0-win32.zip"
    Invoke-WebRequest -Uri "https://github.com/sleuthkit/sleuthkit/releases/download/sleuthkit-4.15.0/sleuthkit-4.15.0-win32.zip" -OutFile $tskZip -UseBasicParsing
    Expand-Archive -Path $tskZip -DestinationPath $tskDir -Force
    Remove-Item $tskZip -Force
}
$wp = Join-Path $dfirRoot "winpmem.exe"
if (-not (Test-Path $wp)) {
    Invoke-WebRequest -Uri "https://github.com/Velocidex/WinPmem/releases/download/v4.0.rc1/go-winpmem_amd64_1.0-rc2_signed.exe" -OutFile $wp -UseBasicParsing
}
$hcDir = Join-Path $dfirRoot "hashcat"
if (-not (Test-Path $hcDir)) {
    $hc7z = Join-Path $dfirRoot "hashcat-8.1.0.7z"
    Invoke-WebRequest -Uri "https://github.com/hashcat/hashcat/releases/download/v8.1.0/hashcat-8.1.0.7z" -OutFile $hc7z -UseBasicParsing
    New-Item -ItemType Directory -Path $hcDir -Force | Out-Null
    tar.exe -xf $hc7z -C $hcDir
    Remove-Item $hc7z -Force -ErrorAction SilentlyContinue
}

Write-Host "[4/4] Adding Python Scripts & DFIR folders to User PATH (idempotent)..." -ForegroundColor Cyan
$pyScripts = python -c "import sysconfig; print(sysconfig.get_path('scripts'))"
$candidates = @(
    $pyScripts.Trim(),
    $dfirRoot,
    (Join-Path $dfirRoot "sleuthkit\sleuthkit-4.15.0-win32\bin"),
    (Join-Path $dfirRoot "hashcat\hashcat-8.1.0"),
    "C:\Program Files\smartmontools\bin"
)
# Detect winget/installed TestDisk folder dynamically
$tdHit = Get-ChildItem "C:\Program Files","$env:LOCALAPPDATA\Microsoft\WinGet\Packages" -Recurse -Filter "photorec_win.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
if ($tdHit) { $candidates += $tdHit.DirectoryName }

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$parts = @($userPath -split ';' | Where-Object { $_ -and $_.Trim() -ne '' })
$added = 0
foreach ($c in $candidates) {
    if ($c -and (Test-Path $c) -and ($parts -notcontains $c)) {
        $parts += $c
        $added++
    }
}
if ($added -gt 0) {
    $newPath = ($parts -join ';')
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $env:Path = "$env:Path;" + ($candidates -join ';')
    Write-Host "Added $added director(ies) to User PATH." -ForegroundColor Green
} else {
    Write-Host "All DFIR directories already present in User PATH." -ForegroundColor Green
}

Write-Host "`n[*] Verifying ForensicForge --mode audit ..." -ForegroundColor Cyan
python (Join-Path $PSScriptRoot "ForensicForge.py") --mode audit --no-banner
