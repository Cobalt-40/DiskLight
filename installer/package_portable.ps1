# Builds a clean, stripped portable .zip release and SHA256SUMS.txt into dist/
param(
    [string]$Version = "v0.1-beta"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Prefer mingw32-make on PATH, else WinLibs default location on D:
$makeCmd = Get-Command mingw32-make -ErrorAction SilentlyContinue
$makeExe = if ($makeCmd) { $makeCmd.Source } else { "D:\Tools\mingw64\mingw64\bin\mingw32-make.exe" }
if (-not (Test-Path $makeExe)) {
    throw "mingw32-make.exe not found. Ensure 64-bit MinGW-w64 is installed."
}

Write-Host "[1/4] Building stripped release binary..."
& $makeExe release
if ($LASTEXITCODE -ne 0) { throw "Release build failed." }

Write-Host "[2/4] Running all headless unit tests..."
& $makeExe test
if ($LASTEXITCODE -ne 0) { throw "Unit tests failed." }

Write-Host "[3/4] Staging portable package..."
$pkgName = "DiskLight-$Version-win64-portable"
$stage   = Join-Path $root "dist\$pkgName"
$zipPath = Join-Path $root "dist\$pkgName.zip"
$sumPath = Join-Path $root "dist\SHA256SUMS.txt"

if (Test-Path $stage)   { Remove-Item -Recurse -Force $stage }
if (Test-Path $zipPath) { Remove-Item -Force $zipPath }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

Copy-Item "$root\build\DiskLight.exe" $stage
Copy-Item "$root\LICENSE" $stage
Copy-Item "$root\README.md" $stage
@"
DiskLight Portable Mode
-----------------------
By default, DiskLight stores settings and C: Quarantine data in:
  %LOCALAPPDATA%\DiskLight

To run in portable mode (keeping settings and C: Quarantine beside DiskLight.exe),
create an empty file named `portable.txt` in this same folder.
"@ | Set-Content -Path "$stage\PORTABLE_MODE.txt" -Encoding Ascii

Write-Host "[4/4] Creating zip and SHA256SUMS.txt..."
Compress-Archive -Path "$stage\*" -DestinationPath $zipPath -Force
$exeHash = (Get-FileHash "$root\build\DiskLight.exe" -Algorithm SHA256).Hash.ToLowerInvariant()
$zipHash = (Get-FileHash $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()

$sums = @(
    "$zipHash  $pkgName.zip"
    "$exeHash  DiskLight.exe"
)
$setupPath = Join-Path $root "dist\DiskLight-$Version-win64-setup.exe"
if (Test-Path $setupPath) {
    $setupHash = (Get-FileHash $setupPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $sums += "$setupHash  DiskLight-$Version-win64-setup.exe"
}
$sums | Set-Content -Path $sumPath -Encoding Ascii

Write-Host ""
Write-Host "Done!"
Write-Host "  Zip:  $zipPath"
Write-Host "  Size: $([math]::Round((Get-Item $zipPath).Length / 1KB, 1)) KB"
Get-Content $sumPath
