# package-release.ps1 - Build/test and stage a local Windows release zip for secret-scan.
# No network access required.

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $ProjectRoot

$Version = "1.3.0"
$ArtifactName = "secret-scan-v$Version-windows-x64.zip"
$DistDir = Join-Path $ProjectRoot "dist"
$StageDir = Join-Path $env:TEMP "secret-scan-stage-$Version"
$ZipPath = Join-Path $DistDir $ArtifactName

Write-Host "==> Running cargo test" -ForegroundColor Cyan
cargo test
if ($LASTEXITCODE -ne 0) {
    Write-Error "cargo test failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

Write-Host "==> Building release" -ForegroundColor Cyan
cargo build --release
if ($LASTEXITCODE -ne 0) {
    Write-Error "cargo build --release failed with exit code $LASTEXITCODE"
    exit $LASTEXITCODE
}

$ExePath = Join-Path $ProjectRoot "target\release\secret-scan.exe"
if (-not (Test-Path $ExePath)) {
    Write-Error "Release binary not found: $ExePath"
    exit 2
}

# Clean staging/dist
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

Copy-Item $ExePath (Join-Path $StageDir "secret-scan.exe")
foreach ($f in @("README.md","LICENSE","CHANGELOG.md")) {
    $src = Join-Path $ProjectRoot $f
    if (Test-Path $src) { Copy-Item $src (Join-Path $StageDir $f) }
}

if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -Force

# SHA256SUMS.txt for all dist artifacts
$SumsPath = Join-Path $DistDir "SHA256SUMS.txt"
$lines = @()
Get-ChildItem -Path $DistDir -File | Where-Object { $_.Name -ne "SHA256SUMS.txt" } | ForEach-Object {
    $hash = (Get-FileHash -Path $_.FullName -Algorithm SHA256).Hash.ToLower()
    $lines += "$hash  $($_.Name)"
}
$lines | Set-Content -Path $SumsPath -Encoding ASCII

Write-Host "==> Packaged" -ForegroundColor Green
Write-Host "Zip: $ZipPath"
(Get-Item $ZipPath).Length | ForEach-Object { Write-Host "Size: $_ bytes" }
Write-Host "SHA256SUMS: $SumsPath"

Remove-Item -Recurse -Force $StageDir
