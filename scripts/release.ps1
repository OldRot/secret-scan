# release.ps1 - Build, test, and report artifact for secret-scan
# No external tools required beyond cargo/rustc.

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $ProjectRoot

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

$Artifact = Join-Path $ProjectRoot "target\release\secret-scan.exe"
if (-not (Test-Path $Artifact)) {
    # non-Windows fallback name
    $Artifact = Join-Path $ProjectRoot "target\release\secret-scan"
}

if (Test-Path $Artifact) {
    $info = Get-Item $Artifact
    Write-Host "==> Release artifact ready" -ForegroundColor Green
    Write-Host "Path: $($info.FullName)"
    Write-Host "Size: $($info.Length) bytes"
} else {
    Write-Error "Release artifact not found"
    exit 2
}
