# e2e.ps1 - End-to-end smoke test for secret-scan.
# Exits 0 on PASS, 1 on FAIL.

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Bin = Join-Path $ProjectRoot "target\release\secret-scan.exe"
if (-not (Test-Path $Bin)) {
    $Bin = Join-Path $ProjectRoot "target\release\secret-scan"
}
if (-not (Test-Path $Bin)) {
    Push-Location $ProjectRoot
    cargo build --release
    Pop-Location
    if (-not (Test-Path $Bin)) {
        $Bin = Join-Path $ProjectRoot "target\release\secret-scan.exe"
    }
}

$tmp = New-Item -ItemType Directory -Path (Join-Path ([System.IO.Path]::GetTempPath()) ("secret-scan-e2e-" + [guid]::NewGuid().ToString()))
try {
    $secretFile = Join-Path $tmp.FullName "secret.txt"
    [System.IO.File]::WriteAllText($secretFile, "password = hunter2secret")

    & $Bin $tmp.FullName | Out-Null
    $code1 = $LASTEXITCODE

    $cfg = Join-Path $tmp.FullName ".secret-scan.toml"
    [System.IO.File]::WriteAllText($cfg, 'allowlist = ["hunter2secret"]')

    & $Bin $tmp.FullName | Out-Null
    $code2 = $LASTEXITCODE

    if ($code1 -eq 1 -and $code2 -eq 0) {
        Write-Host "PASS"
        exit 0
    } else {
        Write-Host "FAIL (expected exit 1 then 0; got $code1 then $code2)"
        exit 1
    }
} finally {
    Remove-Item -Recurse -Force $tmp.FullName -ErrorAction SilentlyContinue
}
