# ==============================================================================
# PowerShell Build Script for Session Hijacking Detection System
# ==============================================================================

Write-Host "[*] Compiling Session Hijacking Detection System..." -ForegroundColor Cyan

if (-not (Test-Path "out")) {
    New-Item -ItemType Directory -Path "out" | Out-Null
}

$sources = (Get-ChildItem -Path app, db, engine, exceptions, logging, model, test, util, web -Filter *.java).FullName
javac -cp "lib/mysql-connector-j-26.7.0.jar;." -d out $sources

if ($LASTEXITCODE -eq 0) {
    Write-Host "[+] Compilation successful! Class files generated in 'out/' folder." -ForegroundColor Green
} else {
    Write-Host "[!] Compilation failed with error code $LASTEXITCODE." -ForegroundColor Red
}
