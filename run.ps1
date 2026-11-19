# ==============================================================================
# PowerShell Run Script for Web Server
# ==============================================================================

param (
    [int]$Port = 8080
)

Write-Host "[*] Starting CyberGuard Session Security Web Server on http://localhost:$Port ..." -ForegroundColor Cyan
Write-Host "    User Login Portal: http://localhost:$Port/" -ForegroundColor Green
Write-Host "    Attacker Console:  http://localhost:$Port/attacker" -ForegroundColor Red

java -cp "out;lib/mysql-connector-j-26.7.0.jar" web.InstaServer $Port
