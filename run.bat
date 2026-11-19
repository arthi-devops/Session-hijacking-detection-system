@echo off
REM ==============================================================================
REM Run Script for Web Server (User Portal & Attacker Console)
REM ==============================================================================

echo [*] Starting CyberGuard Session Security Web Server on http://localhost:8080 ...
java -cp "out;lib/mysql-connector-j-26.7.0.jar" web.InstaServer 8080
pause
