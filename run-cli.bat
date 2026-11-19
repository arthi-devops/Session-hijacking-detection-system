@echo off
REM ==============================================================================
REM Run Script for Standalone Terminal CLI Demo
REM ==============================================================================

echo [*] Starting Terminal CLI Interactive Demonstration...
java -cp "out;lib/mysql-connector-j-26.7.0.jar" app.Main
pause
