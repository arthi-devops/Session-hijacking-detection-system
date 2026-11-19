@echo off
REM ==============================================================================
REM Run Script for Automated System Verification Test Suite
REM ==============================================================================

echo [*] Running Automated System Verification Tests...
java -cp "out;lib/mysql-connector-j-26.7.0.jar" test.SystemVerificationTest
pause
