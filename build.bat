@echo off
REM ==============================================================================
REM Build Script for Session Hijacking Detection and Prevention System
REM ==============================================================================

echo [*] Compiling Session Hijacking Detection System...
if not exist out mkdir out

REM Compile all Java source files using MySQL Connector/J JDBC driver
javac -cp "lib/mysql-connector-j-26.7.0.jar;." -d out app/Main.java db/Db.java engine/RiskCheck.java engine/RiskEngine.java exceptions/HijackException.java logging/AuditLogger.java logging/Db.java logging/DbAuditLogger.java logging/SessionLogger.java model/AttackType.java model/Detectable.java model/Entity.java model/HijackAttempt.java model/HoneyToken.java model/Session.java model/User.java test/SystemVerificationTest.java util/BrowserDetector.java util/CountryDb.java util/GeoLocator.java util/TokenUtil.java web/InstaServer.java

if %ERRORLEVEL% EQU 0 (
    echo [OK] Compilation successful! Class files generated in 'out/' folder.
) else (
    echo [FAIL] Compilation failed with error code %ERRORLEVEL%.
    pause
    exit /b %ERRORLEVEL%
)
