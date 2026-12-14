@echo off
setlocal
echo ============================================================================
echo [SBClaude] BLOCKED DIRECT LAUNCH OF UNISOLATED SYSTEM BROWSER
echo ============================================================================
echo Claude tried to open an OAuth/login link in your default host browser:
echo   %~1
echo.
echo To prevent account linkage or real-IP exposure, DO NOT open this link in
echo your normal daily browser.
echo Copy the URL into your isolated fingerprint browser (e.g. AdsPower) whose
echo proxy is bound to this slot's 127.0.0.1:PORT, then paste the claude://
echo callback link back into the SBClaude dashboard.
echo ============================================================================
exit /b 0
