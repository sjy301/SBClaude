@echo off
setlocal
cd /d "%~dp0"
echo [SBClaude] Creating protected Desktop shortcuts (windowless)...
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\Create-Shortcuts.ps1"
if errorlevel 1 (
    echo [ERROR] Failed to create shortcuts. Please check PowerShell output above.
    pause
    exit /b 1
)
echo [OK] Desktop shortcuts created successfully.
pause
endlocal
