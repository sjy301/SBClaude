@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
where pythonw.exe >nul 2>&1
if %errorlevel%==0 (
  start "" pythonw.exe "%~dp0core\panel_server.py" --browser
) else (
  start "" python.exe "%~dp0core\panel_server.py" --browser
)
echo [SBClaude] 轻量网页版已在后台启动，即将打开浏览器 http://127.0.0.1:18865/
timeout /t 2 >nul
