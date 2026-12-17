@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion
cd /d "%~dp0"

set "PYEXE="
for %%N in (pythonw.exe pyw.exe python.exe) do (
  if not defined PYEXE (
    for /f "delims=" %%P in ('where %%N 2^>nul') do (
      if not defined PYEXE (
        echo "%%P" | findstr /i "WindowsApps" >nul
        if errorlevel 1 (
          "%%P" -c "import sys; raise SystemExit(0 if sys.version_info>=(3,10) else 1)" >nul 2>&1
          if not errorlevel 1 set "PYEXE=%%P"
        )
      )
    )
  )
)
if not defined PYEXE (
  for %%V in (Python314 Python313 Python312 Python311 Python310) do (
    if not defined PYEXE (
      if exist "%LOCALAPPDATA%\Programs\Python\%%V\pythonw.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\%%V\pythonw.exe"
      if not defined PYEXE if exist "%LOCALAPPDATA%\Programs\Python\%%V\python.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\%%V\python.exe"
    )
  )
)
if not defined PYEXE (
  echo [SBClaude] 未检测到 Python 3.10+，请先安装 Python 3（勾选 Add Python to PATH）或直接使用独立桌面 App 版。
  pause
  exit /b 1
)

start "" "%PYEXE%" "%~dp0core\panel_server.py" --browser
echo [SBClaude] 轻量网页版已在后台启动，即将打开浏览器 http://127.0.0.1:18865/
timeout /t 2 >nul
