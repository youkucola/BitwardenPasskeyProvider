@echo off
REM 双击友好的一键安装入口。打开新的 PowerShell，
REM 用最小权限运行 Install.ps1；遇到需要管理员的步骤会自动 elevate。
setlocal
set "SCRIPT_DIR=%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%Install.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
