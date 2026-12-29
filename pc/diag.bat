@echo off
chcp 65001 >nul
title QP3PC diagnostic - wait for diag-result.txt
echo Running diagnostics, wait 1-2 minutes. Result opens in Notepad when done.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0diag.ps1"
echo.
echo Done. If Notepad did not open, diag-result.txt is in this folder - send its content.
pause
