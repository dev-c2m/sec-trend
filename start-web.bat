@echo off
rem Starts the sec-trend web UI. Keep this window open to receive webhook alerts.
chcp 65001 >nul
cd /d "%~dp0"
set "PY="
py -3 -c "" >nul 2>nul && set "PY=py -3"
if not defined PY python -c "" >nul 2>nul && set "PY=python"
if not defined PY goto nopython
%PY% -m pipeline.web --open %*
pause
exit /b

:nopython
echo Python 3.11 or later is required.
echo https://www.python.org/downloads/
pause
exit /b 1
