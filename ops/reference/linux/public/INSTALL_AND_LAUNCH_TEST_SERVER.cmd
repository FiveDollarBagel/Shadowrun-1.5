@echo off
setlocal
set CFG=%APPDATA%\Microsoft\Shadowrun
if not exist "%CFG%" mkdir "%CFG%"
copy /Y "%~dp0DedicatedServer.ini" "%CFG%\DedicatedServer.ini" >nul
copy /Y "%~dp0MapList.ini" "%CFG%\MapList.ini" >nul
echo Installed dedicated-server test config to:
echo   %CFG%
echo.
echo Launching Shadowrun in dedicated mode...
start "Shadowrun Dedicated Test" "%~dp0shadowrun.exe" -dedicated
endlocal
