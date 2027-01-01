@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
set "ERRORLEVEL="
set "ps=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "setup=%~dp0windows-path.ps1"
if not "%~2"=="" goto usage
if /i "%~1"=="/preview" goto preview
if /i "%~1"=="/status" goto status
if /i "%~1"=="/disable" goto disable
if not "%~1"=="" goto usage
set "action=Install"
goto run

:disable
set "action=Disable"
:run
"%ps%" -NoLogo -NoProfile -ExecutionPolicy RemoteSigned -File "%setup%" %action% -Launcher Start
set "rc=%errorlevel%"
if not "%rc%"=="0" echo FetchGate setup did not complete. Check the error above.
pause
exit /b %rc%

:preview
"%ps%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "%setup%" Install -WhatIf
exit /b %errorlevel%

:status
"%ps%" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "%setup%" Status
exit /b %errorlevel%

:usage
echo Usage: install.cmd [/preview ^| /status ^| /disable]
exit /b 2
