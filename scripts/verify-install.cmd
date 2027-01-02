@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "FETCHGATE_VERIFY_NODE_OPTIONS=!NODE_OPTIONS!"
set "FETCHGATE_VERIFY_NODE_PATH=!NODE_PATH!"
setlocal DisableDelayedExpansion
set "NODE_OPTIONS="
set "NODE_PATH="
set "nodePath="
set "ERRORLEVEL="
set "mode="
set "nopause="
:options
if "%~1"=="" goto verify
if /i "%~1"=="/no-pause" (
    set "nopause=1"
) else if /i "%~1"=="--online" (
    if "%mode%"=="--offline" goto usage
    set "mode=--online"
) else if /i "%~1"=="--offline" (
    if "%mode%"=="--online" goto usage
    set "mode=--offline"
) else (
    goto usage
)
shift /1
goto options

:usage
echo Usage: verify-install.cmd [/no-pause] [--online ^| --offline]
set "rc=1"
goto done

:verify
for %%I in (node.exe) do set "nodePath=%%~$PATH:I"
if not defined nodePath goto missing
"%nodePath%" "%~dp0verify-install.cjs" %mode%
set "rc=%errorlevel%"
goto done

:missing
echo [FAIL] Node.js was not found in PATH. Reopen the terminal and check the Node.js installation.
set "rc=1"

:done
if defined nopause exit /b %rc%
if "%rc%"=="0" (
    pause
) else (
    set /p "ack=Verification failed. Press Enter to close this window..." <CON
)
exit /b %rc%
