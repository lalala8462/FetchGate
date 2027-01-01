@echo off
setlocal EnableExtensions EnableDelayedExpansion
set "FETCHGATE_VERIFY_NODE_OPTIONS=!NODE_OPTIONS!"
set "FETCHGATE_VERIFY_NODE_PATH=!NODE_PATH!"
setlocal DisableDelayedExpansion
set "NODE_OPTIONS="
set "NODE_PATH="
set "nodePath="
set "ERRORLEVEL="
set "online="
set "nopause="
:options
if "%~1"=="" goto verify
if /i "%~1"=="/no-pause" (
    set "nopause=1"
) else if /i "%~1"=="--online" (
    set "online=--online"
) else (
    echo Usage: verify-install.cmd [/no-pause] [--online]
    exit /b 1
)
shift /1
goto options

:verify
for %%I in (node.exe) do set "nodePath=%%~$PATH:I"
if not defined nodePath goto missing
"%nodePath%" "%~dp0verify-install.cjs" %online%
set "rc=%errorlevel%"
goto done

:missing
echo [FAIL] Node.js was not found in PATH. Reopen the terminal and check the Node.js installation.
set "rc=1"

:done
if not defined nopause pause
exit /b %rc%
