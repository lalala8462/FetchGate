@echo off
setlocal EnableExtensions DisableDelayedExpansion
if not "%~1"=="" (
    echo Usage: disable.cmd
    exit /b 2
)
if not exist "%~dp0install.cmd" (
    echo [FAIL] Missing install.cmd. Extract the complete FetchGate ZIP.
    pause
    exit /b 1
)
"%~dp0install.cmd" /disable
