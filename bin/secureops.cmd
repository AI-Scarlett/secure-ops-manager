@echo off
set "SECUREOPS_SCRIPT=%~dp0..\skills\secure-ops-manager\scripts\secureops.py"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 "%SECUREOPS_SCRIPT%" %*
) else (
  python "%SECUREOPS_SCRIPT%" %*
)
