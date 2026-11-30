@echo off
setlocal
set "EAZYCONNECT_INSTALL_DIR=%~dp0"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "do { $code = Read-Host 'Create a private invite code (12-128 letters, digits, hyphens or underscores)' } until ($code -cmatch '^[A-Za-z0-9_-]{12,128}$'); & (Join-Path $env:EAZYCONNECT_INSTALL_DIR 'eazyconnect-server.exe') run --lan-only --invite-code $code; exit $LASTEXITCODE"
if errorlevel 1 pause
