@echo off
rem Start the local security scanner. Double-click this file.
rem Close the server window to stop it.
cd /d "%~dp0"

start "HackText scanner - close this window to stop" php -S 127.0.0.1:8090 -t .
timeout /t 2 /nobreak >nul
start "" http://127.0.0.1:8090/
