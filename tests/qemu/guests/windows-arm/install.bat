@echo off
schtasks /create /tn ClashTunQA /sc ONSTART /ru SYSTEM /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\OEM\run.ps1 -Label CLASHQA" /f || exit /b 1
shutdown.exe /s /f /t 0
