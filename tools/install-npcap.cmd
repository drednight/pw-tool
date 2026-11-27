@echo off
rem PWtool — установка Npcap и копирование wpcap.dll рядом с программой.
rem Запускайте двойным кликом. Нужны права администратора.

setlocal
set "SCRIPT=%~dp0install-npcap.ps1"

where powershell >nul 2>nul
if errorlevel 1 (
    echo.
    echo  PowerShell не найден. Запустите вручную:
    echo    powershell -ExecutionPolicy Bypass -File "%SCRIPT%"
    echo.
    pause
    exit /b 1
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo  Установка завершена.
) else (
    echo  Установка завершилась с кодом %RC%.
)
pause
exit /b %RC%
