@echo off
chcp 65001 >nul
rem ============================================================
rem  PWtool — живая проверка на Windows.
rem
rem  Это то, что нельзя проверить без настоящей машины:
rem  сборка release и dev, запуск программы, пойман ли вход на
rem  игровой сервер (токен 0x451), живая база и снимок окна.
rem
rem  Запуск:  tools\win-live-check.cmd
rem ============================================================
setlocal

for %%i in ("%~dp0..") do set "ROOT=%%~fi"
cd /d "%ROOT%"

where cargo >nul 2>nul
if errorlevel 1 (
    echo  [x] cargo не найден. Установите Rust: https://rustup.rs
    goto :fail
)

where python >nul 2>nul
if errorlevel 1 (
    echo  [x] python не найден. Установите Python 3 и добавьте его в PATH.
    goto :fail
)

python "%ROOT%\tools\win-live-check.py"
if errorlevel 1 (
    echo.
    echo  [x] живая проверка не прошла — подробности выше
    goto :fail
)

echo.
echo  [ok] живая проверка пройдена
echo.
if not defined PWTOOL_NO_PAUSE pause
exit /b 0

:fail
echo.
if not defined PWTOOL_NO_PAUSE pause
exit /b 1
