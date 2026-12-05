@echo off
chcp 65001 >nul
rem ============================================================
rem  PWtool — сборка для разработки (быстро, с отладочной информацией).
rem
rem  Отличия от build.cmd:
rem    * профиль debug — компилируется за секунды, а не за минуты;
rem    * результат — pwtool-dev.exe, рабочий pwtool.exe не трогаем;
rem    * PWTOOL_DEV=1 — программа пишет в журнал, что делает.
rem
rem  В dev-сборке есть кнопка «⤓ инспект» в шапке: она кладёт снимок
rem  состояния окна (размеры, колонки, фильтры) в буфер обмена и в файл
rem  PWtool\Снимки\последний.txt. Это то, что нужно присылать, когда
rem  вёрстка «поехала».
rem
rem  Запуск:  tools\build-dev.cmd
rem ============================================================
setlocal

for %%i in ("%~dp0..") do set "ROOT=%%~fi"
set "RUST=%ROOT%\rust"
set "EXE=%RUST%\target\debug\pwtool.exe"

where cargo >nul 2>nul
if errorlevel 1 (
    echo  [x] cargo не найден. Установите Rust: https://rustup.rs
    goto :fail
)

echo.
echo  PWtool — сборка для разработки
echo  -------------------------------------
echo.

pushd "%RUST%"
cargo build --package pwtool
if errorlevel 1 (
    popd
    echo  [x] сборка не удалась
    goto :fail
)
popd

if not exist "%EXE%" (
    echo  [x] не найден %EXE%
    goto :fail
)

rem ── Отдельный файл: рабочая программа продолжает работать ──────────
copy /Y "%EXE%" "%ROOT%\pwtool-dev.exe" >nul
if errorlevel 1 (
    echo  [x] не удалось скопировать pwtool-dev.exe в корень проекта
    goto :fail
)

echo.
echo  [ok] pwtool-dev.exe в корне проекта обновлён
echo.
echo       pwtool-dev.exe  — сборка для разработки (быстрая)
echo       pwtool.exe      — рабочая сборка (не тронута)
echo.
echo  Запуск с отметкой в журнале:
echo       set PWTOOL_DEV=1 ^&^& pwtool-dev.exe
echo.
if not defined PWTOOL_NO_PAUSE pause
exit /b 0

:fail
echo.
if not defined PWTOOL_NO_PAUSE pause
exit /b 1
