@echo off
rem ============================================================
rem  PWtool — сборка (Windows).
rem
rem  Собирается pwtool.exe — основная программа (GUI + CLI).
rem  Захват делает свой pwcap (raw-socket), поэтому Npcap и его SDK
rem  не нужны, а подготовилки pwtool-setup больше нет.
rem
rem  Результат:
rem    pwtool.exe                        — свежая программа в корне;
rem    rust\target\release\pwtool.exe    — то же в каталоге сборки;
rem    dist\pwtool.exe + dist\tools\ + dist\examples\ + dist\tables.ini
rem                                      — комплект для переноса.
rem
rem  Запуск:  tools\build.cmd
rem  Из VS Code: задача «PWtool: пересобрать exe в корень».
rem ============================================================
setlocal
set "ROOT=%~dp0.."
set "RUST=%ROOT%\rust"
set "DIST=%ROOT%\dist"
set "EXE=%RUST%\target\release\pwtool.exe"

where cargo >nul 2>nul
if errorlevel 1 (
    echo  [x] cargo не найден. Установите Rust: https://rustup.rs
    goto :fail
)

echo.
echo  PWtool — сборка
echo  -------------------------------------
echo.

pushd "%RUST%"
cargo build --release --package pwtool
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

rem ── Свежая программа в корне проекта ─────────────────────────
copy /Y "%EXE%" "%ROOT%\pwtool.exe" >nul
if errorlevel 1 (
    echo  [x] не удалось обновить pwtool.exe в корне проекта
    goto :fail
)
echo  [ok] pwtool.exe в корне проекта обновлён

rem ── Комплект для переноса на другой компьютер ─────────────────
if not exist "%DIST%" mkdir "%DIST%"
if not exist "%DIST%\tools" mkdir "%DIST%\tools"
if not exist "%DIST%\examples" mkdir "%DIST%\examples"

copy /Y "%EXE%" "%DIST%\pwtool.exe" >nul
if errorlevel 1 (
    echo  [x] не удалось скопировать pwtool.exe в dist
    goto :fail
)
xcopy /E /I /Y /Q "%ROOT%\tools\*" "%DIST%\tools\" /XD "__pycache__" >nul
if exist "%ROOT%\examples" xcopy /E /I /Y /Q "%ROOT%\examples\*" "%DIST%\examples\" >nul
if exist "%ROOT%\tables.ini" copy /Y "%ROOT%\tables.ini" "%DIST%\tables.ini" >nul

echo  [ok] комплект собран в %DIST%
echo.
echo       pwtool.exe       — программа (запускать от имени администратора)
echo       dist\            — комплект: exe, tools, examples, tables.ini
echo.
if not defined PWTOOL_NO_PAUSE pause
exit /b 0

:fail
echo.
if not defined PWTOOL_NO_PAUSE pause
exit /b 1
