@echo off
rem ============================================================
rem  PWtool — сборка и сборка комплекта (Windows).
rem
rem  Собираются две программы:
rem    pwtool.exe       — основная программа (нужна установленная Npcap);
rem    pwtool-setup.exe — подготовилка: ставит Npcap и запускает pwtool.
rem
rem  Готовый комплект складывается в папку dist\:
rem    dist\pwtool.exe
rem    dist\pwtool-setup.exe
rem    dist\tools\          установочные скрипты и open-branch.cmd
rem    dist\examples\       примеры истории и трафика
rem    dist\tables.ini      настройки таблиц
rem
rem  Запуск:  tools\build.cmd
rem ============================================================
setlocal enabledelayedexpansion
set "ROOT=%~dp0.."
set "RUST=%ROOT%\rust"
set "DIST=%ROOT%\dist"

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
cargo build --release --workspace
if errorlevel 1 (
    popd
    echo  [x] сборка не удалась
    goto :fail
)
popd

if not exist "%DIST%" mkdir "%DIST%"
if not exist "%DIST%\tools" mkdir "%DIST%\tools"

copy /Y "%RUST%\target\release\pwtool.exe" "%DIST%\pwtool.exe" >nul
if errorlevel 1 (
    echo  [x] не удалось скопировать pwtool.exe
    goto :fail
)
copy /Y "%RUST%\target\release\pwtool-setup.exe" "%DIST%\pwtool-setup.exe" >nul
if errorlevel 1 (
    echo  [x] не удалось скопировать pwtool-setup.exe
    goto :fail
)

xcopy /E /I /Y /Q "%ROOT%\tools" "%DIST%\tools" >nul
xcopy /E /I /Y /Q "%ROOT%\examples" "%DIST%\examples" >nul
if exist "%ROOT%\tables.ini" copy /Y "%ROOT%\tables.ini" "%DIST%\tables.ini" >nul

echo.
echo  [ok] комплект собран в %DIST%
echo.
echo       dist\pwtool-setup.exe  — запустите первым: поставит Npcap
echo                                  с режимом WinPcap API compatible mode
echo                                  и запустит pwtool.exe
echo       dist\pwtool.exe        — основная программа
echo.
echo       dist\tools\install-npcap.cmd  — установка Npcap вручную
echo       dist\tools\open-branch.cmd   — открыть ветку в VS Code
echo.
pause
exit /b 0

:fail
echo.
pause
exit /b 1
