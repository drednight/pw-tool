@echo off
chcp 65001 >nul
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

rem ── Кодировка ─────────────────────────────────────────────────────
rem  Файл сохранён в UTF-8 БЕЗ BOM: cmd.exe не умеет отбрасывать метку
rem  порядка байт и превращает её в «я╗┐», из-за чего первая строка
rem  падает с ошибкой. Русский текст читается правильно потому, что
rem  вторая строка переключает кодовую страницу на 65001 (UTF-8):
rem  с этого момента cmd читает остаток файла как UTF-8, и весь вывод
rem  (включая сообщения cargo) печатается без искажённых символов.
rem  Первая строка — чистый ASCII, вторая — тоже: до chcp файл ещё
rem  читается в кодовой странице консоли.

rem ── Пути ─────────────────────────────────────────────────────────
rem  %~dp0 — папка скрипта; .. — корень репозитория. Приводим путь к
rem  полному виду, чтобы в сообщениях не было «tools\..».
for %%i in ("%~dp0..") do set "ROOT=%%~fi"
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
copy /Y "%EXE%" "%DIST%\PWtool-сборщик.exe" >nul
if errorlevel 1 (
    echo  [x] не удалось создать PWtool-сборщик.exe в dist
    goto :fail
)

rem  xcopy — команда из DOS, и она не понимает завершающий обратный
rem  слэш ВНУТРИ кавычек: из-за этого она ругалась «Недопустимое
rem  число параметров». Поэтому папки созданы выше, а в назначении
rem  нет слэша. Список исключений тоже не передаём — старый разбор
rem  аргументов xcopy считает его лишним параметром; ненужный кэш
rem  Python убираем простым rmdir.
xcopy /E /I /Y /Q "%ROOT%\tools\*" "%DIST%\tools"
if exist "%DIST%\tools\__pycache__" rmdir /s /q "%DIST%\tools\__pycache__"

if exist "%ROOT%\examples\*" xcopy /E /I /Y /Q "%ROOT%\examples\*" "%DIST%\examples"
rem  Атласы иконок и смайлов нужны программе во время работы: без них
rem  «Игровые ресурсы» и смайлики в чате остаются пустыми.
if not exist "%DIST%\assets" mkdir "%DIST%\assets"
if exist "%ROOT%\assets\*" xcopy /E /I /Y /Q "%ROOT%\assets\*" "%DIST%\assets"
if exist "%ROOT%\tables.ini" copy /Y "%ROOT%\tables.ini" "%DIST%\tables.ini" >nul

rem ── Проверка результата ─────────────────────────────────────────
if not exist "%DIST%\pwtool.exe" (
    echo  [x] в dist нет pwtool.exe
    goto :fail
)
if not exist "%DIST%\tools\check_all.py" (
    echo  [x] в dist\tools нет check_all.py — копирование не удалось
    goto :fail
)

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
