@echo off
rem ============================================================
rem  PWtool — открыть текущую ветку в VS Code.
rem
rem  Скрипт подтягивает ветку arena/3855bc2e-pw-tool с GitHub
rem  (если её ещё нет локально) и открывает проект в Visual Studio Code.
rem
rem  Запуск: двойной клик по файлу или
rem          tools\open-branch.cmd
rem ============================================================
setlocal
set "BRANCH=arena/3855bc2e-pw-tool"
set "HERE=%~dp0"
set "ROOT=%HERE%.."

cd /d "%ROOT%"

echo.
echo  PWtool — открытие ветки %BRANCH%
echo  -------------------------------------
echo.

where git >nul 2>nul
if errorlevel 1 (
    echo  [x] Git не найден. Установите Git for Windows: https://git-scm.com/download/win
    goto :fail
)

git rev-parse --is-inside-work-tree >nul 2>nul
if errorlevel 1 (
    echo  [x] Это не git-репозиторий: %ROOT%
    goto :fail
)

echo  [1/3] Получаем список веток с GitHub...
git fetch origin %BRANCH% 2>nul

if exist "%ROOT%\.git\refs\heads\%BRANCH%" goto :have_branch
git show-ref --verify --quiet "refs/remotes/origin/%BRANCH%"
if errorlevel 1 goto :no_branch
goto :have_branch

:no_branch
echo  [x] Ветка %BRANCH% не найдена на GitHub.
echo      Проверьте имя ветки или авторизацию (gh auth login).
goto :fail

:have_branch
echo  [2/3] Переходим на ветку %BRANCH%...
git checkout %BRANCH%
if errorlevel 1 (
    echo  [!] Не удалось переключиться: сначала сохраните или спрячьте текущие изменения.
    goto :fail
)

git pull --ff-only origin %BRANCH%
if errorlevel 1 (
    echo  [!] Обновление не удалось, продолжаем с локальной версии.
)

echo.
echo  Ветка: 
git status -sb

echo.
echo  [3/3] Открываем проект в VS Code...
where code >nul 2>nul
if errorlevel 1 (
    echo  [!] Команда 'code' не найдена.
    echo      Откройте VS Code вручную и выполните: File -^> Open Folder -^> %ROOT%
    echo      Либо установите VS Code и перезапустите этот скрипт.
    goto :done
)

code "%ROOT%"
if errorlevel 1 (
    code "%ROOT%\rust"
)

:done
echo.
echo  Готово. В VS Code откройте папку rust и нажмите F5.
echo.
pause
exit /b 0

:fail
echo.
pause
exit /b 1
