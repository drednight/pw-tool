#!/usr/bin/env bash
# ============================================================
#  PWtool — открыть текущую ветку в VS Code (Linux / macOS).
#
#  Подтягивает ветку arena/3855bc2e-pw-tool с GitHub
#  (если её ещё нет локально) и открывает проект в Visual Studio Code.
#
#  Запуск:  ./tools/open-branch.sh
# ============================================================
set -euo pipefail

BRANCH="arena/3855bc2e-pw-tool"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo
echo "  PWtool — открытие ветки $BRANCH"
echo "  -------------------------------------"
echo

if ! command -v git >/dev/null 2>&1; then
    echo "  [x] Git не найден." >&2
    exit 1
fi

echo "  [1/3] Получаем список веток с GitHub..."
git fetch origin "$BRANCH" 2>/dev/null || true

if ! git show-ref --verify --quiet "refs/heads/$BRANCH" \
   && ! git show-ref --verify --quiet "refs/remotes/origin/$BRANCH"; then
    echo "  [x] Ветка $BRANCH не найдена на GitHub." >&2
    exit 1
fi

echo "  [2/3] Переходим на ветку $BRANCH..."
git checkout "$BRANCH"

git pull --ff-only origin "$BRANCH" || echo "  [!] Обновление не удалось, продолжаем с локальной версии."

echo
git status -sb
echo

echo "  [3/3] Открываем проект в VS Code..."
if command -v code >/dev/null 2>&1; then
    code "$ROOT"
else
    echo "  [!] Команда 'code' не найдена."
    echo "      Откройте VS Code вручную: File -> Open Folder -> $ROOT"
fi

echo
echo "  Готово. В VS Code откройте папку rust и нажмите F5."
echo
