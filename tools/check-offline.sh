#!/bin/sh
# Офлайн-проверка логики PWtool без egui и без Windows.
#
# Полная сборка требует Windows (eframe/egui/rfd). Этот скрипт собирает
# только те модули, где нет egui, и прогоняет их тесты — этого хватает,
# чтобы проверить разбор данных, базу, таблицы и логику интерфейса.
#
# Использование:
#   sh tools/check-offline.sh
#
# Скрипт создаёт временный проект в /tmp/pwtool-offline и запускает
# `cargo test`. Ничего в репозитории не меняется.

set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=${PWTOOL_OFFLINE_DIR:-/tmp/pwtool-offline}

mkdir -p "$WORK/src" "$WORK/tests"

# Список модулей без egui: их можно собрать на любой платформе.
MODULES="crypto net time keys mppc gnet csv fmt characters sqlite base monsters \
skill_names timeline damage dictfit dump inspect gridlogic tables db integrity recover \
sessions actions workspace batch compare events export selftest chat chatwire chatextract setup reports \
sidebyside tick objtab fixed namespace"

{
    echo '// Автоматически: список модулей без egui (см. tools/check-offline.sh).'
    echo '#[allow(dead_code)]'
    for m in $MODULES; do
        # selftest собирается только для тестов — как и в основном пакете.
        [ "$m" = "selftest" ] && echo "#[cfg(test)]"
        echo "#[path = \"$ROOT/rust/src/$m.rs\"]"
        echo "pub mod $m;"
    done
    echo 'pub use pwcap;'
} > "$WORK/src/lib.rs"

cat > "$WORK/Cargo.toml" <<EOF
[package]
name = "pwtool-offline"
version = "0.1.0"
edition = "2021"

[dependencies]
pw-capture = { path = "$ROOT/rust/pwcap" }
EOF

cd "$WORK"

# Примеры для проверок — в корне репозитория.
PWTOOL_REPO="$ROOT"
export PWTOOL_REPO

# Если в sysroot нет rust-lld, линкер нужно переключить на системный.
# Это касается «rustc, поставленного как пакет», и не касается rustup.
SYSROOT=$(rustc --print sysroot 2>/dev/null || echo "")
if [ -n "$SYSROOT" ] && [ ! -e "$SYSROOT/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld" ]; then
    if ! command -v ld.lld >/dev/null 2>&1; then
        # Свой линкер без lld: делаем заглушку, чтобы cc нашёл ld.lld.
        WRAP=${TMPDIR:-/tmp}/ldwrap
        mkdir -p "$WRAP"
        printf '#!/bin/sh\nexec /usr/bin/ld "$@"\n' > "$WRAP/ld.lld"
        chmod +x "$WRAP/ld.lld"
        PATH="$WRAP:$PATH"
        export PATH
    fi
    RUSTFLAGS="${RUSTFLAGS:-} -Clink-self-contained=no -Clinker-features=-lld"
    export RUSTFLAGS
fi

# Образец JSON-снимка: его потом проверяет сторонний парсер
# (tools/check_json.py) — чтобы формат читался не только нашим кодом.
PWTOOL_JSON_SAMPLE="$WORK/json-sample.json"
export PWTOOL_JSON_SAMPLE

# В некоторых офлайн-тулчейнах нет rustdoc (например, в урезанном бандле
# rustc без компонента rust-docs). Тогда doctest-фаза падает не из-за кода,
# а из-за отсутствующего бинаря: обычные тесты при этом полностью проходят.
# В таком случае отключаем только doctest-фазу, а всё остальное — как есть.
CARGO_TEST_ARGS=""
if ! command -v rustdoc >/dev/null 2>&1; then
    echo "rustdoc не найден — doctest-фаза отключена, обычные тесты идут как есть" >&2
    CARGO_TEST_ARGS="--lib --tests"
fi

# shellcheck disable=SC2086
cargo test --offline $CARGO_TEST_ARGS "$@"

if [ -f "$PWTOOL_JSON_SAMPLE" ]; then
    python3 "$ROOT/tools/check_json.py" "$PWTOOL_JSON_SAMPLE"
else
    echo "JSON: образец не создан" >&2
    exit 1
fi
