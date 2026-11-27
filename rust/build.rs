// Сборка PWtool.
//
// Главное здесь — указать линковщику, где лежит импорт-библиотека
// wpcap.lib (она собирается из системного wpcap.dll от Npcap).
//
// Зачем: cargo ищет файл .cargo\config.toml от текущей папки вверх, а не
// от папки пакета. Если запустить cargo из корня репозитория, конфиг
// внутри rust\ не найдётся, и линковщик не найдёт wpcap.lib:
//   LINK : fatal error LNK1181: не удается открыть входной файл "wpcap.lib"
//
// Поэтому путь к библиотеке добавляется ещё и отсюда — абсолютным,
// и он не зависит от того, из какой папки запущен cargo.

use std::path::Path;

fn main() {
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let native = Path::new(&manifest).join("native");
    if native.is_dir() {
        println!("cargo:rustc-link-search=native={}", native.display());
    }
    // Пересобирать, если импорт-библиотека изменилась.
    println!("cargo:rerun-if-changed=native/wpcap.lib");
    println!("cargo:rerun-if-changed=native/wpcap.def");
}
