//! Проверка типов для `rust/src/probe.rs` без доступа к crates.io.
//!
//! Настоящий крейт тянет eframe/egui и windows-sys — их здесь нет. Поэтому
//! собираем только тот модуль, который менялся: `probe.rs` целиком, с
//! минимальными заглушками вместо `csv` и `workspace` (сигнатуры взяты из
//! настоящих модулей).
//!
//! `windows-sys` заменён одноимённой заглушкой из `../windows-sys-stub`:
//! сигнатуры функций и структур — те же, что в привязках windows-rs 0.61.x.
//!
//! Что тут проверяется: типы вызовов Windows API. Ошибка в сигнатуре
//! (неверный тип базы, лишний параметр) проявилась бы только при сборке на
//! Windows, а на Windows эти проверки запускаются редко.

#![allow(dead_code)]

pub mod csv {
    use std::fs;
    use std::path::Path;

    pub fn cell(s: &str) -> String {
        if s.contains(';') || s.contains('"') || s.contains('\n') || s.contains('\r') {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    }

    pub fn write(path: &Path, header: &[String], rows: &[Vec<String>]) -> Result<(), String> {
        let mut out = vec![0xef, 0xbb, 0xbf];
        out.extend_from_slice(
            header
                .iter()
                .map(|s| cell(s))
                .collect::<Vec<_>>()
                .join(";")
                .as_bytes(),
        );
        out.push(b'\n');
        for row in rows {
            out.extend_from_slice(
                row.iter()
                    .map(|s| cell(s))
                    .collect::<Vec<_>>()
                    .join(";")
                    .as_bytes(),
            );
            out.push(b'\n');
        }
        if let Some(dir) = path.parent() {
            if !dir.as_os_str().is_empty() {
                fs::create_dir_all(dir).map_err(|e| e.to_string())?;
            }
        }
        fs::write(path, out).map_err(|e| e.to_string())
    }
}

pub mod workspace {
    use std::path::PathBuf;

    pub fn root() -> PathBuf {
        PathBuf::from("PWtool")
    }
    pub fn settings_dir() -> PathBuf {
        root().join("Настройки")
    }
    pub fn data_file(dir: &std::path::Path, name: &str, legacy: &[PathBuf]) -> PathBuf {
        let _ = legacy;
        dir.join(name)
    }
    pub fn snapshots() -> PathBuf {
        root().join("Снимки")
    }
    pub fn session_stamp() -> String {
        "2026-12-02_21-36-27".to_string()
    }
}

/// Заглушка `time`: нужны только две функции, которые зовёт probe.rs.
pub mod time {
    pub fn now_unix() -> i64 {
        0
    }
    pub fn format_datetime(unix: i64) -> String {
        format!("{}", unix)
    }
}

#[path = "../../../../rust/src/probe.rs"]
pub mod probe;
