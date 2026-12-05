// Экспорт всех таблиц записи в один файл.
//
// Часто нужно не «открыть таблицу в программе», а отдать данные: выгрузка
// должна быть одним файлом, который открывается в Excel.
//
// Формат — CSV с разделителем «;» (как принято в этом проекте и как ждёт
// Excel по умолчанию в русской локали). Таблицы идут друг за другом, перед
// каждой — строка-заголовок с её именем. Excel открывает такой файл и
// показывает таблицы одна за другой.

use std::fs;
use std::path::{Path, PathBuf};

/// Собрать все таблицы записи в один CSV.
///
/// Возвращает путь к созданному файлу.
pub fn export_all_tables(dir: &Path) -> Result<PathBuf, String> {
    let mut blocks: Vec<(String, String)> = Vec::new();

    // Таблицы записи.
    for sub in [crate::sessions::TABLES_DIR, "Разборы", "разборы"] {
        let tdir = dir.join(sub);
        let Ok(rd) = fs::read_dir(&tdir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .map(|x| x.eq_ignore_ascii_case("csv"))
                    .unwrap_or(false)
            })
            .collect();
        files.sort();
        for f in files {
            let Ok(text) = fs::read_to_string(&f) else {
                continue;
            };
            let name = f
                .file_stem()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|| "таблица".to_string());
            blocks.push((name, text));
        }
    }

    if blocks.is_empty() {
        return Err("в записи нет ни одной таблицы".to_string());
    }

    // Имя файла — по имени записи, чтобы не затереть чужие выгрузки.
    let stem = dir
        .file_name()
        .map(|x| x.to_string_lossy().into_owned())
        .unwrap_or_else(|| "запись".to_string());
    let out_dir = crate::workspace::ensure_dir(&crate::workspace::reports_dir());
    let mut out = out_dir.join(format!("{}_все_таблицы.csv", stem));
    // Не затираем предыдущую выгрузку.
    let mut n = 2;
    while out.exists() {
        out = out_dir.join(format!("{}_все_таблицы_{}.csv", stem, n));
        n += 1;
    }

    let mut body = String::new();
    for (name, text) in &blocks {
        body.push_str(&format!("# {}\n", name));
        body.push_str(text.trim_end());
        body.push_str("\n\n");
    }
    fs::write(&out, body).map_err(|e| e.to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_fails_when_no_tables() {
        let dir = std::env::temp_dir().join("pwtool_export_empty");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        assert!(export_all_tables(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_collects_csv_tables() {
        let dir = std::env::temp_dir().join("pwtool_export_tables");
        let _ = fs::remove_dir_all(&dir);
        let tables = dir.join(crate::sessions::TABLES_DIR);
        let _ = fs::create_dir_all(&tables);
        fs::write(tables.join("clan.csv"), "a;b\n1;2\n").unwrap();
        fs::write(tables.join("guilds.csv"), "c;d\n3;4\n").unwrap();
        let path = export_all_tables(&dir).expect("выгрузка должна создаться");
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("# clan"));
        assert!(text.contains("# guilds"));
        assert!(text.contains("1;2"));
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir_all(&dir);
    }
}
