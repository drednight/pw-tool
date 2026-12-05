// Отдельная база персонажей: id → ник, класс.
//
// Источник — clan.csv из расшифровок и снимков. Ключ только id: в никах
// встречаются кириллические гомоглифы, поэтому по имени сливать нельзя.
// Файл лежит в PWtool\Таблицы\characters.csv, формат — как у остальных
// таблиц проекта (BOM, разделитель «;», LF).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::actions::read_csv;
use crate::csv;
use crate::workspace;

#[derive(Clone, Debug)]
pub struct Character {
    pub id: u32,
    pub nickname: String,
    pub class: String,
}

#[derive(Default)]
pub struct Book {
    pub by_id: BTreeMap<u32, Character>,
}

impl Book {
    pub fn path() -> PathBuf {
        workspace::data_file(
            &workspace::tables_dir(),
            "characters.csv",
            &[workspace::root().join("characters.csv")],
        )
    }

    pub fn load() -> Self {
        Self::load_from(&Self::path())
    }

    pub fn load_from(path: &Path) -> Self {
        let mut book = Self::default();
        let Ok((header, rows)) = read_csv(path) else {
            return book;
        };
        add_rows(&mut book, &header, &rows);
        book
    }

    pub fn get(&self, id: u32) -> Option<&Character> {
        self.by_id.get(&id)
    }
}

pub fn remove_id(id: u32) -> Result<bool, String> {
    let path = Book::path();
    if !path.exists() {
        return Ok(false);
    }
    remove_id_from(&path, id)
}

fn remove_id_from(path: &Path, id: u32) -> Result<bool, String> {
    let (header, rows) = read_csv(path)?;
    let Some(id_column) = header.iter().position(|name| name.trim() == "id") else {
        return Err(format!("в {} нет столбца id", path.display()));
    };
    let original_len = rows.len();
    let retained: Vec<Vec<String>> = rows
        .into_iter()
        .filter(|row| {
            row.get(id_column)
                .and_then(|value| value.trim().parse::<u32>().ok())
                != Some(id)
        })
        .collect();
    let removed = retained.len() != original_len;
    if removed {
        csv::write(&path, &header, &retained)?;
    }
    Ok(removed)
}

fn add_rows(book: &mut Book, header: &[String], rows: &[Vec<String>]) -> usize {
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick), Some(c_class)) = (col("id"), col("Никнейм"), col("Класс"))
    else {
        return 0;
    };
    let mut duplicates = 0;
    for row in rows {
        let get = |i: usize| row.get(i).map(String::as_str).unwrap_or("").trim();
        let Ok(id) = get(c_id).parse::<u32>() else {
            continue;
        };
        let nickname = get(c_nick).to_string();
        if id == 0 || nickname.is_empty() {
            continue;
        }
        if book.by_id.contains_key(&id) {
            duplicates += 1;
        }
        book.by_id.insert(
            id,
            Character {
                id,
                nickname,
                class: get(c_class).to_string(),
            },
        );
    }
    duplicates
}

/// Что получилось при слиянии файлов.
#[derive(Clone, Copy, Debug, Default)]
pub struct Merge {
    pub added: usize,
    pub duplicates: usize,
    pub total: usize,
}

/// Все clan.csv, которые уже есть в проекте: записи, снимки и файлы
/// пользователя.
///
/// Сортировка по имени даёт порядок от старых к новым — новый файл перекрывает старый.
pub fn default_sources() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for base in [workspace::recordings(), workspace::snapshots()] {
        let Ok(entries) = fs::read_dir(base) else {
            continue;
        };
        for e in entries.flatten() {
            // Таблицы записи лежат в `таблицы\`; в корне ищем только у
            // старых записей, сделанных до перехода на единую структуру.
            let dir = e.path();
            for sub in [dir.join(crate::sessions::TABLES_DIR), dir] {
                let csv = sub.join("clan.csv");
                if csv.exists() {
                    out.push(csv);
                    break;
                }
            }
        }
    }
    // Пользовательский файл клана: сперва новое место, потом старый корень.
    for csv in [
        workspace::tables_dir().join("clan.csv"),
        workspace::project_root().join("clan.csv"),
    ] {
        if csv.exists() {
            out.push(csv);
        }
    }
    out.sort();
    out
}

fn merge_into(book: &mut Book, paths: &[PathBuf]) -> Merge {
    let before = book.by_id.len();
    let mut duplicates = 0;
    for path in paths {
        if let Ok((header, rows)) = read_csv(path) {
            duplicates += add_rows(book, &header, &rows);
        }
    }
    Merge {
        added: book.by_id.len().saturating_sub(before),
        duplicates,
        total: book.by_id.len(),
    }
}

fn write(book: &Book, path: &Path) -> Result<(), String> {
    let header: Vec<String> = ["id", "Никнейм", "Класс"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let rows: Vec<Vec<String>> = book
        .by_id
        .values()
        .map(|c| vec![c.id.to_string(), c.nickname.clone(), c.class.clone()])
        .collect();
    csv::write(path, &header, &rows)
}

/// Добавить персонажей из clan.csv в общую базу. Повторные id не создают
/// новых строк: побеждает запись из файла, идущего позже в списке.
pub fn merge_files(paths: &[PathBuf]) -> Result<Merge, String> {
    let mut book = Book::load();
    let merge = merge_into(&mut book, paths);
    write(&book, &Book::path())?;
    Ok(merge)
}

/// Собрать базу из всех найденных clan.csv. Возвращает число прочитанных файлов.
pub fn refresh() -> Result<(Merge, usize), String> {
    let sources = default_sources();
    let merge = merge_files(&sources)?;
    Ok((merge, sources.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_keeps_unique_ids() {
        let base = std::env::temp_dir().join(format!("pwtool_chars_test_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let a = base.join("a.csv");
        let b = base.join("b.csv");
        let header = ["id".into(), "Никнейм".into(), "Класс".into()];
        csv::write(
            &a,
            &header,
            &[vec!["1".into(), "Вася".into(), "Воин".into()]],
        )
        .unwrap();
        csv::write(
            &b,
            &header,
            &[
                vec!["1".into(), "Вася2".into(), "Маг".into()],
                vec!["2".into(), "Петя".into(), "Жрец".into()],
            ],
        )
        .unwrap();
        let mut book = Book::default();
        let m = merge_into(&mut book, &[a, b]);
        assert_eq!(m.added, 2);
        assert_eq!(m.duplicates, 1);
        assert_eq!(book.get(1).unwrap().nickname, "Вася2");
        let out = base.join("characters.csv");
        write(&book, &out).unwrap();
        assert_eq!(Book::load_from(&out).get(2).unwrap().class, "Жрец");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn remove_id_keeps_other_characters() {
        let base =
            std::env::temp_dir().join(format!("pwtool_chars_remove_test_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("characters.csv");
        let header = ["id".into(), "Никнейм".into(), "Класс".into()];
        csv::write(
            &path,
            &header,
            &[
                vec!["123".into(), "broken".into(), "".into()],
                vec!["456".into(), "valid".into(), "Маг".into()],
            ],
        )
        .unwrap();
        assert!(remove_id_from(&path, 123).unwrap());
        assert!(!remove_id_from(&path, 123).unwrap());
        let book = Book::load_from(&path);
        assert!(book.get(123).is_none());
        assert_eq!(book.get(456).unwrap().nickname, "valid");
        let _ = fs::remove_dir_all(&base);
    }
}
