// Извлечение чата из расшифрованного потока s2c.
//
// Разбор тел пакетов живёт в `chatwire`; здесь — превращение найденных
// реплик в CSV того же формата, который читает просмотрщик `chat.rs`:
//   время;тип;канал;набор;id;автор;текст;смещение
//
// «набор» — номер набора смайлов (`emotion`), а не канал. Это то же число,
// что в маркере `<set:index>` и в имени файла `Emotions<set>.txt`.
// Старые CSV из 7 колонок (где «канал» на самом деле был набором) ещё
// читаются просмотрщиком.
//
// Время берётся из карты смещение→секунды (`s2c_time.csv`), если она есть.
// Без карты колонка времени остаётся пустой: выдумывать время нельзя.
//
// Файл `чат_весь.csv` кладётся рядом с `s2c.bin` — в папку записи.

use std::fs;
use std::path::Path;

use crate::chatwire::{self, Line};

/// Имя файла отчёта чата.
pub const FILE_NAME: &str = "чат_весь.csv";

/// Заголовок CSV: он же используется просмотрщиком.
pub const HEADER: [&str; 8] = [
    "время",
    "тип",
    "канал",
    "набор",
    "id",
    "автор",
    "текст",
    "смещение",
];

/// Вид реплики по типу пакета.
fn kind_name(kind: u32) -> &'static str {
    match kind {
        chatwire::T_PLAYER => "реплика игрока",
        chatwire::T_SHORT => "короткая реплика",
        chatwire::T_SYSTEM => "системное сообщение",
        _ => "неизвестно",
    }
}

/// Экранировать поле CSV (разделитель `;`).
fn csv_field(s: &str) -> String {
    if s.contains(';') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Карта «смещение в потоке → время в секундах».
///
/// Читает `s2c_time.csv` (формат `offset;seconds`). Если файла нет,
/// карта пустая и колонка времени остаётся пустой.
pub fn load_time_map(path: &Path) -> Vec<(usize, f64)> {
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue;
        }
        let mut it = line.split(';');
        let (Some(o), Some(s)) = (it.next(), it.next()) else {
            continue;
        };
        let (Ok(o), Ok(s)) = (o.trim().parse::<usize>(), s.trim().parse::<f64>()) else {
            continue;
        };
        out.push((o, s));
    }
    out.sort_by_key(|(o, _)| *o);
    out
}

/// Время по смещению: ближайшая граница не позже данного смещения.
fn time_at(map: &[(usize, f64)], offset: usize) -> String {
    if map.is_empty() {
        return String::new();
    }
    let mut found: Option<f64> = None;
    for (o, t) in map {
        if *o <= offset {
            found = Some(*t);
        } else {
            break;
        }
    }
    match found {
        Some(t) => format!("{:.3}", t),
        None => String::new(),
    }
}

/// Собрать CSV по репликам.
///
/// Текст пишется как есть, вместе с клиентской разметкой (`<0><3:39>`) и
/// служебными символами: их показывает и прячет сам просмотрщик (`chat.rs`),
/// поэтому выбрасывать их здесь — значило бы потерять данные без нужды.
pub fn to_csv(lines: &[Line], time_map: &[(usize, f64)]) -> String {
    to_csv_named(lines, time_map, &std::collections::BTreeMap::new())
}

/// То же, но с подстановкой ника по ID автора (для коротких реплик).
pub fn to_csv_named(
    lines: &[Line],
    time_map: &[(usize, f64)],
    names: &std::collections::BTreeMap<u32, String>,
) -> String {
    let mut out = String::new();
    out.push_str(&HEADER.join(";"));
    out.push('\n');
    for l in lines {
        let time = time_at(time_map, l.offset);
        let author = if !l.author.is_empty() {
            l.author.clone()
        } else {
            l.author_id
                .and_then(|id| names.get(&id).cloned())
                .unwrap_or_default()
        };
        let id = l.author_id.map(|id| id.to_string()).unwrap_or_default();
        out.push_str(
            &[
                csv_field(&time),
                csv_field(kind_name(l.kind)),
                csv_field(&l.channel.to_string()),
                csv_field(&l.emotion.to_string()),
                csv_field(&id),
                csv_field(&author),
                csv_field(&l.text),
                csv_field(&l.offset.to_string()),
            ]
            .join(";"),
        );
        out.push('\n');
    }
    out
}

/// Извлечь чат из потока и записать `чат_весь.csv` рядом с потоком.
///
/// Возвращает число найденных реплик. Если потока нет — 0 и никакой ошибки:
/// чат не обязателен для каждой записи.
pub fn extract_to_csv(s2c_path: &Path) -> usize {
    let Ok(bytes) = fs::read(s2c_path) else {
        return 0;
    };
    let lines = chatwire::extract(&bytes);
    if lines.is_empty() {
        return 0;
    }
    let time_map = load_time_map(&s2c_path.with_file_name("s2c_time.csv"));
    let dir = s2c_path.parent().unwrap_or(Path::new("."));
    let names = load_author_names(dir);
    let out = dir.join(FILE_NAME);
    let _ = fs::write(&out, to_csv_named(&lines, &time_map, &names));
    lines.len()
}

/// Ники авторов из таблиц этой же записи: короткие реплики несут только ID.
pub fn load_author_names(dir: &Path) -> std::collections::BTreeMap<u32, String> {
    let mut out = std::collections::BTreeMap::new();
    for name in ["entities.csv", "classes.csv", "clan.csv", "role_faction.csv"] {
        for path in [
            dir.join(crate::sessions::TABLES_DIR).join(name),
            dir.join(name),
        ] {
            let Ok((header, rows)) = crate::actions::read_csv(&path) else {
                continue;
            };
            let col = |n: &str| header.iter().position(|h| h.trim() == n);
            let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
                continue;
            };
            for row in rows {
                let Some(id) = row.get(c_id).and_then(|v| v.trim().parse::<u32>().ok()) else {
                    continue;
                };
                let nick = row.get(c_nick).map(|v| v.trim()).unwrap_or("");
                if id > 0 && !nick.is_empty() {
                    out.entry(id).or_insert_with(|| nick.to_string());
                }
            }
            break;
        }
    }
    out
}

/// Разобрать поток и вернуть реплики (без записи на диск).
pub fn lines_of(s2c: &[u8]) -> Vec<Line> {
    chatwire::extract(s2c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_has_expected_header() {
        let out = to_csv(&[], &[]);
        assert_eq!(
            out.trim_end(),
            "время;тип;канал;набор;id;автор;текст;смещение"
        );
    }

    #[test]
    fn row_contains_all_fields() {
        let line = Line {
            kind: chatwire::T_PLAYER,
            offset: 1234,
            channel: 3,
            emotion: 1,
            author: "Sonker".into(),
            author_id: Some(42),
            text: "Продам Император".into(),
        };
        let map = vec![(1000usize, 1.5f64)];
        let out = to_csv(&[line], &map);
        let row = out.lines().nth(1).expect("должна быть строка");
        let f: Vec<&str> = row.split(';').collect();
        assert_eq!(f.len(), 8);
        assert_eq!(f[0], "1.500");
        assert_eq!(f[1], "реплика игрока");
        assert_eq!(f[2], "3");
        assert_eq!(f[3], "1");
        assert_eq!(f[5], "Sonker");
        assert_eq!(f[6], "Продам Император");
        assert_eq!(f[7], "1234");
    }

    /// Разметка клиента сохраняется: её показывает просмотрщик.
    #[test]
    fn client_markup_is_kept_in_csv() {
        let line = Line {
            kind: chatwire::T_SHORT,
            offset: 7,
            channel: 0,
            emotion: 3,
            author: String::new(),
            author_id: None,
            text: "\u{e000}<0><3:39>на кх +7".into(),
        };
        let out = to_csv(&[line], &[]);
        assert!(
            out.contains("<0><3:39>на кх +7"),
            "разметка должна сохраняться: {}",
            out
        );
    }

    #[test]
    fn semicolon_in_text_is_quoted() {
        let line = Line {
            kind: chatwire::T_SYSTEM,
            offset: 1,
            channel: 0,
            emotion: 0,
            author: String::new(),
            author_id: None,
            text: "а;б".into(),
        };
        let out = to_csv(&[line], &[]);
        assert!(
            out.contains("\"а;б\""),
            "поля с ';' должны быть в кавычках: {}",
            out
        );
    }

    #[test]
    fn time_map_is_read_and_used() {
        let dir = std::env::temp_dir().join("pwtool_chatwire_test");
        let _ = fs::create_dir_all(&dir);
        let csv = dir.join("s2c_time.csv");
        fs::write(&csv, "offset;seconds\n100;1.5\n200;2.5\n").unwrap();
        let map = load_time_map(&csv);
        assert_eq!(map.len(), 2);
        assert_eq!(time_at(&map, 150), "1.500");
        assert_eq!(time_at(&map, 250), "2.500");
        assert_eq!(time_at(&map, 50), "");
        let _ = fs::remove_dir_all(&dir);
    }
}
