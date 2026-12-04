// Просмотр любого файла записи в одном окне.
//
// Текст, CSV-таблица и двоичный поток показываются здесь же, без внешних
// программ: так видно и `s2c.bin`, и таблицы, и отчёты в одном месте.

use std::fs;
use std::path::Path;

use crate::actions;

/// Больше этого текст в память не читаем — такие файлы смотрим снаружи.
const MAX_TEXT: u64 = 8 * 1024 * 1024;
/// Сколько байт двоичного файла показываем в hex.
const MAX_HEX: usize = 32 * 1024;
/// Сколько строк CSV отдаём в таблицу.
const MAX_ROWS: usize = 20_000;

pub enum Content {
    Text(String),
    Table {
        header: Vec<String>,
        rows: Vec<Vec<String>>,
        truncated: bool,
    },
    Hex {
        text: String,
        shown: usize,
        total: u64,
    },
    Empty,
    TooBig(u64),
}

fn extension(path: &Path) -> String {
    path.extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Прочитать файл для показа. Ошибка чтения — это не падение, а сообщение.
pub fn load(path: &Path) -> Result<Content, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("это папка, а не файл".into());
    }
    if meta.len() == 0 {
        return Ok(Content::Empty);
    }
    let ext = extension(path);
    if ext == "csv" {
        if meta.len() > MAX_TEXT {
            return Ok(Content::TooBig(meta.len()));
        }
        let (mut header, mut rows) = actions::read_csv(path)?;
        let truncated = rows.len() > MAX_ROWS;
        if truncated {
            rows.truncate(MAX_ROWS);
        }
        if header.is_empty() {
            header = vec!["Столбец".to_string()];
        }
        return Ok(Content::Table {
            header,
            rows,
            truncated,
        });
    }
    if meta.len() > MAX_TEXT {
        return Ok(Content::TooBig(meta.len()));
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    match as_text(&bytes) {
        Some(text) => Ok(Content::Text(text)),
        None => {
            let shown = bytes.len().min(MAX_HEX);
            Ok(Content::Hex {
                text: hex(&bytes[..shown]),
                shown,
                total: meta.len(),
            })
        }
    }
}

/// Текст, если байты похожи на текст: UTF-8, UTF-16 или BOM.
fn as_text(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return std::str::from_utf8(&bytes[3..])
            .ok()
            .map(|s| s.to_string());
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Some(utf16(&bytes[2..], true));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Some(utf16(&bytes[2..], false));
    }
    // Нулевые байты в первой порции — почти всегда двоичный файл.
    let sample = &bytes[..bytes.len().min(8192)];
    let nul = sample.iter().filter(|b| **b == 0).count();
    if nul * 20 > sample.len() {
        return None;
    }
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Some(s.to_string());
    }
    // Битая кодировка: показываем, только если управляющих символов мало.
    let text = String::from_utf8_lossy(bytes);
    let total = text.chars().count().max(1);
    let bad = text
        .chars()
        .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    (bad * 50 < total).then(|| text.into_owned())
}

fn utf16(bytes: &[u8], little_endian: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if little_endian {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 4);
    for (i, chunk) in bytes.chunks(16).enumerate() {
        out.push_str(&format!("{:08X}  ", i * 16));
        for b in chunk {
            out.push_str(&format!("{:02X} ", b));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" |");
        for b in chunk {
            out.push(if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str, body: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pwtool_fileview_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join(name);
        fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn text_binary_and_csv_are_recognised() {
        let text = temp("a.txt", "привет\nмир".as_bytes());
        assert!(matches!(load(&text).unwrap(), Content::Text(_)));

        let bin = temp("s2c.bin", &[0u8, 1, 2, 3, 0, 255]);
        match load(&bin).unwrap() {
            Content::Hex { shown, total, .. } => {
                assert_eq!(shown, 6);
                assert_eq!(total, 6);
            }
            _ => panic!("двоичный файл должен показываться как hex"),
        }

        let csv = temp("t.csv", "a;b\n1;2\n".as_bytes());
        match load(&csv).unwrap() {
            Content::Table { header, rows, .. } => {
                assert_eq!(header, vec!["a", "b"]);
                assert_eq!(rows, vec![vec!["1", "2"]]);
            }
            _ => panic!("csv должен показываться таблицей"),
        }
    }

    #[test]
    fn utf16_text_is_decoded() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "ок".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        assert_eq!(as_text(&bytes).as_deref(), Some("ок"));
    }
}
