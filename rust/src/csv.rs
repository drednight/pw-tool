// Запись CSV в стиле проекта: разделитель «;», BOM для Excel, перенос строки LF.

use std::fs;
use std::path::Path;

/// Экранировать значение ячейки.
pub fn cell(s: &str) -> String {
    if s.contains(';') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// Собрать содержимое CSV-файла.
pub fn text(header: &[String], rows: &[Vec<String>]) -> Vec<u8> {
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
    out
}

/// Записать CSV на диск.
pub fn write(path: &Path, header: &[String], rows: &[Vec<String>]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
    }
    fs::write(path, text(header, rows)).map_err(|e| e.to_string())
}
