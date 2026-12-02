// Сохранённые снимки таблиц: дата, источник, строки и сам CSV.

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Saved {
    pub id: String,
    pub dir: PathBuf,
    pub saved: String,
    pub source: String,
    pub rows_count: usize,
    pub header: Vec<String>,
    pub data: Vec<Vec<String>>,
    pub label: String,
}

pub fn folder() -> PathBuf {
    crate::workspace::snapshots()
}

#[cfg(windows)]
fn now_text() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    unsafe {
        let mut t: SYSTEMTIME = std::mem::zeroed();
        GetLocalTime(&mut t);
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
        )
    }
}

#[cfg(not(windows))]
fn now_text() -> String {
    "----_--_-- --:--:--".into()
}

fn csv_text(header: &[String], data: &[Vec<String>]) -> Vec<u8> {
    let cell = |s: &str| {
        if s.contains(';') || s.contains('"') || s.contains('\n') {
            format!("\"{}\"", s.replace('"', "\"\""))
        } else {
            s.to_string()
        }
    };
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
    for row in data {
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

pub fn save_rows(
    source: &Path,
    table: &str,
    header: &[String],
    data: &[Vec<String>],
    session: Option<&Path>,
) -> Result<Saved, String> {
    // Папка снимка — с датой, временем и названием таблицы:
    // «2026-11-27_18-30-00_clan».
    let id = format!("{}_{}", crate::workspace::session_stamp(), table);
    let dir = folder().join(&id);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    fs::write(dir.join(format!("{}.csv", table)), csv_text(header, data))
        .map_err(|e| e.to_string())?;
    if let Some(s) = session {
        if s.exists() {
            let _ = fs::copy(s, dir.join("session.txt"));
        }
    }
    let saved = now_text();
    let meta = format!(
        "saved = {}\nsource = {}\nrows = {}\ntable = {}\n\n\
         Снимок таблицы PWtool. Файл: {}.csv\n",
        saved,
        source.display(),
        data.len(),
        table,
        table
    );
    fs::write(dir.join("meta.txt"), meta).map_err(|e| e.to_string())?;
    Ok(Saved {
        id: id.clone(),
        dir,
        saved: saved.clone(),
        source: source.to_string_lossy().into_owned(),
        rows_count: data.len(),
        header: header.to_vec(),
        data: data.to_vec(),
        label: format!("{} — {} · {} строк", saved, table, data.len()),
    })
}

/// Снимок таблицы клана из папки записи.
///
/// Таблицы живут в подпапке `таблицы\`; в корне ищем только у старых
/// записей, сделанных до перехода на единую структуру.
pub fn save_dir(source: &Path, result_dir: &Path) -> Result<Option<Saved>, String> {
    let csv = result_dir
        .join(crate::sessions::TABLES_DIR)
        .join("clan.csv");
    let csv = if csv.exists() {
        csv
    } else {
        let root = result_dir.join("clan.csv");
        if !root.exists() {
            return Ok(None);
        }
        root
    };
    let (header, data) = crate::actions::read_csv(&csv)?;
    let session = result_dir.join("session.txt");
    save_rows(source, "clan", &header, &data, Some(&session)).map(Some)
}

fn meta_value(meta: &str, key: &str) -> String {
    meta.lines()
        .find_map(|l| l.strip_prefix(&format!("{} = ", key)))
        .unwrap_or("")
        .to_string()
}

pub fn list() -> Vec<Saved> {
    let root = folder();
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let id = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let meta = fs::read_to_string(dir.join("meta.txt")).unwrap_or_default();
        let table = meta_value(&meta, "table");
        let name = if table.is_empty() {
            "clan".to_string()
        } else {
            table.clone()
        };
        let csv = dir.join(format!("{}.csv", name));
        if !csv.exists() {
            continue;
        }
        let Ok((header, data)) = crate::actions::read_csv(&csv) else {
            continue;
        };
        let saved = meta_value(&meta, "saved");
        let rows_count = data.len();
        out.push(Saved {
            id: id.clone(),
            label: format!("{} — {} · {} строк", saved, name, rows_count),
            dir,
            saved,
            source: meta_value(&meta, "source"),
            rows_count,
            header,
            data,
        });
    }
    out.sort_by(|a, b| b.id.cmp(&a.id));
    out
}
