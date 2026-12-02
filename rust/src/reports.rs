// Единый список всех разборов: находит готовые отчёты в PWtool\ и умеет
// сохранять новые с меткой времени. CSV/MD показываются внутри приложения,
// PDF открывается системным просмотрщиком — без новых зависимостей.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::{actions, csv, time, workspace};

/// Максимальный размер текстового отчёта, который читаем в память целиком.
const MAX_TEXT: u64 = 4 * 1024 * 1024;
/// Сколько строк CSV отдаём в таблицу просмотра.
const MAX_ROWS: usize = 20_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Markdown,
    Csv,
    Pdf,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Markdown => "MD",
            Kind::Csv => "CSV",
            Kind::Pdf => "PDF",
        }
    }

    pub fn icon(self) -> &'static str {
        match self {
            Kind::Markdown => "▤",
            Kind::Csv => "▦",
            Kind::Pdf => "▧",
        }
    }

    fn from_path(path: &Path) -> Option<Self> {
        match path
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "md" => Some(Kind::Markdown),
            "csv" => Some(Kind::Csv),
            "pdf" => Some(Kind::Pdf),
            _ => None,
        }
    }
}

/// Один файл-разбор в общем списке.
#[derive(Clone, Debug)]
pub struct Entry {
    pub path: PathBuf,
    pub kind: Kind,
    pub name: String,
    /// Откуда файл: `Разбор боя`, `Записи\2026-...`, `Снимки\...`.
    pub source: String,
    pub modified: i64,
    pub size: u64,
    /// Короткая приписка для списка: число строк/записей или размер.
    pub brief: String,
}

/// Что показываем при открытии файла.
pub enum Preview {
    Text(String),
    Table {
        header: Vec<String>,
        rows: Vec<Vec<String>>,
        truncated: bool,
    },
    Pdf,
}

fn modified_unix(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Файл считается разбором, только если он лежит внутри одной из папок
/// рабочего пространства. Прямо в `PWtool\` лежат настройки и справочники
/// пользователя — это не отчёты, поэтому они не попадают в список.
fn report_file(path: &Path, root: &Path) -> bool {
    if Kind::from_path(path).is_none() {
        return false;
    }
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    // Прямо в PWtool\ лежат настройки и справочники — не отчёты.
    if rel.components().count() < 2 {
        return false;
    }
    // Служебные папки: ключи, настройки и справочники навыков — не разборы.
    let lower = path.to_string_lossy().to_lowercase();
    for skip in ["skills", "ключи", "настройки"] {
        if lower.contains(&format!("\\{}\\", skip)) || lower.contains(&format!("/{}/", skip)) {
            return false;
        }
    }
    true
}

fn brief(path: &Path, kind: Kind, size: u64) -> String {
    if kind == Kind::Pdf {
        return format!("{} КБ", size / 1024);
    }
    let Ok(bytes) = fs::read(path) else {
        return format!("{} КБ", size / 1024);
    };
    let lines = bytes
        .iter()
        .filter(|b| **b == b'\n')
        .count()
        .saturating_sub(1);
    if kind == Kind::Csv {
        format!("{} записей", lines)
    } else {
        format!("{} строк", lines + 1)
    }
}

/// Найти все готовые разборы. Вызывается при открытии вкладки и по кнопке
/// «обновить» — отдельный индекс-файл не нужен: ничего не может «забыться».
pub fn discover() -> Vec<Entry> {
    let root = workspace::root();
    let mut stack = vec![root.clone()];
    let mut out = Vec::new();
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                let name = entry.file_name().to_string_lossy().to_lowercase();
                // Справочники навыков и служебные папки ОС не разборы.
                if name == "skills" || name.starts_with('.') || name == "target" {
                    continue;
                }
                stack.push(path);
            } else if meta.is_file() && report_file(&path, &root) {
                let Some(kind) = Kind::from_path(&path) else {
                    continue;
                };
                let name = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let source = path
                    .parent()
                    .and_then(|p| p.strip_prefix(&root).ok())
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let brief_text = brief(&path, kind, meta.len());
                out.push(Entry {
                    path,
                    kind,
                    name,
                    source,
                    modified: modified_unix(&meta),
                    size: meta.len(),
                    brief: brief_text,
                });
            }
        }
    }
    out.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// Прочитать выбранный файл для показа внутри приложения.
pub fn preview(path: &Path) -> Result<Preview, String> {
    let Some(kind) = Kind::from_path(path) else {
        return Ok(Preview::Pdf);
    };
    match kind {
        Kind::Pdf => Ok(Preview::Pdf),
        Kind::Markdown => {
            let meta = fs::metadata(path).map_err(|e| e.to_string())?;
            if meta.len() > MAX_TEXT {
                return Err(format!(
                    "файл больше {} МБ — откройте его внешней программой",
                    MAX_TEXT / 1024 / 1024
                ));
            }
            let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
            Ok(Preview::Text(
                text.trim_start_matches('\u{feff}').to_string(),
            ))
        }
        Kind::Csv => {
            let (mut header, mut rows) = actions::read_csv(path)?;
            let truncated = rows.len() > MAX_ROWS;
            if truncated {
                rows.truncate(MAX_ROWS);
            }
            if header.is_empty() {
                header = vec!["Столбец".to_string()];
            }
            Ok(Preview::Table {
                header,
                rows,
                truncated,
            })
        }
    }
}

/// Имя файла с датой и номером, если в эту секунду уже сохраняли отчёт.
fn stamp_path(dir: &Path, label: &str, ext: &str) -> PathBuf {
    let stamp = time::format_stamp(time::now_unix())
        .replace(':', "-")
        .replace(' ', "_");
    let base = format!("{}_{}.{}", label, stamp, ext);
    let mut path = dir.join(&base);
    let mut n = 1;
    while path.exists() {
        path = dir.join(format!("{}_{}_{}.{}", label, stamp, n, ext));
        n += 1;
    }
    path
}

/// Сохранить табличный отчёт в `PWtool\Разбор боя\` с меткой времени.
pub fn save_table(label: &str, header: &[String], rows: &[Vec<String>]) -> Result<PathBuf, String> {
    let dir = workspace::ensure_dir(&workspace::damage_out());
    let path = stamp_path(&dir, label, "csv");
    csv::write(&path, header, rows)?;
    Ok(path)
}

/// Сохранить текстовый отчёт в `PWtool\Разбор боя\` с меткой времени.
pub fn save_text(label: &str, body: &str) -> Result<PathBuf, String> {
    let dir = workspace::ensure_dir(&workspace::damage_out());
    save_text_in(&dir, label, body)
}

/// Сохранить текстовый отчёт в указанную папку.
///
/// Отчёты по записи должны лежать в папке самой записи — тогда видно,
/// к какой записи относится каждый файл. Поэтому у `save_text` есть
/// вариант с явной папкой.
pub fn save_text_in(dir: &Path, label: &str, body: &str) -> Result<PathBuf, String> {
    let dir = workspace::ensure_dir(dir);
    let path = stamp_path(&dir, label, "md");
    let text = format!(
        "# {}\n\nСоздан: {}\n\n{}",
        label,
        time::format_stamp(time::now_unix()),
        body
    );
    fs::write(&path, text).map_err(|e| e.to_string())?;
    Ok(path)
}

/// Сохранить табличный отчёт в указанную папку.
pub fn save_table_in(dir: &Path, label: &str, header: &[String], rows: &[Vec<String>]) -> Result<PathBuf, String> {
    let dir = workspace::ensure_dir(dir);
    let path = stamp_path(&dir, label, "csv");
    csv::write(&path, header, rows)?;
    Ok(path)
}

/// Найти `tools\md_to_pdf.py` рядом с exe или в текущей папке.
///
/// PDF делается снаружи: в программе нет тяжёлой библиотеки, а скрипт
/// использует уже установленный PyMuPDF. Если Python или скрипт не найдены,
/// это не ошибка отчёта — Markdown и CSV уже сохранены.
fn pdf_script() -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("tools").join("md_to_pdf.py"));
            // exe в rust\target\release — поднимаемся к корню репозитория.
            candidates.push(
                dir.join("..")
                    .join("..")
                    .join("..")
                    .join("tools")
                    .join("md_to_pdf.py"),
            );
        }
    }
    candidates.push(PathBuf::from("tools").join("md_to_pdf.py"));
    candidates.into_iter().find(|p| p.exists())
}

/// Сделать PDF рядом с Markdown-отчётом. Возвращает путь к PDF.
pub fn export_pdf(md: &Path) -> Result<PathBuf, String> {
    let script = pdf_script().ok_or_else(|| "не найден tools\\md_to_pdf.py".to_string())?;
    let mut cmd = std::process::Command::new("python");
    cmd.arg(&script).arg(md);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // Без мелькающего окна консоли.
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd.output().map_err(|e| format!("python: {}", e))?;
    let pdf = md.with_extension("pdf");
    if out.status.success() && pdf.exists() {
        Ok(pdf)
    } else {
        let text = String::from_utf8_lossy(&out.stderr);
        Err(format!(
            "pdf: {}",
            text.trim().lines().next().unwrap_or("ошибка")
        ))
    }
}

/// Показать файл системной программой (для PDF и «открыть исходный файл»).
pub fn open_external(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("файл {} не найден", path.display()));
    }
    #[cfg(windows)]
    let result = std::process::Command::new("explorer").arg(path).spawn();
    #[cfg(not(windows))]
    let result = std::process::Command::new("xdg-open").arg(path).spawn();
    result.map(|_| ()).map_err(|e| e.to_string())
}

/// Открыть папку, где лежит отчёт.
pub fn open_folder(path: &Path) -> Result<(), String> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    actions::open_folder(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_and_filter() {
        let root = Path::new("root");
        assert_eq!(Kind::from_path(Path::new("a.md")), Some(Kind::Markdown));
        assert_eq!(Kind::from_path(Path::new("a.csv")), Some(Kind::Csv));
        assert_eq!(Kind::from_path(Path::new("a.pdf")), Some(Kind::Pdf));
        assert_eq!(Kind::from_path(Path::new("a.bin")), None);
        // Корневой справочник не считается разбором, вложенный отчёт — считается.
        assert!(!report_file(&root.join("chat_channels.csv"), root));
        assert!(report_file(&root.join("Разбор боя").join("бой.csv"), root));
        assert!(!report_file(
            &root.join("skills").join("skill_names.csv"),
            root
        ));
        // Служебные папки (ключи, настройки) — не разборы.
        assert!(!report_file(&root.join("Ключи").join("keys.csv"), root));
        assert!(!report_file(
            &root.join("Настройки").join("что.csv"),
            root
        ));
        // А вот эти — обычные разборы.
        assert!(report_file(&root.join("Отчёты").join("чат.csv"), root));
        assert!(report_file(&root.join("Таблицы").join("персонажи.csv"), root));
    }

    #[test]
    fn preview_csv_reads_semicolon_and_bom() {
        let dir = std::env::temp_dir().join(format!("pwtool_report_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let path = dir.join("t.csv");
        fs::write(
            &path,
            csv::text(&["a".into(), "b".into()], &[vec!["1".into(), "x;y".into()]]),
        )
        .unwrap();
        match preview(&path).unwrap() {
            Preview::Table { header, rows, .. } => {
                assert_eq!(header, vec!["a", "b"]);
                assert_eq!(rows, vec![vec!["1", "x;y"]]);
            }
            _ => panic!("expected table"),
        }
        let _ = fs::remove_file(path);
        let _ = fs::remove_dir(dir);
    }

    #[test]
    fn stamp_path_avoids_overwrite() {
        let dir = std::env::temp_dir().join(format!("pwtool_stamp_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let a = stamp_path(&dir, "бой", "csv");
        fs::write(&a, b"1").unwrap();
        let b = stamp_path(&dir, "бой", "csv");
        assert_ne!(a, b);
        let _ = fs::remove_file(a);
        let _ = fs::remove_file(b);
        let _ = fs::remove_dir(dir);
    }

    #[test]
    fn open_external_reports_missing_file() {
        let err = open_external(Path::new("нет_такого_файла.pdf")).unwrap_err();
        assert!(err.contains("не найден"));
    }
}
