// Пакетная обработка записей и поиск по всем записям сразу.
//
// Раньше записи разбирались по одной: выбрал папку — получил разбор. Если
// записей накопилось двадцать, это двадцать ручных операций. Здесь:
//
//   * `batch` — прогнать разбор по всем записям папки и собрать сводку;
//   * `search` — найти совпадения сразу во всех записях.
//
// Обе операции читают то, что уже разобрано, и не портят исходные данные:
// расшифровка идёт только там, где ещё не расшифровано.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::sessions::{self, Session};

/// Итог обработки одной записи.
#[derive(Clone, Debug, Default)]
pub struct BatchItem {
    /// Имя записи (папки).
    pub name: String,
    /// Что получилось: расшифровано, таблицы, покрытие.
    pub summary: Vec<String>,
    /// Расшифровалась ли запись.
    pub decoded: bool,
    /// Оценка качества расшифровки: 0..=100.
    pub score: u32,
    /// Человеческое описание оценки.
    pub verdict: String,
    /// Покрытие разбора, проценты.
    pub coverage: Option<f64>,
    /// Сколько таблиц собрано.
    pub tables: usize,
    /// Ошибка, если запись разобрать не удалось.
    pub error: String,
}

/// Итог пакетной обработки.
#[derive(Clone, Debug, Default)]
pub struct BatchReport {
    pub items: Vec<BatchItem>,
    pub total: usize,
    pub decoded: usize,
    pub failed: usize,
}

impl BatchReport {
    /// Сводка в несколько строк — для консоли и отчёта.
    pub fn summary(&self) -> Vec<String> {
        let mut out = Vec::new();
        out.push(format!(
            "записей: {}, расшифровано: {}, с ошибкой: {}",
            self.total, self.decoded, self.failed
        ));
        for it in &self.items {
            let mark = if it.decoded { "+" } else { "-" };
            let head = format!("{} {} ", mark, it.name);
            let tail = if it.error.is_empty() {
                it.verdict.clone()
            } else {
                it.error.clone()
            };
            out.push(format!("{}{}", head, tail));
        }
        out
    }

    /// Готовый отчёт в Markdown.
    pub fn markdown(&self) -> String {
        let mut s = String::from("# Пакетная обработка записей\n\n");
        s.push_str(&format!(
            "Записей: {}. Расшифровано: {}. С ошибкой: {}.\n\n",
            self.total, self.decoded, self.failed
        ));
        s.push_str("| запись | расшифровка | оценка | покрытие | таблиц |\n");
        s.push_str("|---|---|---|---|---|\n");
        for it in &self.items {
            s.push_str(&format!(
                "| {} | {} | {} | {} | {} |\n",
                it.name,
                if it.decoded { "да" } else { "нет" },
                it.score,
                it.coverage
                    .map(|c| format!("{:.1}%", c))
                    .unwrap_or_else(|| "—".to_string()),
                it.tables
            ));
        }
        s
    }
}

/// Обработать одну запись: расшифровать (если нужно), собрать таблицы.
pub fn process_one(session: &Session) -> BatchItem {
    let mut item = BatchItem {
        name: session.name.clone(),
        ..Default::default()
    };
    let dir = &session.dir;

    // Если запись уже расшифрована — не трогаем, только считаем результат.
    if session.contents.is_decoded() {
        item.decoded = true;
        item.summary = describe_existing(dir);
        let v = quality_of(dir);
        item.score = v.0;
        item.verdict = v.1;
        item.coverage = sessions::coverage_in(dir).map(|c| c.parsed_percent());
        item.tables = count_tables(dir);
        return item;
    }

    // Не расшифрована: пробуем расшифровать.
    match crate::actions::post_process(dir) {
        res => {
            item.summary = res.lines.clone();
            item.decoded = session.contents.is_decoded()
                || dir.join("s2c.bin").is_file()
                || res.damage.is_some();
            if !item.decoded {
                item.error = res
                    .lines
                    .iter()
                    .find(|l| l.contains("расшифровка не удалась"))
                    .cloned()
                    .unwrap_or_else(|| "не удалось расшифровать".to_string());
            }
        }
    }
    let v = quality_of(dir);
    item.score = v.0;
    item.verdict = v.1;
    item.coverage = sessions::coverage_in(dir).map(|c| c.parsed_percent());
    item.tables = count_tables(dir);
    item
}

/// Оценить качество расшифровки готовой записи.
fn quality_of(dir: &Path) -> (u32, String) {
    let s2c = dir.join("s2c.bin");
    if !s2c.is_file() {
        return (0, "не расшифровано".to_string());
    }
    match fs::read(&s2c) {
        Ok(buf) => {
            let v = crate::integrity::check(&buf);
            (v.score(), v.verdict().to_string())
        }
        Err(_) => (0, "не расшифровано".to_string()),
    }
}

/// Сколько таблиц собрано в записи.
fn count_tables(dir: &Path) -> usize {
    let mut n = 0usize;
    for sub in [sessions::TABLES_DIR, "Разборы", "разборы"] {
        if let Ok(rd) = fs::read_dir(dir.join(sub)) {
            n += rd
                .flatten()
                .filter(|e| {
                    e.path()
                        .extension()
                        .map(|x| x.eq_ignore_ascii_case("csv"))
                        .unwrap_or(false)
                })
                .count();
        }
    }
    n
}

/// Что уже есть в готовой записи — короткие строки для сводки.
fn describe_existing(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if dir.join("s2c.bin").is_file() {
        if let Ok(meta) = fs::metadata(dir.join("s2c.bin")) {
            out.push(format!("расшифровано: {} КБ", meta.len() / 1024));
        }
    }
    let n = count_tables(dir);
    if n > 0 {
        out.push(format!("таблиц: {}", n));
    }
    if let Some(cov) = sessions::coverage_in(dir) {
        out.push(format!("покрытие: {:.1}%", cov.parsed_percent()));
    }
    out
}

/// Обработать все записи в папке.
pub fn batch_in(base: &Path) -> BatchReport {
    let list = sessions::list_in(base);
    let mut rep = BatchReport {
        total: list.len(),
        ..Default::default()
    };
    for s in &list {
        let item = process_one(s);
        if item.decoded {
            rep.decoded += 1;
        } else {
            rep.failed += 1;
        }
        rep.items.push(item);
    }
    rep
}

/// Обработать все записи рабочего пространства.
pub fn batch_all() -> BatchReport {
    batch_in(&crate::workspace::recordings())
}

/// Одно найденное совпадение.
#[derive(Clone, Debug)]
pub struct Match {
    /// Имя записи.
    pub session: String,
    /// Путь к файлу относительно корня записи.
    pub file: String,
    /// Номер строки (1 — с заголовком).
    pub line: usize,
    /// Строка целиком.
    pub text: String,
}

/// Найти `query` во всех записях: в таблицах, отчётах и текстовых файлах.
///
/// Ищется без учёта регистра, вхождение в строке. Пустые запросы
/// игнорируются — иначе «нашлось бы» всё подряд.
pub fn search_all(base: &Path, query: &str) -> Vec<Match> {
    let q = query.trim();
    if q.is_empty() {
        return Vec::new();
    }
    let needle = q.to_lowercase();
    let mut out = Vec::new();
    for s in sessions::list_in(base) {
        search_in_session(&s, &needle, &mut out);
    }
    out
}

/// Искать внутри одной записи.
fn search_in_session(session: &Session, needle: &str, out: &mut Vec<Match>) {
    let mut files: Vec<PathBuf> = Vec::new();
    collect_files(&session.dir, &mut files, 0);
    files.sort();
    for f in files {
        // Только текстовые файлы: бинарные потоки не читаем.
        let ext = f
            .extension()
            .map(|x| x.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if !matches!(
            ext.as_str(),
            "csv" | "md" | "txt" | "log" | "ini" | "json"
        ) {
            continue;
        }
        let Ok(text) = fs::read_to_string(&f) else {
            continue;
        };
        let rel = f
            .strip_prefix(&session.dir)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        for (i, line) in text.lines().enumerate() {
            if line.to_lowercase().contains(needle) {
                out.push(Match {
                    session: session.name.clone(),
                    file: rel.clone(),
                    line: i + 1,
                    text: line.chars().take(300).collect(),
                });
                // Много совпадений в одном файле не полезны: ограничим.
                if out.len() > 500 {
                    return;
                }
            }
        }
    }
}

/// Собрать текстовые файлы записи (без глубины в dump-сырьё).
fn collect_files(dir: &Path, out: &mut Vec<PathBuf>, depth: usize) {
    if depth > 3 {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            let name = p.file_name().map(|x| x.to_string_lossy().to_lowercase());
            // Папка сырья — интереса не представляет.
            if matches!(name.as_deref(), Some("dump") | Some("connections")) {
                continue;
            }
            collect_files(&p, out, depth + 1);
        } else {
            out.push(p);
        }
    }
}

/// Сгруппировать совпадения по записям: (запись → число совпадений).
pub fn group_by_session(matches: &[Match]) -> BTreeMap<String, usize> {
    let mut m = BTreeMap::new();
    for x in matches {
        *m.entry(x.session.clone()).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_query_finds_nothing() {
        let dir = std::env::temp_dir().join("pwtool_search_empty");
        let _ = fs::create_dir_all(&dir);
        assert!(search_all(&dir, "   ").is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_of_empty_dir_is_empty() {
        let dir = std::env::temp_dir().join("pwtool_batch_empty");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let rep = batch_in(&dir);
        assert_eq!(rep.total, 0);
        assert_eq!(rep.decoded, 0);
        assert!(rep.summary()[0].contains("записей: 0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn group_counts_by_session() {
        let m = vec![
            Match {
                session: "a".into(),
                file: "x.csv".into(),
                line: 1,
                text: "t".into(),
            },
            Match {
                session: "a".into(),
                file: "y.csv".into(),
                line: 2,
                text: "t".into(),
            },
            Match {
                session: "b".into(),
                file: "z.csv".into(),
                line: 1,
                text: "t".into(),
            },
        ];
        let g = group_by_session(&m);
        assert_eq!(g.get("a"), Some(&2));
        assert_eq!(g.get("b"), Some(&1));
    }

    #[test]
    fn markdown_has_table() {
        let rep = BatchReport {
            items: vec![BatchItem {
                name: "запись1".into(),
                decoded: true,
                score: 95,
                verdict: "настоящие данные".into(),
                ..Default::default()
            }],
            total: 1,
            decoded: 1,
            failed: 0,
        };
        let md = rep.markdown();
        assert!(md.contains("| запись |"));
        assert!(md.contains("запись1"));
        assert!(md.contains("95"));
    }
}
