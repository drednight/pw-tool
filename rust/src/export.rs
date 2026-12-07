// Экспорт таблиц и разборов.
//
// Три формата на выбор:
//   * PDF  — заголовок, текстовое описание и таблица (через tools\md_to_pdf.py);
//   * XLSX — Excel и Google Таблицы (минимальный OOXML, без зависимостей);
//   * CSV  — универсальный обмен, открывается везде.
//
// Файлы кладутся рядом с отчётами: у записи это её папка `разборы\`,
// у общих таблиц — `PWtool\Отчёты\`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{reports, time};

/// Уникальное имя выгрузки: метка и время, без затирания прошлых файлов.
fn unique_path(dir: &Path, label: &str, ext: &str) -> PathBuf {
    let _ = fs::create_dir_all(dir);
    let stamp = time::format_stamp(time::now_unix())
        .replace(':', "-")
        .replace(' ', "_");
    let mut path = dir.join(format!("{}_{}.{}", label, stamp, ext));
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{}_{}_{}.{}", label, stamp, n, ext));
        n += 1;
    }
    path
}

/// Выгрузить таблицу в CSV (Excel и Google Таблицы импортируют его напрямую).
pub fn export_table_csv(
    dir: &Path,
    label: &str,
    header: &[String],
    rows: &[Vec<String>],
) -> Result<PathBuf, String> {
    let path = unique_path(dir, label, "csv");
    crate::csv::write(&path, header, rows)?;
    Ok(path)
}

/// Выгрузить таблицу в Excel (XLSX). Открывается в Excel и Google Таблицах.
pub fn export_table_xlsx(
    dir: &Path,
    label: &str,
    header: &[String],
    rows: &[Vec<String>],
) -> Result<PathBuf, String> {
    let path = unique_path(dir, label, "xlsx");
    fs::write(&path, xlsx_bytes(header, rows)).map_err(|e| e.to_string())?;
    Ok(path)
}

/// Выгрузить разбор в PDF: заголовок, описание и таблица.
pub fn export_table_pdf(
    dir: &Path,
    label: &str,
    title: &str,
    description: &str,
    header: &[String],
    rows: &[Vec<String>],
) -> Result<PathBuf, String> {
    export_table_pdf_chart(dir, label, title, description, None, header, rows)
}

/// Выгрузить разбор в PDF вместе с графиком-полосами.
///
/// `chart` — заголовок графика и пары «подпись, значение»: их рисует
/// `tools\md_to_pdf.py` по блоку `:::chart`.
pub fn export_table_pdf_chart(
    dir: &Path,
    label: &str,
    title: &str,
    description: &str,
    chart: Option<(&str, &[(String, u64)])>,
    header: &[String],
    rows: &[Vec<String>],
) -> Result<PathBuf, String> {
    let md = unique_path(dir, label, "md");
    fs::write(&md, markdown_table_chart(title, description, chart, header, rows))
        .map_err(|e| e.to_string())?;
    reports::export_pdf(&md)
}

/// Выгрузить текстовый разбор в PDF (список строк без таблицы).
pub fn export_text_pdf(
    dir: &Path,
    label: &str,
    title: &str,
    description: &str,
    lines: &[String],
) -> Result<PathBuf, String> {
    let md = unique_path(dir, label, "md");
    fs::write(&md, markdown_text(title, description, lines)).map_err(|e| e.to_string())?;
    reports::export_pdf(&md)
}

/// Экранировать ячейку для Markdown-таблицы.
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

/// Markdown-разбор: заголовок, описание и таблица.
pub fn markdown_table(
    title: &str,
    description: &str,
    header: &[String],
    rows: &[Vec<String>],
) -> String {
    markdown_table_chart(title, description, None, header, rows)
}

/// Markdown-разбор с необязательным графиком-полосами перед таблицей.
pub fn markdown_table_chart(
    title: &str,
    description: &str,
    chart: Option<(&str, &[(String, u64)])>,
    header: &[String],
    rows: &[Vec<String>],
) -> String {
    let mut md = format!("# {}\n\n{}\n\n", title, description);
    // Блок графика: его понимает tools\md_to_pdf.py.
    if let Some((chart_title, items)) = chart {
        if !items.is_empty() {
            md.push_str(&format!(":::chart {}\n", chart_title));
            for (name, value) in items {
                md.push_str(&format!(
                    "{}|{}\n",
                    name.replace('|', "/").replace(['\n', '\r'], " "),
                    value
                ));
            }
            md.push_str(":::\n\n");
        }
    }
    let cols = header.len().max(rows.iter().map(Vec::len).max().unwrap_or(0));
    if cols > 0 {
        md.push('|');
        for i in 0..cols {
            let h = header.get(i).map(String::as_str).unwrap_or("");
            md.push_str(&format!(" {} |", md_cell(h)));
        }
        md.push('\n');
        md.push('|');
        for _ in 0..cols {
            md.push_str(" --- |");
        }
        md.push('\n');
        for row in rows {
            md.push('|');
            for i in 0..cols {
                let cell = row.get(i).map(String::as_str).unwrap_or("");
                md.push_str(&format!(" {} |", md_cell(cell)));
            }
            md.push('\n');
        }
    }
    md
}

/// Markdown-разбор без таблицы: заголовок, описание и список строк.
pub fn markdown_text(title: &str, description: &str, lines: &[String]) -> String {
    let mut md = format!("# {}\n\n{}\n\n", title, description);
    for line in lines {
        md.push_str(&format!("- {}\n", line.replace(['\n', '\r'], " ")));
    }
    md
}

// ───────────────────────────── XLSX ─────────────────────────────
// Минимальный OOXML-файл: пять XML-частей в ZIP без сжатия.
// Своими руками, потому что проект не тянет внешних зависимостей.

const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#;

const ROOT_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#;

const WORKBOOK: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
<sheets><sheet name="Данные" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#;

const WORKBOOK_RELS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#;

/// Собрать XLSX из заголовка и строк.
pub fn xlsx_bytes(header: &[String], rows: &[Vec<String>]) -> Vec<u8> {
    let files: [(&str, String); 5] = [
        ("[Content_Types].xml", CONTENT_TYPES.to_string()),
        ("_rels/.rels", ROOT_RELS.to_string()),
        ("xl/workbook.xml", WORKBOOK.to_string()),
        ("xl/_rels/workbook.xml.rels", WORKBOOK_RELS.to_string()),
        ("xl/worksheets/sheet1.xml", sheet_xml(header, rows)),
    ];
    zip_stored(&files)
}

/// Лист Excel: строки с текстовыми и числовыми ячейками.
fn sheet_xml(header: &[String], rows: &[Vec<String>]) -> String {
    let mut s = String::from(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>"#,
    );
    let mut write_row = |r: usize, cells: &[String]| {
        s.push_str(&format!("<row r=\"{}\">", r + 1));
        for (c, value) in cells.iter().enumerate() {
            if value.trim().is_empty() {
                continue;
            }
            let reference = format!("{}{}", col_name(c), r + 1);
            let v = value.trim();
            let numeric = v.parse::<f64>().is_ok()
                && v.chars()
                    .all(|ch| ch.is_ascii_digit() || matches!(ch, '.' | '-' | '+' | 'e' | 'E'));
            if numeric {
                s.push_str(&format!("<c r=\"{}\"><v>{}</v></c>", reference, v));
            } else {
                s.push_str(&format!(
                    "<c r=\"{}\" t=\"inlineStr\"><is><t xml:space=\"preserve\">{}</t></is></c>",
                    reference,
                    xml_escape(value)
                ));
            }
        }
        s.push_str("</row>");
    };
    write_row(0, header);
    for (i, row) in rows.iter().enumerate() {
        write_row(i + 1, row);
    }
    s.push_str("</sheetData></worksheet>");
    s
}

/// Имя колонки Excel: 0 → A, 25 → Z, 26 → AA.
fn col_name(mut i: usize) -> String {
    let mut out = String::new();
    loop {
        out.insert(0, (b'A' + (i % 26) as u8) as char);
        if i < 26 {
            break;
        }
        i = i / 26 - 1;
    }
    out
}

/// Экранировать текст для XML.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\t' && c != '\n' && c != '\r' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// CRC-32 как в ZIP.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// ZIP без сжатия (stored): достаточно для XLSX.
fn zip_stored(files: &[(&str, String)]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    for (name, body) in files {
        let name = name.as_bytes();
        let data = body.as_bytes();
        let crc = crc32(data);
        let offset = out.len() as u32;
        // Локальный заголовок.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes()); // имена в UTF-8
        out.extend_from_slice(&0u16.to_le_bytes()); // без сжатия
        out.extend_from_slice(&0u16.to_le_bytes()); // время
        out.extend_from_slice(&0u16.to_le_bytes()); // дата
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);
        // Запись центрального каталога.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes()); // сделано
        central.extend_from_slice(&20u16.to_le_bytes()); // нужно
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes()); // доп.
        central.extend_from_slice(&0u16.to_le_bytes()); // комментарий
        central.extend_from_slice(&0u16.to_le_bytes()); // диск
        central.extend_from_slice(&0u16.to_le_bytes()); // внутренние
        central.extend_from_slice(&0u32.to_le_bytes()); // внешние
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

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
    fn crc32_matches_known_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn xlsx_is_a_zip_with_sheet() {
        let bytes = xlsx_bytes(
            &["имя".to_string(), "число".to_string()],
            &[vec!["гильдия".to_string(), "42".to_string()]],
        );
        assert_eq!(&bytes[..4], b"PK\x03\x04");
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("xl/worksheets/sheet1.xml"));
        assert!(text.contains("inlineStr"));
        assert!(text.contains("<v>42</v>"));
    }

    #[test]
    fn column_names_are_excel_like() {
        assert_eq!(col_name(0), "A");
        assert_eq!(col_name(25), "Z");
        assert_eq!(col_name(26), "AA");
        assert_eq!(col_name(27), "AB");
        assert_eq!(col_name(701), "ZZ");
        assert_eq!(col_name(702), "AAA");
    }

    #[test]
    fn markdown_table_has_header_and_escapes_pipes() {
        let md = markdown_table(
            "Заголовок",
            "Описание",
            &["a".to_string(), "b".to_string()],
            &[vec!["x|y".to_string(), "2".to_string()]],
        );
        assert!(md.contains("# Заголовок"));
        assert!(md.contains("| a | b |"));
        assert!(md.contains("| --- | --- |"));
        assert!(md.contains("x\\|y"));
    }

    #[test]
    fn markdown_chart_is_a_block_before_table() {
        let chart = vec![("известные".to_string(), 90u64), ("потеряно".to_string(), 5u64)];
        let md = markdown_table_chart(
            "Покрытие",
            "Описание",
            Some(("Байты", &chart)),
            &["a".to_string()],
            &[vec!["1".to_string()]],
        );
        let chart_at = md.find(":::chart Байты").expect("блок графика");
        let table_at = md.find("| a |").expect("таблица");
        assert!(chart_at < table_at);
        assert!(md.contains("известные|90"));
        assert!(md.contains(":::\n\n"));
        // Без графика блок не появляется.
        let plain = markdown_table_chart(
            "Покрытие",
            "Описание",
            None,
            &["a".to_string()],
            &[],
        );
        assert!(!plain.contains(":::chart"));
    }

    #[test]
    fn exports_write_files_in_given_dir() {
        let dir = std::env::temp_dir().join(format!("pwtool_export_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let header = vec!["a".to_string()];
        let rows = vec![vec!["1".to_string()]];
        let csv = export_table_csv(&dir, "т", &header, &rows).unwrap();
        let xlsx = export_table_xlsx(&dir, "т", &header, &rows).unwrap();
        assert!(csv.exists());
        assert!(xlsx.exists());
        let text = fs::read_to_string(&csv).unwrap();
        assert!(text.contains("a;1") || text.contains("a\n1"));
        let _ = fs::remove_dir_all(&dir);
    }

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
