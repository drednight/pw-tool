// Настраиваемые таблицы. Формат — простой INI, разбор без внешних crate.

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

pub const DEFAULT_CONFIG: &str = r#"# Описание таблиц. Формат строки поля: имя = тип@смещение
# Типы: u8 u16le u16be u32le u32be utf16
# Смещение: число, t+N (после строк), p+N (текущая позиция)
# utf16: lenN (длина байтами лежит в байте N), lennext (длина в текущем байте)
# map(...) — подставить текст вместо числа; magic=HEX@смещение — признак записи; _end — размер записи

[clan]
source = s2c
min_rows = 20
sort = Доблесть desc
id = u32be@0
Никнейм = utf16@len10
Титул = utf16@lennext
Уровень = u8@4
Класс = u8@5 map(0=Воин,1=Маг,2=Шаман,3=Друид,4=Оборотень,5=Убийца,6=Лучник,7=Жрец,8=Страж,9=Мистик,10=Гост,11=Жнец,12=Стрелок,13=Паладин,14=Странник,15=Бард,16=Дух Крови)
Должность = u8@6 map(2=Мастер,3=Маршал,4=Майор,5=Капитан,6=Рядовой)
Доблесть = u32le@t+18
_end = t+23

[guilds]
source = s2c
min_rows = 20
sort = Участников desc
magic = 7b60e130@0
ID = u16be@14
Название = utf16@len16
Участников = u8@t+2
Поле2 = u16le@t+5

[entities]
source = s2c
min_rows = 20
magic = 7b60e130@0
id = u32be@9
Никнейм = utf16@len13
"#;

#[derive(Clone, Copy)]
enum Expr {
    Abs(usize),
    T(i64),
    P(i64),
}

impl Expr {
    fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some(x) = s.strip_prefix("t+") {
            return Some(Expr::T(x.trim().parse().ok()?));
        }
        if let Some(x) = s.strip_prefix("t-") {
            return Some(Expr::T(-(x.trim().parse::<i64>().ok()?)));
        }
        if let Some(x) = s.strip_prefix("p+") {
            return Some(Expr::P(x.trim().parse().ok()?));
        }
        if let Some(x) = s.strip_prefix("p-") {
            return Some(Expr::P(-(x.trim().parse::<i64>().ok()?)));
        }
        if s == "t" {
            return Some(Expr::T(0));
        }
        if s == "p" {
            return Some(Expr::P(0));
        }
        s.parse::<usize>().ok().map(Expr::Abs)
    }

    fn eval(self, t: usize, p: usize) -> usize {
        let v = match self {
            Expr::Abs(n) => n as i64,
            Expr::T(d) => t as i64 + d,
            Expr::P(d) => p as i64 + d,
        };
        if v < 0 {
            0
        } else {
            v as usize
        }
    }
}

enum Kind {
    U8,
    U16Le,
    U16Be,
    U32Le,
    U32Be,
    Utf16At(Expr),
    Utf16Next,
}

pub struct Field {
    name: String,
    kind: Kind,
    at: Expr,
    map: Option<Vec<(u64, String)>>,
}

pub struct Table {
    pub name: String,
    pub source: String,
    pub min_rows: usize,
    pub sort: Option<(String, bool)>,
    pub fields: Vec<Field>,
    magic: Option<(Expr, Vec<u8>)>,
    end: Expr,
}

impl Table {
    /// Имена полей в порядке колонок — по ним значение ставится в базу.
    pub fn field_names(&self) -> Vec<String> {
        self.fields.iter().map(|f| f.name.clone()).collect()
    }
}

impl Table {
    fn new(name: String) -> Self {
        Self {
            name,
            source: "s2c".into(),
            min_rows: 20,
            sort: None,
            fields: Vec::new(),
            magic: None,
            end: Expr::P(0),
        }
    }

    fn field(&mut self, key: &str, spec: &str) -> Result<(), String> {
        let (core, map) = match spec.split_once(" map(") {
            Some((a, b)) => (a.trim(), Some(b.trim_end_matches(')'))),
            None => (spec, None),
        };
        let map: Option<Vec<(u64, String)>> = match map {
            Some(m) => Some(
                m.split(',')
                    .map(|p| {
                        let (k, v) = p
                            .split_once('=')
                            .ok_or_else(|| format!("плохое соответствие: {}", p))?;
                        let k = k
                            .trim()
                            .parse::<u64>()
                            .map_err(|_| format!("плохое соответствие: {}", p))?;
                        Ok((k, v.trim().to_string()))
                    })
                    .collect::<Result<Vec<_>, String>>()?,
            ),
            None => None,
        };
        let (ty, at) = core.split_once('@').unwrap_or((core, "0"));
        let kind = match ty {
            "u8" => Kind::U8,
            "u16le" => Kind::U16Le,
            "u16be" => Kind::U16Be,
            "u32le" => Kind::U32Le,
            "u32be" => Kind::U32Be,
            "utf16" => {
                if let Some(rest) = at.strip_prefix("len") {
                    if rest == "next" {
                        Kind::Utf16Next
                    } else {
                        Kind::Utf16At(
                            Expr::parse(rest)
                                .ok_or_else(|| format!("плохое смещение строки: {}", spec))?,
                        )
                    }
                } else {
                    return Err(format!("utf16 требует lenN или lennext: {}", spec));
                }
            }
            _ => return Err(format!("неизвестный тип '{}' в таблице {}", ty, self.name)),
        };
        let expr = match kind {
            Kind::Utf16Next | Kind::Utf16At(_) => Expr::P(0),
            _ => Expr::parse(at).ok_or_else(|| format!("плохое смещение: {}", spec))?,
        };
        self.fields.push(Field {
            name: key.into(),
            kind,
            at: expr,
            map,
        });
        Ok(())
    }
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

pub fn load(path: &Path) -> Result<Vec<Table>, String> {
    if !path.exists() {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        fs::write(path, DEFAULT_CONFIG).map_err(|e| e.to_string())?;
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut tables = Vec::new();
    let mut cur: Option<Table> = None;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            if let Some(t) = cur.take() {
                tables.push(t);
            }
            cur = Some(Table::new(l[1..l.len() - 1].trim().to_string()));
            continue;
        }
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("строка без '=': {}", l))?;
        let (k, v) = (k.trim(), v.trim());
        let t = cur.as_mut().ok_or_else(|| "поле вне секции".to_string())?;
        match k {
            "source" => t.source = v.to_string(),
            "min_rows" => t.min_rows = v.parse().map_err(|e| format!("min_rows: {}", e))?,
            "sort" => {
                let mut it = v.split_whitespace();
                let name = it
                    .next()
                    .ok_or_else(|| "пустой sort".to_string())?
                    .to_string();
                let desc = it.next().unwrap_or("desc") != "asc";
                t.sort = Some((name, desc));
            }
            "magic" => {
                let (hex, at) = v
                    .split_once('@')
                    .ok_or_else(|| format!("плохой magic: {}", v))?;
                let bytes = hex_bytes(hex.trim()).ok_or_else(|| format!("плохой magic: {}", v))?;
                let at = Expr::parse(at).ok_or_else(|| format!("плохой magic: {}", v))?;
                t.magic = Some((at, bytes));
            }
            "_end" => t.end = Expr::parse(v).ok_or_else(|| format!("плохой _end: {}", v))?,
            _ => t.field(k, v)?,
        }
    }
    if let Some(t) = cur {
        tables.push(t);
    }
    if tables.is_empty() {
        return Err("в конфиге нет таблиц".into());
    }
    Ok(tables)
}

#[derive(Clone)]
pub enum Cell {
    Num(u64),
    Text(String),
}

impl Cell {
    fn cmp_cell(&self, other: &Cell) -> Ordering {
        match (self, other) {
            (Cell::Num(a), Cell::Num(b)) => a.cmp(b),
            (Cell::Text(a), Cell::Text(b)) => a.cmp(b),
            (Cell::Num(_), Cell::Text(_)) => Ordering::Less,
            (Cell::Text(_), Cell::Num(_)) => Ordering::Greater,
        }
    }
}

/// Ячейка вместе с её положением в потоке.
///
/// Смещение и длина нужны, чтобы у каждого значения можно было указать,
/// откуда оно взялось: «вот эти байты потока, начиная с такого-то места».
/// Раньше разбор отбрасывал эти данные, и в базу попадали только значения.
#[derive(Clone)]
pub struct CellAt {
    /// Само значение.
    pub cell: Cell,
    /// Смещение значения в потоке (от начала потока).
    pub offset: usize,
    /// Длина значения в байтах.
    pub length: usize,
}

impl CellAt {
    /// Значение текстом — так его видно и в CSV, и в базе.
    pub fn text(&self) -> String {
        match &self.cell {
            Cell::Num(n) => n.to_string(),
            Cell::Text(s) => s.clone(),
        }
    }
}

fn decode_utf16(b: &[u8]) -> Option<String> {
    if b.len() % 2 != 0 {
        return None;
    }
    let u: Vec<u16> = b
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&u).ok()?;
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s)
}

fn read_num(b: &[u8]) -> u64 {
    match b.len() {
        1 => b[0] as u64,
        2 => u16::from_le_bytes([b[0], b[1]]) as u64,
        4 => u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64,
        _ => 0,
    }
}

fn read_num_be(b: &[u8]) -> u64 {
    match b.len() {
        2 => u16::from_be_bytes([b[0], b[1]]) as u64,
        4 => u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64,
        _ => b[0] as u64,
    }
}

fn push_num(cells: &mut Vec<CellAt>, at: CellAt, map: Option<&Vec<(u64, String)>>) {
    if let Some(m) = map {
        if let Cell::Num(v) = at.cell {
            if let Some(e) = m.iter().find(|e| e.0 == v) {
                cells.push(CellAt {
                    cell: Cell::Text(e.1.clone()),
                    ..at
                });
                return;
            }
        }
    }
    cells.push(at);
}

fn parse_record(d: &[u8], i: usize, t: &Table) -> Option<(Vec<CellAt>, usize)> {
    if let Some((at, bytes)) = &t.magic {
        let p = i.checked_add(at.eval(0, 0))?;
        let e = p.checked_add(bytes.len())?;
        if d.get(p..e) != Some(bytes.as_slice()) {
            return None;
        }
    }
    let mut p = 0usize;
    let mut tpos = 0usize;
    let mut cells = Vec::with_capacity(t.fields.len());
    for f in &t.fields {
        match f.kind {
            Kind::U8 => {
                let off = f.at.eval(tpos, p);
                let s = i.checked_add(off)?;
                if s >= d.len() {
                    return None;
                }
                push_num(&mut cells, CellAt {
                    cell: Cell::Num(d[s] as u64),
                    offset: s,
                    length: 1,
                }, f.map.as_ref());
                p = off + 1;
            }
            Kind::U16Le | Kind::U32Le | Kind::U16Be | Kind::U32Be => {
                let n = match f.kind {
                    Kind::U16Le | Kind::U16Be => 2,
                    _ => 4,
                };
                let off = f.at.eval(tpos, p);
                let s = i.checked_add(off)?;
                let e = s.checked_add(n)?;
                if e > d.len() {
                    return None;
                }
                let v = match f.kind {
                    Kind::U16Be | Kind::U32Be => read_num_be(&d[s..e]),
                    _ => read_num(&d[s..e]),
                };
                push_num(&mut cells, CellAt {
                    cell: Cell::Num(v),
                    offset: s,
                    length: n,
                }, f.map.as_ref());
                p = off + n;
            }
            Kind::Utf16At(_) | Kind::Utf16Next => {
                let off = match f.kind {
                    Kind::Utf16At(e) => e.eval(tpos, p),
                    Kind::Utf16Next => p,
                    _ => unreachable!(),
                };
                let lp = i.checked_add(off)?;
                let len = *d.get(lp)? as usize;
                if len % 2 != 0 || len > 96 {
                    return None;
                }
                let s = lp + 1;
                let e = s.checked_add(len)?;
                if e > d.len() {
                    return None;
                }
                cells.push(CellAt {
                    cell: Cell::Text(decode_utf16(&d[s..e])?),
                    offset: s,
                    length: len,
                });
                p = off + 1 + len;
                tpos = p;
            }
        }
    }
    let end = t.end.eval(tpos, p);
    if end == 0 {
        return None;
    }
    Some((cells, end))
}

fn find_bytes(d: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= d.len() {
        return None;
    }
    d[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

/// Разобрать поток по таблице.
///
/// Возвращает ячейки вместе со смещениями в потоке: по ним в базу кладётся
/// происхождение значения (откуда оно взялось).
pub fn extract(d: &[u8], t: &Table) -> Vec<Vec<CellAt>> {
    // Записи с маркером могут идти с пропусками — ищем каждую по маркеру.
    if let Some((at, bytes)) = &t.magic {
        let off = at.eval(0, 0);
        let mut rows = Vec::new();
        let mut p = 0;
        while let Some(k) = find_bytes(d, bytes, p) {
            let i = k.checked_sub(off);
            if let Some(i) = i {
                if let Some((cells, _)) = parse_record(d, i, t) {
                    if !cells
                        .iter()
                        .any(|c| matches!(&c.cell, Cell::Text(s) if s.is_empty()))
                    {
                        rows.push(cells);
                    }
                }
            }
            p = k + 1;
        }
        if rows.len() >= t.min_rows {
            sort_rows(&mut rows, t);
        } else {
            rows.clear();
        }
        return rows;
    }
    let mut best: Vec<Vec<CellAt>> = Vec::new();
    for start in 0..d.len() {
        let mut rows: Vec<Vec<CellAt>> = Vec::new();
        let mut i = start;
        loop {
            match parse_record(d, i, t) {
                Some((cells, step)) => {
                    rows.push(cells);
                    i += step;
                }
                None => break,
            }
        }
        if rows.len() >= t.min_rows && rows.len() > best.len() {
            best = rows;
        }
    }
    sort_rows(&mut best, t);
    best
}

/// То же, но без смещений — когда нужен только сам разбор.
pub fn extract_cells(d: &[u8], t: &Table) -> Vec<Vec<Cell>> {
    extract(d, t)
        .into_iter()
        .map(|row| row.into_iter().map(|c| c.cell).collect())
        .collect()
}

fn sort_rows(rows: &mut [Vec<CellAt>], t: &Table) {
    if let Some((name, desc)) = &t.sort {
        if let Some(idx) = t.fields.iter().position(|f| &f.name == name) {
            rows.sort_by(|a, b| {
                let ord = a[idx].cell.cmp_cell(&b[idx].cell);
                if *desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }
    }
}

fn csv_cell(c: &CellAt) -> String {
    let s = c.text();
    if s.contains(';') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn write_csv(path: &Path, t: &Table, rows: &[Vec<CellAt>]) -> Result<(), String> {
    let mut out = vec![0xef, 0xbb, 0xbf];
    let header: Vec<String> = t.fields.iter().map(|f| f.name.clone()).collect();
    out.extend_from_slice(header.join(";").as_bytes());
    out.push(b'\n');
    for row in rows {
        let line: Vec<String> = row.iter().map(csv_cell).collect();
        out.extend_from_slice(line.join(";").as_bytes());
        out.push(b'\n');
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

/// Записать файл происхождения: где в потоке лежит каждое значение.
///
/// Рядом с CSV таблицы кладётся файл `.provenance`. В нём для каждого поля
/// каждой строки — смещение и длина в потоке и пакет GNET, внутри которого
/// значение найдено. По нему база знает, откуда взялось каждое значение:
/// без этого файла в базу попадали бы только сами числа.
///
/// Формат (разделитель `;`, одна строка на строку таблицы):
///
/// ```text
/// поля=id;Никнейм;Уровень
/// поток=s2c
/// строк=42
/// 0;12:4:-1:-1;16:20:34:4096
/// ```
/// В последней строке для каждого поля: `смещение:длина:тип_пакета:смещение_пакета`.
/// Минус один означает «пакет определить не удалось».
pub fn write_provenance(
    path: &Path,
    t: &Table,
    rows: &[Vec<CellAt>],
    src: &[u8],
) -> Result<(), String> {
    let scan = crate::gnet::scan(src);
    let mut out = String::new();
    out.push_str(&format!("поля={}\n", t.field_names().join(";")));
    out.push_str(&format!("поток={}\n", t.source));
    out.push_str(&format!("строк={}\n", rows.len()));
    for row in rows {
        let mut parts: Vec<String> = Vec::with_capacity(row.len());
        for cell in row {
            let pkt = crate::gnet::packet_containing(&scan, cell.offset);
            let (pid, poff) = match pkt {
                Some(p) => (p.kind as i64, p.offset as i64),
                None => (-1, -1),
            };
            parts.push(format!(
                "{}:{}:{}:{}",
                cell.offset, cell.length, pid, poff
            ));
        }
        out.push_str(&parts.join(";"));
        out.push('\n');
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Запись сущности в потоке сервера.
    ///
    /// Относительно маркера `7b60e130` (идентификатор группы в игровом мире):
    /// `u32 00093dea`, `u8 01`, `u32 id объекта`, `u8 длина ника в байтах`,
    /// сам ник в UTF-16LE. Схема проверена на настоящей записи: 434 пакета
    /// типа 92 из 434 разобрались по ней без единого сбоя.
    fn entity_record(id: u32, nick: &str) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&[0x7b, 0x60, 0xe1, 0x30]);
        v.extend_from_slice(&[0x00, 0x09, 0x3d, 0xea]);
        v.push(0x01);
        v.extend_from_slice(&id.to_be_bytes());
        let mut n = Vec::new();
        for c in nick.encode_utf16() {
            n.extend_from_slice(&c.to_le_bytes());
        }
        v.push(n.len() as u8);
        v.extend_from_slice(&n);
        v
    }

    #[test]
    fn entities_table_reads_id_and_nickname() {
        let t = Table::new("entities".into());
        let mut t = t;
        t.source = "s2c".into();
        t.min_rows = 1;
        t.magic = Some((Expr::Abs(0), vec![0x7b, 0x60, 0xe1, 0x30]));
        t.fields.push(Field {
            name: "id".into(),
            kind: Kind::U32Be,
            at: Expr::Abs(9),
            map: None,
        });
        t.fields.push(Field {
            name: "Никнейм".into(),
            kind: Kind::Utf16At(Expr::Abs(13)),
            at: Expr::Abs(14),
            map: None,
        });
        let mut buf = entity_record(0x1234_5678, "ШиморганТ");
        buf.extend_from_slice(&entity_record(42, "Schar"));
        let rows = extract_cells(&buf, &t);
        assert_eq!(rows.len(), 2);
        let text = |c: &Cell| match c {
            Cell::Num(n) => n.to_string(),
            Cell::Text(s) => s.clone(),
        };
        assert_eq!(text(&rows[0][0]), "305419896");
        assert_eq!(text(&rows[0][1]), "ШиморганТ");
        assert_eq!(text(&rows[1][0]), "42");
        assert_eq!(text(&rows[1][1]), "Schar");
    }

    #[test]
    fn default_config_has_the_entities_table() {
        let dir = std::env::temp_dir().join("pwtool-tables-test");
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("tables.ini");
        fs::write(&p, DEFAULT_CONFIG).unwrap();
        let tables = load(&p).unwrap();
        let names: Vec<&str> = tables.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"entities"), "таблицы: {:?}", names);
        let e = tables.iter().find(|t| t.name == "entities").unwrap();
        assert_eq!(e.source, "s2c");
        assert!(e.magic.is_some(), "у entities должен быть маркер");
        assert_eq!(e.fields.len(), 2);
    }
}
