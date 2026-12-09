// Настраиваемые таблицы. Формат — простой INI, разбор без внешних crate.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_CONFIG: &str = r#"# Описание таблиц. Формат строки поля: имя = тип@смещение
# Типы: u8 u16le u16be u32le u32be utf16 pkttype none
# Смещение: число, t+N (после строк), p+N (текущая позиция), end-N (от конца пакета)
# utf16: lenN (длина байтами лежит в байте N), lennext (длина в текущем байте)
# map(...) — подставить текст вместо числа; magic=HEX@смещение — признак записи
# _end — размер записи (end — до конца тела пакета)
# packet = 92,108 — искать записи только в пакетах этих типов GNET
# dedup = поле — оставить только первую строку на каждое значение поля
# source = s2c | c2s ; sort = поле asc|desc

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

[entities]
source = s2c
packet = 92,108
min_rows = 20
sort = id asc
dedup = id
magic = 7b60e130@0
id = u32be@9
Никнейм = utf16@len13
Пакет = pkttype
Время = u32be@end-18
Цель = u32be@end-12
_end = end

[entities@108]
Никнейм = utf16@len14
Время = none
Цель = none

# Классы персонажей из пакета 108. Вёрстка записи:
# magic 7b60e130 | u32 | u8(1) | u32 ID | u8 КЛАСС | u8 длина ника | ник.
# Смысл байта класса проверен на базе: совпал у 393 из 394 известных
# персонажей (см. docs\класс_108_итог_2026-12-08.md).
[classes]
source = s2c
packet = 108
min_rows = 1
sort = id asc
dedup = id
magic = 7b60e130@0
id = u32be@9
Никнейм = utf16@len14
Класс = u8@13 map(0=Воин,1=Маг,2=Шаман,3=Друид,4=Оборотень,5=Убийца,6=Лучник,7=Жрец,8=Страж,9=Мистик,10=Гост,11=Жнец,12=Стрелок,13=Паладин,14=Странник,15=Бард,16=Дух Крови)
_end = end

[guilds]
source = s2c
packet = 4815
min_rows = 20
sort = ID asc
dedup = ID
magic = 7b60e130@0
Сцена = u32be@4
ID = u32be@12
Название = utf16@len16
Участников = u8@end-13
Рейтинг единства = u16be@end-10
Ранг = u8@end-5
Мастер = u32be@end-4
_end = end
"#;

/// Выражение для смещения внутри записи.
///
/// `Abs` — число байт от начала записи, `T` — от конца последней строки,
/// `P` — от текущей позиции, `End` — от конца тела пакета.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Expr {
    Abs(usize),
    T(i64),
    P(i64),
    /// Смещение от конца тела пакета: `end`, `end-18`, `end+2`.
    End(i64),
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
        if s == "end" {
            return Some(Expr::End(0));
        }
        if let Some(x) = s.strip_prefix("end+") {
            return Some(Expr::End(x.trim().parse().ok()?));
        }
        if let Some(x) = s.strip_prefix("end-") {
            return Some(Expr::End(-(x.trim().parse::<i64>().ok()?)));
        }
        if s == "t" {
            return Some(Expr::T(0));
        }
        if s == "p" {
            return Some(Expr::P(0));
        }
        s.parse::<usize>().ok().map(Expr::Abs)
    }

    /// Вычислить смещение поля внутри записи.
    ///
    /// `t` — конец последней строки, `p` — текущая позиция, `end` — конец тела
    /// пакета, `rec` — начало записи. Для `End` результат считается от конца
    /// пакета и приводится к смещению внутри записи.
    fn eval(self, t: usize, p: usize, end: usize, rec: usize) -> usize {
        let v = match self {
            Expr::Abs(n) => n as i64,
            Expr::T(d) => t as i64 + d,
            Expr::P(d) => p as i64 + d,
            Expr::End(d) => end as i64 + d - rec as i64,
        };
        if v < 0 {
            0
        } else {
            v as usize
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    U8,
    U16Le,
    U16Be,
    U32Le,
    U32Be,
    Utf16At(Expr),
    Utf16Next,
    /// Тип пакета GNET, в котором найдена запись.
    PacketType,
    /// Поля в этом типе пакета нет: значение пустое, запись остаётся верной.
    None,
}

#[derive(Clone)]
pub struct Field {
    name: String,
    kind: Kind,
    at: Expr,
    map: Option<Vec<(u64, String)>>,
}

/// Переопределение вёрстки для одного типа пакета.
///
/// У разных типов пакетов запись устроена по-разному: у одного ник лежит
/// с +14, у другого — с +15. Поэтому одна таблица может описывать несколько
/// типов, а разница выносится в секцию вида `[entities@108]`.
#[derive(Clone, Default)]
struct Variant {
    fields: Vec<Field>,
    end: Option<Expr>,
    magic: Option<(Expr, Vec<u8>)>,
}

pub struct Table {
    pub name: String,
    pub source: String,
    pub min_rows: usize,
    pub sort: Option<(String, bool)>,
    pub fields: Vec<Field>,
    magic: Option<(Expr, Vec<u8>)>,
    /// Признак чужого варианта записи: если он найден в начале тела пакета,
    /// пакет пропускается. Нужен, когда у одного типа пакета два разных
    /// сервера дают разную вёрстку и один вариант помечен маркером.
    unless_magic: Option<(Expr, Vec<u8>)>,
    end: Option<Expr>,
    /// Типы пакетов GNET, в которых искать записи.
    ///
    /// Маркер `7b60e130` встречается в пакетах разных типов, и вёрстка
    /// записи у них разная. Без этого указания таблица берёт записи отовсюду
    /// и часть строк получается мусором.
    packet: Option<Vec<u32>>,
    /// Переопределения вёрстки по типам пакетов.
    variants: BTreeMap<u32, Variant>,
    /// Поле, по которому строки с одинаковым значением отбрасываются.
    dedup: Option<String>,
}

impl Table {
    /// Имена полей в порядке колонок — по ним значение ставится в базу.
    pub fn field_names(&self) -> Vec<String> {
        self.fields.iter().map(|f| f.name.clone()).collect()
    }

    /// Вёрстка записи для указанного типа пакета.
    ///
    /// Поля базовой секции идут в своём порядке; поля из секции
    /// `[таблица@тип]` заменяют одноимённые и добавляются в конец.
    fn layout_for(&self, kind: u32) -> Vec<Field> {
        let mut out = self.fields.clone();
        if let Some(v) = self.variants.get(&kind) {
            for f in &v.fields {
                match out.iter().position(|x| x.name == f.name) {
                    Some(i) => out[i] = f.clone(),
                    None => out.push(f.clone()),
                }
            }
        }
        out
    }

    /// Размер записи для указанного типа пакета.
    fn end_for(&self, kind: u32) -> Option<Expr> {
        self.variants.get(&kind).and_then(|v| v.end).or(self.end)
    }

    /// Признак записи для указанного типа пакета.
    fn magic_for(&self, kind: u32) -> Option<&(Expr, Vec<u8>)> {
        self.variants
            .get(&kind)
            .and_then(|v| v.magic.as_ref())
            .or(self.magic.as_ref())
    }
}

impl Table {
    fn new(name: String) -> Self {
        Self {
            name,
            source: "s2c".into(),
            packet: None,
            min_rows: 20,
            sort: None,
            fields: Vec::new(),
            magic: None,
            unless_magic: None,
            end: None,
            variants: BTreeMap::new(),
            dedup: None,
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
            "pkttype" => Kind::PacketType,
            "none" => Kind::None,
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
            Kind::Utf16Next | Kind::Utf16At(_) | Kind::PacketType | Kind::None => Expr::P(0),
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

/// Разобрать список типов пакетов: `92,108`.
fn parse_kinds(v: &str) -> Result<Vec<u32>, String> {
    let mut out = Vec::new();
    for part in v.split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        out.push(
            p.parse::<u32>()
                .map_err(|_| format!("плохой тип пакета: {}", p))?,
        );
    }
    if out.is_empty() {
        return Err("packet: пустой список типов".into());
    }
    Ok(out)
}

/// Записать конфиг по умолчанию в файл и вернуть его путь.
///
/// Нужен офлайн-инструментам: полная программа берёт `tables.ini` рядом с
/// собой, а отдельному бинарнику конфиг надо положить самому.
pub fn write_default_config(path: &Path) -> Result<PathBuf, String> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
    }
    fs::write(path, DEFAULT_CONFIG).map_err(|e| e.to_string())?;
    Ok(path.to_path_buf())
}

pub fn load(path: &Path) -> Result<Vec<Table>, String> {
    if !path.exists() {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        fs::write(path, DEFAULT_CONFIG).map_err(|e| e.to_string())?;
    }
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let mut tables: Vec<Table> = Vec::new();
    // Текущая секция: имя таблицы, тип пакета (для переопределения) и сама таблица.
    let mut cur: Option<(String, Option<u32>, Table)> = None;
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') || l.starts_with(';') {
            continue;
        }
        if l.starts_with('[') && l.ends_with(']') {
            if let Some((name, kind, t)) = cur.take() {
                finish_section(&name, kind, t, &mut tables)?;
            }
            let head = l[1..l.len() - 1].trim().to_string();
            let (name, kind) = match head.split_once('@') {
                Some((n, k)) => {
                    let kind = k
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| format!("в секции [{}] плохой тип пакета", head))?;
                    (n.trim().to_string(), Some(kind))
                }
                None => (head, None),
            };
            cur = Some((name.clone(), kind, Table::new(name)));
            continue;
        }
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| format!("строка без '=': {}", l))?;
        let (k, v) = (k.trim(), v.trim());
        let (_, _, t) = cur.as_mut().ok_or_else(|| "поле вне секции".to_string())?;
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
            "unless_magic" => {
                let (hex, at) = v
                    .split_once('@')
                    .ok_or_else(|| format!("плохой unless_magic: {}", v))?;
                let bytes =
                    hex_bytes(hex.trim()).ok_or_else(|| format!("плохой unless_magic: {}", v))?;
                let at =
                    Expr::parse(at).ok_or_else(|| format!("плохой unless_magic: {}", v))?;
                t.unless_magic = Some((at, bytes));
            }
            "packet" => t.packet = Some(parse_kinds(v)?),
            "dedup" => t.dedup = Some(v.to_string()),
            "_end" => t.end = Some(Expr::parse(v).ok_or_else(|| format!("плохой _end: {}", v))?),
            _ => t.field(k, v)?,
        }
    }
    if let Some((name, kind, t)) = cur.take() {
        finish_section(&name, kind, t, &mut tables)?;
    }
    if tables.is_empty() {
        return Err("в конфиге нет таблиц".into());
    }
    Ok(tables)
}

/// Добавить секцию к таблицам.
///
/// Обычная секция `[имя]` добавляет таблицу, а секция `[имя@тип]` — переопределение
/// вёрстки для пакетов этого типа. Переопределение обязано идти после своей
/// таблицы: иначе непонятно, к чему оно относится.
fn finish_section(
    name: &str,
    kind: Option<u32>,
    t: Table,
    tables: &mut Vec<Table>,
) -> Result<(), String> {
    let Some(kind) = kind else {
        tables.push(t);
        return Ok(());
    };
    let base = tables
        .iter_mut()
        .find(|x| x.name == name)
        .ok_or_else(|| format!("секция [{}@{}] без секции [{}]", name, kind, name))?;
    let v = base.variants.entry(kind).or_default();
    for f in t.fields {
        match v.fields.iter().position(|x| x.name == f.name) {
            Some(i) => v.fields[i] = f,
            None => v.fields.push(f),
        }
    }
    if t.end.is_some() {
        v.end = t.end;
    }
    if t.magic.is_some() {
        v.magic = t.magic;
    }
    Ok(())
}

#[derive(Clone, Debug)]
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

/// Положение поля в потоке.
///
/// Для смещений вида `end-18` это абсолютное место в потоке: конец тела
/// пакета минус 18 байт. Такое смещение обязано указывать внутрь записи —
// иначе запись не проходит проверку и не попадает в таблицу.
fn field_at(f: &Field, i: usize, end: usize, tpos: usize, p: usize) -> Option<usize> {
    match f.at {
        Expr::End(d) => {
            let abs = end as i64 + d;
            if abs < i as i64 || abs > end as i64 {
                return None;
            }
            Some(abs as usize)
        }
        _ => i.checked_add(f.at.eval(tpos, p, end, i)),
    }
}

/// Разобрать одну запись.
///
/// `i` — начало записи в потоке, `end` — конец тела пакета, в котором запись
/// найдена (нужен для смещений вида `end-18`), `kind` — тип пакета.
///
/// `allow_empty` — можно ли оставить запись с пустой строкой. Пустой ник у
/// персонажа означает, что запись разобрана неверно, и такую строку лучше
/// отбросить. А вот у персонажа клана титул может быть пустым — это настоящая
/// запись, и обход по записям не должен на ней прерываться.
fn parse_record(
    d: &[u8],
    i: usize,
    t: &Table,
    layout: &[Field],
    kind: u32,
    end: usize,
    allow_empty: bool,
) -> Option<(Vec<CellAt>, usize)> {
    if let Some((at, bytes)) = t.magic_for(kind) {
        let p = i.checked_add(at.eval(0, 0, end, i))?;
        let e = p.checked_add(bytes.len())?;
        if d.get(p..e) != Some(bytes.as_slice()) {
            return None;
        }
    }
    let mut p = 0usize;
    let mut tpos = 0usize;
    let mut cells = Vec::with_capacity(layout.len());
    for f in layout {
        match f.kind {
            Kind::U8 => {
                let s = field_at(f, i, end, tpos, p)?;
                if s >= d.len() {
                    return None;
                }
                push_num(
                    &mut cells,
                    CellAt {
                        cell: Cell::Num(d[s] as u64),
                        offset: s,
                        length: 1,
                    },
                    f.map.as_ref(),
                );
                p = s - i + 1;
            }
            Kind::U16Le | Kind::U32Le | Kind::U16Be | Kind::U32Be => {
                let n = match f.kind {
                    Kind::U16Le | Kind::U16Be => 2,
                    _ => 4,
                };
                let s = field_at(f, i, end, tpos, p)?;
                let e = s.checked_add(n)?;
                if e > d.len() {
                    return None;
                }
                let v = match f.kind {
                    Kind::U16Be | Kind::U32Be => read_num_be(&d[s..e]),
                    _ => read_num(&d[s..e]),
                };
                push_num(
                    &mut cells,
                    CellAt {
                        cell: Cell::Num(v),
                        offset: s,
                        length: n,
                    },
                    f.map.as_ref(),
                );
                p = s - i + n;
            }
            Kind::Utf16At(_) | Kind::Utf16Next => {
                let off = match f.kind {
                    Kind::Utf16At(e) => e.eval(tpos, p, end, i),
                    Kind::Utf16Next => p,
                    _ => unreachable!(),
                };
                let lp = i.checked_add(off)?;
                let len = *d.get(lp)? as usize;
                if len % 2 != 0 || len > 240 {
                    return None;
                }
                let s = lp + 1;
                let e = s.checked_add(len)?;
                if e > d.len() {
                    return None;
                }
                let text = decode_utf16(&d[s..e])?;
                // Пустой ник — не запись: так отсекаются подделки разметки.
                if text.is_empty() && !allow_empty {
                    return None;
                }
                cells.push(CellAt {
                    cell: Cell::Text(text),
                    offset: s,
                    length: len,
                });
                p = off + 1 + len;
                tpos = p;
            }
            Kind::PacketType => {
                cells.push(CellAt {
                    cell: Cell::Num(kind as u64),
                    offset: i,
                    length: 0,
                });
            }
            Kind::None => {
                cells.push(CellAt {
                    cell: Cell::Text(String::new()),
                    offset: i,
                    length: 0,
                });
            }
        }
    }
    // Размер записи: сколько байт она занимает.
    let step = match t.end_for(kind) {
        None => p,
        Some(Expr::End(d)) => {
            let abs = (end as i64 + d).max(0) as usize;
            abs.checked_sub(i)?
        }
        Some(e) => e.eval(tpos, p, end, i),
    };
    if step == 0 {
        return None;
    }
    Some((cells, step))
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

/// Записи из пакетов указанных типов.
///
/// Идём по границам пакетов GNET и внутри каждого пакета нужного типа ищем
/// признак записи. Так записи разных типов не смешиваются: у одного типа
/// ник лежит с +14, у другого — с +15, и вёрстка у них разная.
fn extract_by_packet(d: &[u8], t: &Table, kinds: &[u32]) -> Vec<Vec<CellAt>> {
    let scan = crate::gnet::scan(d);
    let mut rows = Vec::new();
    for p in &scan.packets {
        if !kinds.contains(&p.kind) {
            continue;
        }
        let body_end = p.body + p.len;
        let body = &d[p.body..body_end];
        if let Some((at, bytes)) = &t.unless_magic {
            let off = at.eval(0, 0, body_end, 0);
            let p0 = p.body + off;
            if d.get(p0..p0 + bytes.len()) == Some(bytes.as_slice()) {
                continue;
            }
        }
        let layout = t.layout_for(p.kind);
        let magic = t.magic_for(p.kind);
        let (moff, bytes) = match magic {
            Some((at, b)) => (at.eval(0, 0, body_end, 0), b.clone()),
            None => (0usize, Vec::new()),
        };
        if bytes.is_empty() {
            // Без признака запись — это всё тело пакета.
            if let Some((cells, _)) = parse_record(d, p.body, t, &layout, p.kind, body_end, false) {
                rows.push(cells);
            }
            continue;
        }
        let mut from = 0usize;
        while let Some(k) = find_bytes(body, &bytes, from) {
            from = k + 1;
            let rec = p.body + k;
            let Some(start) = rec.checked_sub(moff) else {
                continue;
            };
            if let Some((cells, _)) = parse_record(d, start, t, &layout, p.kind, body_end, false) {
                rows.push(cells);
            }
        }
    }
    rows
}

/// Записи по признаку, где он встречается в потоке.
fn extract_by_magic(d: &[u8], t: &Table) -> Vec<Vec<CellAt>> {
    let Some((at, bytes)) = &t.magic else {
        return Vec::new();
    };
    let off = at.eval(0, 0, 0, 0);
    let mut rows = Vec::new();
    let mut p = 0;
    while let Some(k) = find_bytes(d, bytes, p) {
        let i = k.checked_sub(off);
        if let Some(i) = i {
            if let Some((cells, _)) = parse_record(d, i, t, &t.fields, 0, d.len(), false) {
                rows.push(cells);
            }
        }
        p = k + 1;
    }
    rows
}

/// Записи без признака: идём подряд и берём самый длинный целый кусок.
fn extract_by_scan(d: &[u8], t: &Table) -> Vec<Vec<CellAt>> {
    let mut best: Vec<Vec<CellAt>> = Vec::new();
    for start in 0..d.len() {
        let mut rows: Vec<Vec<CellAt>> = Vec::new();
        let mut i = start;
        loop {
            match parse_record(d, i, t, &t.fields, 0, i, true) {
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
    best
}

/// Разобрать поток по таблице.
///
/// Возвращает ячейки вместе со смещениями в потоке: по ним в базу кладётся
/// происхождение значения (откуда оно взялось).
pub fn extract(d: &[u8], t: &Table) -> Vec<Vec<CellAt>> {
    let mut rows = match &t.packet {
        Some(kinds) => extract_by_packet(d, t, kinds),
        None => {
            if t.magic.is_some() {
                extract_by_magic(d, t)
            } else {
                extract_by_scan(d, t)
            }
        }
    };
    dedup_rows(&mut rows, t);
    if rows.len() < t.min_rows {
        rows.clear();
    } else {
        sort_rows(&mut rows, t);
    }
    rows
}

/// Оставить только первую строку на каждое значение поля.
///
/// Один и тот же персонаж приходит в потоке несколько раз: отдельно «вход в
/// мир», отдельно «обновление», отдельно «список в зоне». В таблице нужна одна
/// строка на персонажа, иначе список раздувается повторами.
fn dedup_rows(rows: &mut Vec<Vec<CellAt>>, t: &Table) {
    let Some(name) = &t.dedup else {
        return;
    };
    let Some(idx) = t.fields.iter().position(|f| &f.name == name) else {
        return;
    };
    let mut seen: HashSet<String> = HashSet::new();
    rows.retain(|r| match r.get(idx) {
        None => true,
        Some(c) => seen.insert(c.text()),
    });
}

fn sort_rows(rows: &mut [Vec<CellAt>], t: &Table) {
    if let Some((name, desc)) = &t.sort {
        if let Some(idx) = t.fields.iter().position(|f| &f.name == name) {
            rows.sort_by(|a, b| {
                let ord = match (a.get(idx), b.get(idx)) {
                    (Some(x), Some(y)) => x.cell.cmp_cell(&y.cell),
                    _ => Ordering::Equal,
                };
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
            parts.push(format!("{}:{}:{}:{}", cell.offset, cell.length, pid, poff));
        }
        out.push_str(&parts.join(";"));
        out.push('\n');
    }
    fs::write(path, out).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Запись сущности в потоке сервера (тип пакета 92).
    ///
    /// Относительно маркера `7b60e130` (идентификатор группы в игровом мире):
    /// `u32 00093dea`, `u8 01`, `u32 id объекта`, `u8 длина ника в байтах`,
    /// сам ник в UTF-16LE. Схема проверена на настоящей записи: 217 пакетов
    /// типа 92 из 217 разобрались по ней без единого сбоя.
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

    /// Обернуть тело в пакет GNET заданного типа.
    fn gnet(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.push(kind as u8);
        v.push(body.len() as u8);
        v.extend_from_slice(body);
        v
    }

    /// То же, но без смещений — когда нужен только сам разбор.
    fn extract_cells(d: &[u8], t: &Table) -> Vec<Vec<Cell>> {
        extract(d, t)
            .into_iter()
            .map(|row| row.into_iter().map(|c| c.cell).collect())
            .collect()
    }

    fn write_config(text: &str) -> Vec<Table> {
        // У каждого вызова — свой файл: тесты идут параллельно, а общий файл
        // приводил к гонке (один тест читал конфиг, пока его писал другой).
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join("pwtool-tables-test");
        let _ = fs::create_dir_all(&dir);
        let p = dir.join(format!("tables-{}-{}.ini", std::process::id(), n));
        fs::write(&p, text).unwrap();
        let t = load(&p).unwrap();
        let _ = fs::remove_file(&p);
        t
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
        let tables = write_config(DEFAULT_CONFIG);
        let names: Vec<&str> = tables.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"entities"), "таблицы: {:?}", names);
        let e = tables.iter().find(|t| t.name == "entities").unwrap();
        assert_eq!(e.source, "s2c");
        assert!(e.magic.is_some(), "у entities должен быть маркер");
        assert_eq!(e.packet.as_deref(), Some(&[92u32, 108u32][..]));
        assert_eq!(e.dedup.as_deref(), Some("id"));
    }

    #[test]
    fn end_offsets_are_counted_from_the_packet_end() {
        assert_eq!(Expr::parse("end"), Some(Expr::End(0)));
        assert_eq!(Expr::parse("end-18"), Some(Expr::End(-18)));
        assert_eq!(Expr::parse("end+2"), Some(Expr::End(2)));
        assert_eq!(Expr::End(-18).eval(0, 0, 100, 0), 82);
        assert_eq!(Expr::End(0).eval(0, 0, 100, 0), 100);
    }

    /// Записи разных типов пакетов не должны смешиваться.
    ///
    /// У типа 92 ник лежит с +14 от маркера, у типа 108 — с +15: между
    /// идентификатором и ником у 108 лежит лишний байт. Если брать записи из
    /// всего потока, часть ников читается со сдвигом и получается мусор.
    #[test]
    fn packet_types_keep_their_own_layout() {
        let tables = write_config(
            "[entities]\n\
             source = s2c\n\
             packet = 92,108\n\
             min_rows = 1\n\
             magic = 7b60e130@0\n\
             id = u32be@9\n\
             Никнейм = utf16@len13\n\
             \n\
             [entities@108]\n\
             Никнейм = utf16@len14\n",
        );
        let t = &tables[0];
        // Тело пакета типа 108: лишний байт перед длиной ника.
        let mut body = entity_record(0x1111_2222, "Schar");
        body.insert(13, 0x0f);
        let mut buf = gnet(92, &entity_record(0x3333_4444, "ШиморганТ"));
        buf.extend_from_slice(&gnet(108, &body));
        let rows = extract_cells(&buf, t);
        assert_eq!(rows.len(), 2, "строк: {:?}", rows);
        let text = |c: &Cell| match c {
            Cell::Num(n) => n.to_string(),
            Cell::Text(s) => s.clone(),
        };
        let mut got: Vec<(String, String)> =
            rows.iter().map(|r| (text(&r[0]), text(&r[1]))).collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("286335522".to_string(), "Schar".to_string()),
                ("858997828".to_string(), "ШиморганТ".to_string()),
            ]
        );
    }

    /// Локальный сервер отдаёт 4815 без маркера, официальный — с маркером.
    /// unless_magic пропускает официальный вариант, чтобы разборы не смешивались.
    #[test]
    fn unless_magic_skips_the_marked_variant() {
        let tables = write_config(
            "[guilds_local]\n\
             source = s2c\n\
             packet = 4815\n\
             unless_magic = 7b60e130@0\n\
             min_rows = 1\n\
             id = u32be@12\n\
             Название = utf16@len16\n\
             _end = end\n",
        );
        let mut official = vec![0x7b, 0x60, 0xe1, 0x30];
        official.extend_from_slice(&[0u8; 32]);
        let mut local = Vec::new();
        local.extend_from_slice(&1026u32.to_be_bytes());
        local.extend_from_slice(&32u32.to_be_bytes());
        local.extend_from_slice(&0u32.to_be_bytes());
        local.extend_from_slice(&4u32.to_be_bytes());
        let name: Vec<u8> = "Тест1"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        local.push(name.len() as u8);
        local.extend_from_slice(&name);
        local.extend_from_slice(&[0u8; 8]);
        let mut buf = frame4815(&official);
        buf.extend_from_slice(&frame4815(&local));
        let rows = extract_cells(&buf, &tables[0]);
        assert_eq!(rows.len(), 1, "строк: {:?}", rows);
    }

    /// Пакет типа 4815: тип кодируется cuint (два байта), длина тела — тоже.
    fn frame4815(body: &[u8]) -> Vec<u8> {
        let kind: u32 = 4815;
        let mut v = vec![0x80 | (kind >> 8) as u8, kind as u8];
        v.push(body.len() as u8);
        v.extend_from_slice(body);
        v
    }

    /// Один и тот же персонаж приходит в потоке несколько раз — в таблице
    /// он должен быть один раз.
    #[test]
    fn repeated_entities_are_kept_once() {
        let tables = write_config(
            "[entities]\n\
             source = s2c\n\
             packet = 92\n\
             min_rows = 1\n\
             dedup = id\n\
             magic = 7b60e130@0\n\
             id = u32be@9\n\
             Никнейм = utf16@len13\n",
        );
        let t = &tables[0];
        let mut buf = gnet(92, &entity_record(7, "Schar"));
        buf.extend_from_slice(&gnet(92, &entity_record(7, "Schar")));
        buf.extend_from_slice(&gnet(92, &entity_record(8, "ЦвеTик")));
        let rows = extract_cells(&buf, t);
        assert_eq!(rows.len(), 2, "строк: {:?}", rows);
    }

    /// Поле, которого в этом типе пакета нет, даёт пустое значение, но запись
    /// остаётся верной.
    #[test]
    fn missing_field_is_empty_but_record_survives() {
        let tables = write_config(
            "[entities]\n\
             source = s2c\n\
             packet = 92,108\n\
             min_rows = 1\n\
             magic = 7b60e130@0\n\
             id = u32be@9\n\
             Никнейм = utf16@len13\n\
             Время = u32be@end-18\n\
             \n\
             [entities@108]\n\
             Никнейм = utf16@len14\n\
             Время = none\n",
        );
        let t = &tables[0];
        let mut body = entity_record(1, "Schar");
        body.insert(13, 0x0f);
        let mut buf = gnet(108, &body);
        buf.extend_from_slice(&gnet(92, &entity_record(2, "ЦвеTик")));
        let rows = extract_cells(&buf, t);
        assert_eq!(rows.len(), 2, "строк: {:?}", rows);
        let empties = rows
            .iter()
            .filter(|r| matches!(&r[2], Cell::Text(s) if s.is_empty()))
            .count();
        assert_eq!(empties, 1, "у записи типа 108 поле должно быть пустым");
    }

    /// Настоящая запись: 217 пакетов типа 92 и 23 пакета типа 108.
    ///
    /// Проверка идёт по файлу из репозитория; если его нет — тест пропускается.
    #[test]
    fn real_capture_entities_are_unique_and_clean() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../PWtool/Записи/2026-12-03_14-23-49/s2c.bin");
        if !path.exists() {
            return;
        }
        let tables = write_config(DEFAULT_CONFIG);
        let t = tables.iter().find(|t| t.name == "entities").unwrap();
        let data = fs::read(&path).unwrap();
        let rows = extract_cells(&data, t);
        // 118 уникальных id в типе 92 и 23 в типе 108, восемь пересекаются:
        // всего 133 персонажа.
        assert_eq!(rows.len(), 133, "строк: {}", rows.len());
        let mut ids: Vec<u64> = rows
            .iter()
            .map(|r| match &r[0] {
                Cell::Num(n) => *n,
                _ => 0,
            })
            .collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "идентификаторы должны быть уникальными");
        for r in &rows {
            let nick = match &r[1] {
                Cell::Text(s) => s.clone(),
                _ => String::new(),
            };
            assert!(!nick.is_empty(), "пустой ник");
            assert!(
                !nick.chars().any(|c| c.is_control()),
                "мусорный ник: {:?}",
                nick
            );
        }
    }

    /// Настоящая запись: 34 пакета типа 4815, все с разными гильдами.
    #[test]
    fn real_capture_guilds_are_unique() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../PWtool/Записи/2026-12-03_14-23-49/s2c.bin");
        if !path.exists() {
            return;
        }
        let tables = write_config(DEFAULT_CONFIG);
        let t = tables.iter().find(|t| t.name == "guilds").unwrap();
        assert!(
            t.fields
                .iter()
                .any(|field| field.name == "Рейтинг единства"),
            "таблица должна подписывать недельный рейтинг единства"
        );
        let data = fs::read(&path).unwrap();
        let rows = extract_cells(&data, t);
        assert_eq!(rows.len(), 34, "строк: {}", rows.len());
        let mut ids: Vec<u64> = rows
            .iter()
            .map(|r| match &r[1] {
                Cell::Num(n) => *n,
                _ => 0,
            })
            .collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "идентификаторы должны быть уникальными");
        for r in &rows {
            let name = match &r[2] {
                Cell::Text(s) => s.clone(),
                _ => String::new(),
            };
            assert!(!name.is_empty(), "пустое название гильда");
        }
    }

    /// Класс из пакета 108: байт @+13 раскрывается в название класса.
    #[test]
    fn real_capture_classes_from_108() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../PWtool/Записи/2026-12-07_19-44-32/s2c.bin");
        if !path.exists() {
            return;
        }
        let tables = write_config(DEFAULT_CONFIG);
        let t = tables.iter().find(|t| t.name == "classes").unwrap();
        let data = fs::read(&path).unwrap();
        let rows = extract_cells(&data, t);
        assert!(!rows.is_empty(), "классы должны найтись в записи");
        for r in &rows {
            let nick = match &r[1] {
                Cell::Text(s) => s.clone(),
                _ => String::new(),
            };
            assert!(!nick.is_empty(), "пустой ник");
            let class = match &r[2] {
                Cell::Text(s) => s.clone(),
                _ => String::new(),
            };
            assert!(!class.is_empty(), "класс должен быть подписан");
        }
    }

    /// Эталонная запись S2: 3 персонажа из типа 92 и 38 из типа 108,
    /// 101 гильд — все с разными идентификаторами.
    #[test]
    fn reference_capture_entities_and_guilds() {        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../examples/session/s2c.bin");
        if !path.exists() {
            return;
        }
        let tables = write_config(DEFAULT_CONFIG);
        let data = fs::read(&path).unwrap();

        let t = tables.iter().find(|t| t.name == "entities").unwrap();
        let rows = extract_cells(&data, t);
        assert_eq!(rows.len(), 41, "строк: {}", rows.len());
        let mut ids: Vec<u64> = rows
            .iter()
            .map(|r| match &r[0] {
                Cell::Num(n) => *n,
                _ => 0,
            })
            .collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "идентификаторы должны быть уникальными");
        // Время есть только у записей типа 92: у типа 108 такого поля нет.
        // Поле числовое (`u32be@end-18`), поэтому проверяем и Num, и Text.
        let with_time = rows
            .iter()
            .filter(|r| match &r[3] {
                Cell::Num(n) => *n != 0,
                Cell::Text(s) => !s.is_empty(),
            })
            .count();
        assert_eq!(with_time, 3, "время должно быть у трёх записей типа 92");

        let t = tables.iter().find(|t| t.name == "guilds").unwrap();
        let rows = extract_cells(&data, t);
        assert_eq!(rows.len(), 101, "гильдов: {}", rows.len());
        let mut ids: Vec<u64> = rows
            .iter()
            .map(|r| match &r[1] {
                Cell::Num(n) => *n,
                _ => 0,
            })
            .collect();
        ids.sort_unstable();
        let before = ids.len();
        ids.dedup();
        assert_eq!(before, ids.len(), "идентификаторы должны быть уникальными");
    }

    /// У персонажа клана титул может быть пустым.
    ///
    /// Такая запись настоящая, и обход по клану не должен на ней прерываться:
    /// иначе теряется всё, что идёт после неё. Раньше пустой титул оставлял
    /// строку, а отбрасывание обрывало обход и теряло двадцать персонажей.
    #[test]
    fn empty_title_does_not_break_the_clan_walk() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../PWtool/Записи/2026-12-03_14-23-49/s2c.bin");
        if !path.exists() {
            return;
        }
        let tables = write_config(DEFAULT_CONFIG);
        let t = tables.iter().find(|t| t.name == "clan").unwrap();
        let data = fs::read(&path).unwrap();
        let rows = extract_cells(&data, t);
        assert_eq!(rows.len(), 189, "строк: {}", rows.len());
        let text = |c: &Cell| match c {
            Cell::Num(n) => n.to_string(),
            Cell::Text(s) => s.clone(),
        };
        let names: Vec<String> = rows.iter().map(|r| text(&r[1])).collect();
        // Персонаж без титула — настоящая строка клана.
        assert!(
            names.iter().any(|n| n == "Mоdano"),
            "персонаж без титула должен остаться в таблице"
        );
        // И те, кто идёт после него по потоку.
        for n in ["RаdygA", "Sеlеn", "ＹＵＴＡ"] {
            assert!(names.iter().any(|x| x == n), "пропал персонаж {}", n);
        }
    }
}
