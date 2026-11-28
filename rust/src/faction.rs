// История гильдии: разбор клиентских файлов FactionHistoryData.
//
// Формат файла (см. открытый конвертер pwtracker/FactionHistory2csv):
//   заголовок 8 байт: from_id:i32, to_id:i32
//   записи по 28 байт: type:i32, id:i32, timestamp:u32, who:i32, params[3]:i32
// Заголовок валиден, если from_id <= to_id либо from_id == -1 и to_id == -2.
// Чтение идёт до первой записи, у которой id меньше предыдущего.
//
// Файлы различаются по имени:
//   FactionBoard   — общая история: доблесть, золото, входы и выходы;
//   DeivdeHistory  — распределение лута;
//   StorageHistory — склад гильдии.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::time;

pub const HEADER_SIZE: usize = 8;
pub const RECORD_SIZE: usize = 28;

/// Что за файл истории.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// FactionBoard — общая история гильдии.
    Board,
    /// DeivdeHistory — распределение лута.
    Deivde,
    /// StorageHistory — склад гильдии.
    Storage,
    /// Файл неизвестного вида: показываем сырые числа.
    Raw,
}

impl Kind {
    /// Определить вид файла по имени.
    pub fn detect(path: &Path) -> Kind {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        if name.contains("factionboard") {
            Kind::Board
        } else if name.contains("deivde") {
            Kind::Deivde
        } else if name.contains("storage") {
            Kind::Storage
        } else {
            Kind::Raw
        }
    }

    /// Название для интерфейса.
    pub fn title(&self) -> &'static str {
        match self {
            Kind::Board => "Общая история гильдии",
            Kind::Deivde => "Распределение лута",
            Kind::Storage => "Склад гильдии",
            Kind::Raw => "Сырые записи",
        }
    }

    /// Короткое имя для колонок и имён файлов.
    pub fn short(&self) -> &'static str {
        match self {
            Kind::Board => "FactionBoard",
            Kind::Deivde => "DeivdeHistory",
            Kind::Storage => "StorageHistory",
            Kind::Raw => "Raw",
        }
    }
}

/// Одна запись файла истории — как есть, без расшифровки.
#[derive(Clone, Copy, Debug)]
pub struct Record {
    pub rtype: i32,
    pub id: i32,
    pub timestamp: u32,
    pub who: i32,
    pub params: [i32; 3],
}

/// Разобранный файл истории.
#[derive(Clone, Debug)]
pub struct HistoryFile {
    pub path: PathBuf,
    pub kind: Kind,
    pub from_id: i32,
    pub to_id: i32,
    pub records: Vec<Record>,
    /// Записи, отброшенные из-за сброса счётчика id.
    pub dropped: usize,
    pub size: u64,
    pub modified: i64,
}

impl HistoryFile {
    pub fn name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.to_string_lossy().into_owned())
    }
}

/// Событие с расшифровкой — то, что показываем в таблице.
#[derive(Clone, Debug)]
pub struct Event {
    pub kind: Kind,
    pub id: i32,
    pub time: u32,
    pub who: i32,
    /// Машинный код действия, например "board:1".
    pub code: String,
    /// Название действия по-русски.
    pub action: String,
    pub p0: i32,
    pub p1: i32,
    pub p2: i32,
    /// Дополнительное поле (номер склада).
    pub extra: i32,
    pub desc: String,
}

/// Прочитанный файл истории.
pub fn read_file(path: &Path) -> Result<HistoryFile, String> {
    let data = fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let meta = fs::metadata(path).ok();
    let modified = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let kind = Kind::detect(path);
    let (from_id, to_id, records, dropped) = parse(&data)?;
    Ok(HistoryFile {
        path: path.to_path_buf(),
        kind,
        from_id,
        to_id,
        records,
        dropped,
        size: data.len() as u64,
        modified,
    })
}

/// Разобрать содержимое файла истории.
pub fn parse(data: &[u8]) -> Result<(i32, i32, Vec<Record>, usize), String> {
    if data.len() < HEADER_SIZE {
        return Err("файл слишком короткий: нет заголовка".into());
    }
    let from_id = i32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let to_id = i32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let valid = from_id <= to_id || (from_id == -1 && to_id == -2);
    if !valid {
        return Err(format!(
            "похоже, это не файл истории (from_id={}, to_id={})",
            from_id, to_id
        ));
    }
    let mut records = Vec::new();
    let mut dropped = 0usize;
    let mut prev_id = -1i32;
    let mut pos = HEADER_SIZE;
    while pos + RECORD_SIZE <= data.len() {
        let b = &data[pos..pos + RECORD_SIZE];
        let r = Record {
            rtype: i32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            id: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            timestamp: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            who: i32::from_le_bytes([b[12], b[13], b[14], b[15]]),
            params: [
                i32::from_le_bytes([b[16], b[17], b[18], b[19]]),
                i32::from_le_bytes([b[20], b[21], b[22], b[23]]),
                i32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            ],
        };
        if r.id < prev_id {
            // Клиент иногда сбрасывает счётчик — дальше идти нельзя.
            dropped += 1;
            break;
        }
        prev_id = r.id;
        records.push(r);
        pos += RECORD_SIZE;
    }
    Ok((from_id, to_id, records, dropped))
}

/// Название должности по её номеру.
pub fn role_name(role: i32) -> String {
    match role {
        2 => "Мастер".into(),
        3 => "Маршал".into(),
        4 => "Майор".into(),
        5 => "Капитан".into(),
        6 => "Рядовой".into(),
        other => format!("Неизвестная должность {}", other),
    }
}

/// Расшифровать запись в событие.
pub fn event_of(kind: Kind, r: &Record) -> Event {
    let (code, action, desc) = match kind {
        Kind::Board => board_action(r),
        Kind::Deivde => deivde_action(r),
        Kind::Storage => storage_action(r),
        Kind::Raw => (
            format!("raw:{}", r.rtype),
            format!("Тип {}", r.rtype),
            format!(
                "Игрок {{role_id:{}}} · params {} {} {}",
                r.who, r.params[0], r.params[1], r.params[2]
            ),
        ),
    };
    let extra = if kind == Kind::Storage {
        r.params[0] + 1
    } else {
        0
    };
    Event {
        kind,
        id: r.id,
        time: r.timestamp,
        who: r.who,
        code,
        action,
        p0: r.params[0],
        p1: r.params[1],
        p2: r.params[2],
        extra,
        desc,
    }
}

/// Общая история гильдии.
fn board_action(r: &Record) -> (String, String, String) {
    let code = format!("board:{}", r.rtype);
    let (action, desc) = match r.rtype {
        0 => (
            "Получает предмет".to_string(),
            format!(
                "Игрок {{role_id:{}}} получает предмет {{item_id:{}}}.",
                r.who, r.params[0]
            ),
        ),
        1 => (
            "Вносит вклад (доблесть)".to_string(),
            format!(
                "Игрок {{role_id:{}}} вносит вклад {} очков доблести.",
                r.who, r.params[0]
            ),
        ),
        2 => (
            "Вносит вклад (золото)".to_string(),
            format!(
                "Игрок {{role_id:{}}} вносит вклад {} золота гильдии.",
                r.who, r.params[0]
            ),
        ),
        5 => (
            "Приглашает игрока".to_string(),
            format!(
                "Игрок {{role_id:{}}} приглашает игрока {{role_id:{}}} в гильдию.",
                r.who, r.params[0]
            ),
        ),
        6 => (
            "Вступает в гильдию".to_string(),
            format!("Игрок {{role_id:{}}} вступает в гильдию.", r.who),
        ),
        7 => (
            "Отказывается вступить в гильдию".to_string(),
            format!(
                "Игрок {{role_id:{}}} отказывается вступить в гильдию.",
                r.who
            ),
        ),
        8 => (
            "Покидает гильдию".to_string(),
            format!("Игрок {{role_id:{}}} покидает гильдию.", r.who),
        ),
        9 => (
            "Изменяет должность".to_string(),
            format!(
                "Игрок {{role_id:{}}} {} игрока {{role_id:{}}} до должности {}.",
                r.who,
                if r.params[2] == 1 {
                    "повышает"
                } else {
                    "понижает"
                },
                r.params[0],
                role_name(r.params[1])
            ),
        ),
        10 => (
            "Изгоняет игрока".to_string(),
            format!(
                "Игрок {{role_id:{}}} изгоняет игрока {{role_id:{}}} из гильдии.",
                r.who, r.params[0]
            ),
        ),
        other => (
            format!("Неизвестное действие {}", other),
            format!(
                "Игрок {{role_id:{}}} · params {} {} {}",
                r.who, r.params[0], r.params[1], r.params[2]
            ),
        ),
    };
    (code, action, desc)
}

/// Распределение лута.
fn deivde_action(r: &Record) -> (String, String, String) {
    let code = format!("deivde:{}", r.rtype);
    let (action, desc) = match r.rtype {
        0 => (
            "Распределяет".to_string(),
            format!(
                "Игрок {{role_id:{}}} распределяет {{item_id:{}}} x{}",
                r.who, r.params[1], r.params[2]
            ),
        ),
        1 => (
            "Получает".to_string(),
            format!(
                "Игрок {{role_id:{}}} получает {{item_id:{}}} x{}",
                r.who, r.params[1], r.params[2]
            ),
        ),
        2 => (
            "Возвращает".to_string(),
            format!(
                "Игрок {{role_id:{}}} возвращает {{item_id:{}}} x{}",
                r.who, r.params[1], r.params[2]
            ),
        ),
        other => (
            format!("Неизвестное действие {}", other),
            format!(
                "Игрок {{role_id:{}}} · params {} {} {}",
                r.who, r.params[0], r.params[1], r.params[2]
            ),
        ),
    };
    (code, action, desc)
}

/// Склад гильдии.
fn storage_action(r: &Record) -> (String, String, String) {
    let code = format!("storage:{}", r.rtype);
    let shelf = r.params[0] + 1;
    let (action, desc) = match r.rtype {
        0 => (
            "Помещает".to_string(),
            format!(
                "Игрок {{role_id:{}}} помещает на склад №{} {{item_id:{}}} x{}",
                r.who, shelf, r.params[1], r.params[2]
            ),
        ),
        1 => (
            "Получает".to_string(),
            format!(
                "Игрок {{role_id:{}}} получает со склада №{} {{item_id:{}}} x{}",
                r.who, shelf, r.params[1], r.params[2]
            ),
        ),
        other => (
            format!("Неизвестное действие {}", other),
            format!(
                "Игрок {{role_id:{}}} · params {} {} {}",
                r.who, r.params[0], r.params[1], r.params[2]
            ),
        ),
    };
    (code, action, desc)
}

/// Заголовок таблицы для одного вида истории (как у конвертера pwtracker).
pub fn header_for(kind: Kind) -> Vec<String> {
    match kind {
        Kind::Board => vec![
            "ID".into(),
            "ДАТА".into(),
            "ИГРОК".into(),
            "ДЕЙСТВИЕ".into(),
            "П0".into(),
            "П1".into(),
            "П2".into(),
            "ОПИСАНИЕ".into(),
        ],
        Kind::Deivde => vec![
            "ID".into(),
            "ДАТА".into(),
            "ИГРОК".into(),
            "ДЕЙСТВИЕ".into(),
            "П0".into(),
            "ПРЕДМЕТ".into(),
            "КОЛ-ВО".into(),
            "ОПИСАНИЕ".into(),
        ],
        Kind::Storage => vec![
            "ID".into(),
            "ДАТА".into(),
            "ИГРОК".into(),
            "ДЕЙСТВИЕ".into(),
            "СКЛАД".into(),
            "ПРЕДМЕТ".into(),
            "КОЛ-ВО".into(),
            "ОПИСАНИЕ".into(),
        ],
        Kind::Raw => vec![
            "id".into(),
            "timestamp".into(),
            "who".into(),
            "type".into(),
            "params0".into(),
            "params1".into(),
            "params2".into(),
        ],
    }
}

/// Строка таблицы для одного вида истории.
pub fn row_for(kind: Kind, e: &Event) -> Vec<String> {
    let date = time::format_datetime(e.time as i64);
    match kind {
        Kind::Board => vec![
            e.id.to_string(),
            date,
            e.who.to_string(),
            e.action.clone(),
            e.p0.to_string(),
            e.p1.to_string(),
            e.p2.to_string(),
            e.desc.clone(),
        ],
        Kind::Deivde => vec![
            e.id.to_string(),
            date,
            e.who.to_string(),
            e.action.clone(),
            e.p0.to_string(),
            e.p1.to_string(),
            e.p2.to_string(),
            e.desc.clone(),
        ],
        Kind::Storage => vec![
            e.id.to_string(),
            date,
            e.who.to_string(),
            e.action.clone(),
            e.extra.to_string(),
            e.p1.to_string(),
            e.p2.to_string(),
            e.desc.clone(),
        ],
        Kind::Raw => vec![
            e.id.to_string(),
            e.time.to_string(),
            e.who.to_string(),
            e.p0.to_string(),
            e.p1.to_string(),
            e.p2.to_string(),
            e.desc.clone(),
        ],
    }
}

/// Общий заголовок объединённой таблицы.
pub fn merged_header() -> Vec<String> {
    vec![
        "ИСТОЧНИК".into(),
        "ID".into(),
        "ДАТА".into(),
        "ИГРОК".into(),
        "ДЕЙСТВИЕ".into(),
        "П0".into(),
        "П1".into(),
        "П2".into(),
        "ОПИСАНИЕ".into(),
    ]
}

/// Строка объединённой таблицы.
pub fn merged_row(e: &Event) -> Vec<String> {
    vec![
        e.kind.short().to_string(),
        e.id.to_string(),
        time::format_datetime(e.time as i64),
        e.who.to_string(),
        e.action.clone(),
        e.p0.to_string(),
        e.p1.to_string(),
        e.p2.to_string(),
        e.desc.clone(),
    ]
}

/// Итоги по объединённой истории.
#[derive(Default, Clone)]
pub struct Stats {
    pub events: usize,
    pub players: usize,
    pub first: Option<u32>,
    pub last: Option<u32>,
    pub merit: i64,
    pub gold: i64,
    pub items: i64,
    pub actions: BTreeMap<String, usize>,
}

/// Посчитать итоги по событиям.
pub fn stats(events: &[Event]) -> Stats {
    let mut s = Stats::default();
    let mut players: Vec<i32> = Vec::new();
    for e in events {
        s.events += 1;
        if !players.contains(&e.who) {
            players.push(e.who);
        }
        s.first = Some(match s.first {
            Some(v) if v <= e.time => v,
            _ => e.time,
        });
        s.last = Some(match s.last {
            Some(v) if v >= e.time => v,
            _ => e.time,
        });
        *s.actions.entry(e.action.clone()).or_insert(0) += 1;
        match e.code.as_str() {
            "board:1" => s.merit += e.p0 as i64,
            "board:2" => s.gold += e.p0 as i64,
            "storage:0" | "storage:1" | "deivde:0" | "deivde:1" | "deivde:2" => {
                s.items += e.p2 as i64
            }
            _ => {}
        }
    }
    s.players = players.len();
    s
}

/// Выгрузить историю в папку: общий файл и отдельный файл на каждый вид истории.
/// Получается набор как у конвертера pwtracker: FactionBoard.csv, DeivdeHistory.csv,
/// StorageHistory.csv и объединённый FactionHistory.csv.
pub fn write_split(dir: &Path, events: &[Event]) -> Result<Vec<PathBuf>, String> {
    let mut written = Vec::new();
    let merged_path = dir.join("FactionHistory.csv");
    let rows: Vec<Vec<String>> = events.iter().map(merged_row).collect();
    crate::csv::write(&merged_path, &merged_header(), &rows)?;
    written.push(merged_path);
    for kind in [Kind::Board, Kind::Deivde, Kind::Storage, Kind::Raw] {
        let part: Vec<&Event> = events.iter().filter(|e| e.kind == kind).collect();
        if part.is_empty() {
            continue;
        }
        let path = dir.join(format!("{}.csv", kind.short()));
        let rows: Vec<Vec<String>> = part.iter().map(|e| row_for(kind, *e)).collect();
        crate::csv::write(&path, &header_for(kind), &rows)?;
        written.push(path);
    }
    Ok(written)
}

/// Объединение нескольких файлов истории: дубликаты id убираются,
/// события сортируются по времени.
#[derive(Default)]
pub struct Merged {
    pub events: Vec<Event>,
    pub duplicates: usize,
    pub dropped: usize,
}

/// Объединить прочитанные файлы.
pub fn merge(files: &[HistoryFile]) -> Merged {
    // Ключ — (вид истории, id). Значение — событие и время правки файла,
    // из которого оно взято: при повторе id берём запись из более свежего файла.
    let mut seen: BTreeMap<(u8, i32), (Event, i64)> = BTreeMap::new();
    let mut dropped = 0usize;
    let mut duplicates = 0usize;
    for f in files {
        dropped += f.dropped;
        for r in &f.records {
            let e = event_of(f.kind, r);
            let key = (kind_code(f.kind), e.id);
            match seen.get(&key) {
                Some((_, prev_file)) => {
                    duplicates += 1;
                    if f.modified > *prev_file {
                        seen.insert(key, (e, f.modified));
                    }
                }
                None => {
                    seen.insert(key, (e, f.modified));
                }
            }
        }
    }
    let mut events: Vec<Event> = seen.into_values().into_iter().map(|(e, _)| e).collect();
    events.sort_by(|a, b| {
        a.time
            .cmp(&b.time)
            .then_with(|| kind_code(a.kind).cmp(&kind_code(b.kind)))
            .then_with(|| a.id.cmp(&b.id))
    });
    Merged {
        events,
        duplicates,
        dropped,
    }
}

fn kind_code(k: Kind) -> u8 {
    match k {
        Kind::Board => 0,
        Kind::Deivde => 1,
        Kind::Storage => 2,
        Kind::Raw => 3,
    }
}

/// Блок записей истории, найденный прямо в трафике.
#[derive(Clone, Debug)]
pub struct Block {
    pub offset: usize,
    pub count: usize,
    pub records: Vec<Record>,
    /// Предположительный вид истории по набору типов действий.
    pub kind: Kind,
}

/// Проверить, что 28 байт по смещению похожи на запись истории.
fn plausible_record(data: &[u8], off: usize, min_ts: u32, max_ts: u32) -> Option<Record> {
    if off + RECORD_SIZE > data.len() {
        return None;
    }
    let b = &data[off..off + RECORD_SIZE];
    let rtype = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let id = i32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    let timestamp = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
    let who = i32::from_le_bytes([b[12], b[13], b[14], b[15]]);
    let params = [
        i32::from_le_bytes([b[16], b[17], b[18], b[19]]),
        i32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        i32::from_le_bytes([b[24], b[25], b[26], b[27]]),
    ];
    if !(0..=15).contains(&rtype) {
        return None;
    }
    if !(0..10_000_000).contains(&id) {
        return None;
    }
    if timestamp < min_ts || timestamp > max_ts {
        return None;
    }
    if who <= 0 || who >= 100_000_000 {
        return None;
    }
    if params.iter().any(|p| *p < 0 || *p >= 100_000_000) {
        return None;
    }
    Some(Record {
        rtype,
        id,
        timestamp,
        who,
        params,
    })
}

/// Угадать вид истории по типам действий.
fn guess_kind(records: &[Record]) -> Kind {
    let max_type = records.iter().map(|r| r.rtype).max().unwrap_or(0);
    let min_type = records.iter().map(|r| r.rtype).min().unwrap_or(0);
    if max_type >= 5 {
        return Kind::Board;
    }
    if min_type >= 0 && max_type <= 2 {
        // 0..2 — бывает и у DeivdeHistory, и у StorageHistory.
        return Kind::Deivde;
    }
    Kind::Raw
}

/// Искать записи истории гильдии прямо в расшифрованном трафике.
///
/// Клиент получает историю от сервера и складывает её в файлы на диске —
/// значит, те же записи идут по сети. Ищем подряд идущие 28-байтные записи,
/// у которых `id` строго растёт, время не убывает, а остальные поля
/// правдоподобны.
pub fn find_blocks(data: &[u8], now: u32) -> Vec<Block> {
    let min_ts = 1_000_000_000u32; // 2001-09-09
    let max_ts = now.saturating_add(86_400);
    let mut out: Vec<Block> = Vec::new();
    let mut i = 0usize;
    while i + RECORD_SIZE <= data.len() {
        let Some(first) = plausible_record(data, i, min_ts, max_ts) else {
            i += 1;
            continue;
        };
        let mut records = vec![first];
        let mut prev_id = first.id;
        let mut prev_ts = first.timestamp;
        let mut j = i;
        while j + RECORD_SIZE <= data.len() {
            let Some(next) = plausible_record(data, j + RECORD_SIZE, min_ts, max_ts) else {
                break;
            };
            if next.id <= prev_id || next.timestamp < prev_ts {
                break;
            }
            prev_id = next.id;
            prev_ts = next.timestamp;
            records.push(next);
            j += RECORD_SIZE;
        }
        if records.len() >= 2 {
            out.push(Block {
                offset: i,
                count: records.len(),
                kind: guess_kind(&records),
                records,
            });
            i = j + RECORD_SIZE;
        } else {
            i += 1;
        }
    }
    out.sort_by(|a, b| b.count.cmp(&a.count));
    out
}

impl HistoryFile {
    /// Собрать «файл» из найденного в трафике блока.
    pub fn from_block(block: &Block) -> HistoryFile {
        HistoryFile {
            path: PathBuf::from(format!("трафик @ {}", block.offset)),
            kind: block.kind,
            from_id: block.records.first().map(|r| r.id).unwrap_or(0),
            to_id: block.records.last().map(|r| r.id).unwrap_or(0),
            records: block.records.clone(),
            dropped: 0,
            size: (block.records.len() * RECORD_SIZE) as u64,
            modified: 0,
        }
    }
}

/// Найти папку с файлами истории внутри корня (папка игры или element).
pub fn find_history_dir(root: &Path) -> Option<PathBuf> {
    let direct = root.join("FactionHistoryData");
    if direct.is_dir() {
        return Some(direct);
    }
    let nested = root
        .join("element")
        .join("userdata")
        .join("FactionData")
        .join("FactionHistoryData");
    if nested.is_dir() {
        return Some(nested);
    }
    None
}

/// Прочитать все файлы истории из папки.
pub fn read_dir(dir: &Path) -> (Vec<HistoryFile>, Vec<String>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return (files, errors);
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if !p.is_file() {
            continue;
        }
        match read_file(&p) {
            Ok(f) => files.push(f),
            Err(e) => errors.push(e),
        }
    }
    files.sort_by(|a, b| {
        b.modified
            .cmp(&a.modified)
            .then_with(|| a.name().cmp(&b.name()))
    });
    (files, errors)
}

/// Где искать файлы истории: рядом с программой, в рабочей папке и в типовых
/// местах установки игры.
pub fn candidate_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            out.push(d.to_path_buf());
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        out.push(cwd);
    }
    for letter in ["C", "D", "E", "F"] {
        for sub in ["Games", "Games\\Perfect World", "PW", "Perfect World"] {
            let p = PathBuf::from(format!("{}\\{}", letter, sub));
            if p.is_dir() {
                out.push(p);
            }
        }
    }
    out
}

/// Найти первую подходящую папку с историей среди типовых мест.
pub fn autodetect() -> Option<PathBuf> {
    for root in candidate_dirs() {
        if let Some(dir) = find_history_dir(&root) {
            return Some(dir);
        }
        // Может быть вложена на один-два уровня глубже.
        if let Ok(entries) = fs::read_dir(&root) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    if let Some(dir) = find_history_dir(&p) {
                        return Some(dir);
                    }
                }
            }
        }
    }
    None
}
