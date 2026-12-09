// Просмотр чата из готового разбора боя.
//
// Источник — `PWtool\Разбор боя\чат_весь.csv` (UTF-16 декодирован, время
// восстановлено по MPPC-блокам). Числовые коды каналов сохраняются; имя
// показывается только с явной пометкой, если оно основано на наблюдениях.
//
// Смайлы чата подтверждены по клиенту:
//   * на проводе: `<PUA E000..E3FF><0><set:index>`;
//   * `set` — номер файла `Surfaces\InGame\Emotions<set>.txt/.dds`;
//   * `index` — строка этого файла (с нуля), она же `Face_NN` в popface;
//   * имя берётся из `strHint` этого файла.
// PUA-символ — только заглушка editbox, его номер НЕ равен индексу смайла.
//
// 33 элемента `FaceCmd_01..33` из `actionpop.xml` — действия персонажа,
// а не чат-смайлы; они остаются отдельной подстановкой по явным маркерам.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::workspace;

/// Заголовок отчёта чата. Порядок важен: он же используется при экспорте.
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

/// Секунды от начала сетевого захвата → `чч:мм:сс.мсс` для показа.
/// Исходное числовое значение в CSV не меняется.
pub fn format_capture_time(value: &str) -> String {
    let Ok(seconds) = value.trim().parse::<f64>() else {
        return value.to_string();
    };
    if !seconds.is_finite() || seconds < 0.0 {
        return value.to_string();
    }
    let millis = (seconds * 1000.0).round() as u64;
    let hours = millis / 3_600_000;
    let minutes = (millis / 60_000) % 60;
    let secs = (millis / 1000) % 60;
    let ms = millis % 1000;
    format!("{:02}:{:02}:{:02}.{:03}", hours, minutes, secs, ms)
}

/// Начало записи (МСК) по имени папки сессии.
pub fn session_start(dir: &Path) -> Option<i64> {
    let name = dir.file_name()?.to_str()?;
    crate::sessions::parse_stamp(name)
}

/// Секунды от начала записи → дата и время по Москве.
///
/// Если в файле уже лежит дата (старые отчёты) или начала записи нет,
/// значение возвращается как есть.
pub fn format_time_msk(value: &str, start: Option<i64>) -> String {
    let Ok(seconds) = value.trim().parse::<f64>() else {
        return value.to_string();
    };
    let Some(start) = start else {
        return format_capture_time(value);
    };
    if !seconds.is_finite() || seconds < 0.0 {
        return value.to_string();
    }
    let unix = start + seconds.round() as i64;
    crate::time::format_datetime(unix)
}

/// Заголовок старых отчётов, где «канал» на самом деле был набором смайлов.
const LEGACY_HEADER: [&str; 7] = ["время", "тип", "канал", "id", "автор", "текст", "смещение"];

#[derive(Clone, Debug)]
pub struct Message {
    pub time: String,
    pub kind: String,
    pub channel: String,
    /// Номер набора смайлов (`emotion`), не канал.
    pub emotion: String,
    pub id: String,
    pub author: String,
    pub text: String,
    pub offset: String,
}

#[derive(Clone, Debug)]
pub struct Log {
    pub path: PathBuf,
    pub messages: Vec<Message>,
}

#[derive(Clone, Debug)]
pub struct Alias {
    pub kind: String,
    pub id: String,
    pub label: String,
    pub status: String,
    pub source: String,
}

#[derive(Clone, Debug)]
pub struct Emote {
    pub marker: String,
    pub name: String,
    pub glyph: String,
    pub status: String,
    pub source: String,
}

/// Один чат-смайл из `Surfaces\InGame\Emotions<set>.txt`.
#[derive(Clone, Debug, PartialEq)]
pub struct Face {
    pub set: u32,
    pub index: u32,
    pub name: String,
    pub frame: String,
    pub frames: String,
    /// Относительные временные маркеры из читаемых `Emotions*.txt`.
    /// Единицы времени клиента пока не установлены.
    pub timing_markers: Vec<u32>,
    /// Условный значок PWtool; не ресурс игры и может быть пустым.
    pub glyph: String,
    pub status: String,
    pub source: String,
}

/// Встроенная таблица смайлов, извлечённая из файлов клиента.
const FACES_CSV: &str = include_str!("data/chat_smileys.csv");
/// Относительные тайм-маркеры из текстовых наборов клиента.
const FACE_TIMINGS_CSV: &str = include_str!("data/chat_smiley_timings.csv");

/// Путь к готовому отчёту чата.
pub fn default_path() -> PathBuf {
    workspace::damage_out().join("чат_весь.csv")
}

/// Найти `чат_весь.csv` в записях: новейшая запись с разобранным чатом.
///
/// Файл извлекается в папку записи рядом с `s2c.bin`, поэтому искать надо
/// именно там. Если записей с чатом нет — возвращается путь по умолчанию,
/// чтобы поле в интерфейсе всё равно было заполнено осмысленным путём.
pub fn find_in_sessions() -> PathBuf {
    for s in crate::sessions::list() {
        let p = s.dir.join(crate::chatextract::FILE_NAME);
        if p.is_file() {
            return p;
        }
    }
    default_path()
}

/// Разделитель «;» с кавычками, как в остальных CSV проекта.
fn split_row(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    quoted = false;
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '"' => quoted = true,
                ';' => {
                    out.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
    }
    out.push(cur);
    out
}

fn field(row: &[String], i: usize) -> String {
    row.get(i).map(|s| s.trim().to_string()).unwrap_or_default()
}

impl Log {
    /// Прочитать CSV с диска. BOM и кавычки обрабатываются.
    pub fn load(path: &Path) -> Result<Self, String> {
        let bytes = fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        let text = String::from_utf8_lossy(&bytes);
        Self::parse(path, &text)
    }

    pub fn parse(path: &Path, text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        let first = lines
            .next()
            .unwrap_or_default()
            .trim_start_matches('\u{feff}');
        let head = split_row(first);
        let expected: Vec<String> = HEADER.iter().map(|s| s.to_string()).collect();
        let legacy: Vec<String> = LEGACY_HEADER.iter().map(|s| s.to_string()).collect();
        let is_legacy = head == legacy;
        if head != expected && !is_legacy {
            return Err(format!(
                "не тот заголовок CSV: ожидалось {} (или старый {}), получено {}",
                HEADER.join(";"),
                LEGACY_HEADER.join(";"),
                head.join(";")
            ));
        }
        let mut messages = Vec::new();
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let row = split_row(line);
            if is_legacy {
                if row.len() < LEGACY_HEADER.len() {
                    continue;
                }
                // В старом отчёте третья колонка называлась «канал», но
                // содержала набор смайлов. Канал там не сохранялся.
                messages.push(Message {
                    time: field(&row, 0),
                    kind: field(&row, 1),
                    channel: String::new(),
                    emotion: field(&row, 2),
                    id: field(&row, 3),
                    author: field(&row, 4),
                    text: field(&row, 5),
                    offset: field(&row, 6),
                });
                continue;
            }
            if row.len() < HEADER.len() {
                continue;
            }
            messages.push(Message {
                time: field(&row, 0),
                kind: field(&row, 1),
                channel: field(&row, 2),
                emotion: field(&row, 3),
                id: field(&row, 4),
                author: field(&row, 5),
                text: field(&row, 6),
                offset: field(&row, 7),
            });
        }
        Ok(Self {
            path: path.to_path_buf(),
            messages,
        })
    }

    /// Уникальные пары тип/канал в порядке появления — для комбобокса.
    ///
    /// В старых отчётах канал не сохранялся, поэтому список может быть пуст.
    pub fn channels(&self) -> Vec<(String, String)> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for m in &self.messages {
            if m.channel.is_empty() {
                continue;
            }
            let key = (m.kind.clone(), m.channel.clone());
            if seen.insert(key.clone()) {
                out.push(key);
            }
        }
        out.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| numeric_id(&a.1).cmp(&numeric_id(&b.1)))
        });
        out
    }

    /// Уникальные номера наборов смайлов в отчёте — для фильтра.
    pub fn sets(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for m in &self.messages {
            if m.emotion.is_empty() {
                continue;
            }
            if seen.insert(m.emotion.clone()) {
                out.push(m.emotion.clone());
            }
        }
        out.sort_by_key(|s| numeric_id(s));
        out
    }

    pub fn kinds(&self) -> Vec<String> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for m in &self.messages {
            if seen.insert(m.kind.clone()) {
                out.push(m.kind.clone());
            }
        }
        out.sort();
        out
    }

    pub fn count(&self, kind: &str, channel: &str) -> usize {
        self.messages
            .iter()
            .filter(|m| {
                (kind == "все" || m.kind == kind) && (channel == "все" || channel_key(m) == channel)
            })
            .count()
    }

    /// Строки для таблицы/экспорта: текст уже показанный в интерфейсе.
    /// Принимает индексы после фильтра, чтобы экспорт совпадал с лентой.
    pub fn rows_for(
        &self,
        indices: &[usize],
        emotes: &[Emote],
        faces: &[Face],
        aliases: &[Alias],
        show_markup: bool,
        start: Option<i64>,
    ) -> Vec<Vec<String>> {
        indices
            .iter()
            .filter_map(|i| self.messages.get(*i))
            .map(|m| {
                vec![
                    format_time_msk(&m.time, start),
                    m.kind.clone(),
                    channel_label(&m.kind, &m.channel, aliases),
                    set_label(&m.emotion),
                    m.id.clone(),
                    m.author.clone(),
                    display_text(&m.text, emotes, faces, show_markup),
                    m.offset.clone(),
                ]
            })
            .collect()
    }
}

/// Ключ комбобокса: тип и код канала, разделённые «|».
pub fn channel_key(m: &Message) -> String {
    format!("{}|{}", m.kind, m.channel)
}

fn numeric_id(s: &str) -> (u8, u64) {
    if let Some(hex) = s.strip_prefix("0x") {
        (1, u64::from_str_radix(hex, 16).unwrap_or(0))
    } else {
        (0, s.parse::<u64>().unwrap_or(u64::MAX))
    }
}

/// Названия каналов, встреченных в записях.
///
/// Точную привязку кодов к каналам даёт только сама игра, поэтому
/// «мировой» и «клан» помечены как предположение: в записях код 0 ведёт
/// себя как общий чат, а код 3 — как клановый. Остальные коды остаются
/// «Канал N», и любое название можно заменить своим в
/// `PWtool\Отчёты\chat_channels.csv`.
pub fn default_aliases() -> Vec<Alias> {
    let mut out = Vec::new();
    out.push(Alias {
        kind: "реплика игрока".into(),
        id: "1".into(),
        label: "Мировой чат".into(),
        status: "подтверждено: тип пакета 133 = WorldChat".into(),
        source: "chatwire.rs / callid.hxx (PROTOCOL_WORLDCHAT)".into(),
    });
    out.push(Alias {
        kind: "реплика игрока".into(),
        id: "12".into(),
        label: "Торговля".into(),
        status: "наблюдение: тип 133, канал 12 — торговые объявления".into(),
        source: "запись 2026-12-06: «ги Murr примет…», «Продажа…»".into(),
    });
    out.push(Alias {
        kind: "системное сообщение".into(),
        id: "11".into(),
        label: "Система".into(),
        status: "тип 80, канал 11: системные сообщения, объявления и {IDICON:…}".into(),
        source: "chatwire.rs (T_SYSTEM)".into(),
    });
    out.push(Alias {
        kind: "системное сообщение".into(),
        id: "9".into(),
        label: "Система · событие".into(),
        status: "тип 80, канал 9: события мира".into(),
        source: "запись 2026-12-06: «Монстры вырываются…»".into(),
    });
    out.push(Alias {
        kind: "системное сообщение".into(),
        id: "0".into(),
        label: "Объявление".into(),
        status: "тип 80, канал 0: короткие объявления".into(),
        source: "запись 2026-12-06".into(),
    });
    out.push(Alias {
        kind: "короткая реплика".into(),
        id: "0".into(),
        label: "Короткая реплика".into(),
        status: "тип 4803: в пакете только ID автора, ник подставляется по ID".into(),
        source: "chatwire.rs (T_SHORT)".into(),
    });
    // Старый формат отчёта: тип числом (1 — обычный чат, 8 — прочие).
    for id in ["0", "1", "2", "3", "4", "5", "10"] {
        out.push(Alias {
            kind: "1".into(),
            id: id.into(),
            label: format!("Канал {}", id),
            status: "старый формат отчёта".into(),
            source: "чат_весь.csv (type 1)".into(),
        });
    }
    for id in [
        "0x00", "0x2A", "0x34", "0x38", "0x3C", "0x40", "0x44", "0x50", "0x58", "0x80",
    ] {
        out.push(Alias {
            kind: "8".into(),
            id: id.into(),
            label: format!("Тип 8 · {}", id),
            status: "старый формат отчёта".into(),
            source: "чат_весь.csv (type 8, p[7])".into(),
        });
    }
    out
}

/// Пользовательская таблица соответствий. Если файла нет, используются
/// честные значения по умолчанию.
pub fn load_aliases() -> Vec<Alias> {
    let path = workspace::data_file(
        &workspace::reports_dir(),
        "chat_channels.csv",
        &[workspace::root().join("chat_channels.csv")],
    );
    let Ok(bytes) = fs::read(&path) else {
        return default_aliases();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    lines.next();
    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let row = split_row(line);
        if row.len() < 3 {
            continue;
        }
        out.push(Alias {
            kind: field(&row, 0),
            id: field(&row, 1),
            label: field(&row, 2),
            status: field(&row, 3),
            source: field(&row, 4),
        });
    }
    if out.is_empty() {
        default_aliases()
    } else {
        out
    }
}

/// Найденная пользовательская или встроенная запись о канале.
pub fn alias<'a>(kind: &str, id: &str, aliases: &'a [Alias]) -> Option<&'a Alias> {
    aliases
        .iter()
        .find(|a| a.kind == kind && a.id.eq_ignore_ascii_case(id))
}

/// Подпись канала для комбобокса и ленты.
pub fn channel_label(kind: &str, id: &str, aliases: &[Alias]) -> String {
    if kind.contains("систем") {
        return "Система".to_string();
    }
    alias(kind, id, aliases)
        .map(|a| {
            if a.status.starts_with("подтвер") {
                format!("{} ({})", a.label, id)
            } else if a.status.starts_with("предполож") {
                format!("{}? ({})", a.label, id)
            } else {
                format!("{} [неизв.]", a.label)
            }
        })
        .unwrap_or_else(|| {
            if kind.contains("систем") {
                "Система".to_string()
            } else if kind == "1" || kind.contains("реплика") {
                format!("Канал {} [неизв.]", id)
            } else {
                format!("Тип {} · {} [неизв.]", kind, id)
            }
        })
}

/// Подпись набора смайлов для таблицы.
pub fn set_label(id: &str) -> String {
    if id.is_empty() {
        "—".to_string()
    } else {
        format!("набор {}", id)
    }
}

/// Подсказка для набора: где лежат имена и иконки этого набора.
pub fn set_info(id: &str) -> String {
    if id.is_empty() {
        return "набор смайлов не сохранён в этом отчёте".to_string();
    }
    format!(
        "набор {}\nимена и кадры: Surfaces\\InGame\\Emotions{}.txt\nиконки: Surfaces\\InGame\\Emotions{}.dds (32x32)\nмаркер в тексте: <{}:index>",
        id, id, id, id
    )
}

/// Подсказка для канала: откуда взято название и подтверждено ли оно.
pub fn channel_info(kind: &str, id: &str, aliases: &[Alias]) -> String {
    match alias(kind, id, aliases) {
        Some(a) => format!(
            "{}\nтип «{}» · код {}\n{}\n{}",
            a.label, kind, id, a.status, a.source
        ),
        None => format!(
            "тип «{}» · код {}\nназвание не подтверждено — его можно задать в PWtool\\Отчёты\\chat_channels.csv",
            kind, id
        ),
    }
}

/// 33 действия персонажа из `interfaces.pck` (actionpop.xml), НЕ чат-смайлы.
/// Названия подтверждены локализацией, значок — условная подстановка PWtool.
pub fn default_emotes() -> Vec<Emote> {
    const ITEMS: [(&str, &str, &str); 33] = [
        ("FaceCmd_01", "Помахать", "🙋"),
        ("FaceCmd_02", "Кивнуть", "👌"),
        ("FaceCmd_03", "Покачать головой", "🙂"),
        ("FaceCmd_04", "Пожать плечами", "🤷"),
        ("FaceCmd_05", "Рассмеяться", "😄"),
        ("FaceCmd_06", "Злиться", "😠"),
        ("FaceCmd_07", "Кружится голова", "😵"),
        ("FaceCmd_08", "Грустить", "😞"),
        ("FaceCmd_09", "Воздушный поцелуй", "😘"),
        ("FaceCmd_10", "Стесняться", "😳"),
        ("FaceCmd_11", "Благодарить", "🙏"),
        ("FaceCmd_12", "Сесть", "🪑"),
        ("FaceCmd_13", "Зарядка", "🤸"),
        ("FaceCmd_14", "Думать", "🤔"),
        ("FaceCmd_15", "Насмешка", "😏"),
        ("FaceCmd_16", "Победа", "🏆"),
        ("FaceCmd_17", "Потянуться", "🥱"),
        ("FaceCmd_18", "Бой", "⚔"),
        ("FaceCmd_19", "Атака 1", "➊"),
        ("FaceCmd_20", "Атака 2", "➋"),
        ("FaceCmd_21", "Атака 3", "➌"),
        ("FaceCmd_22", "Атака 4", "➍"),
        ("FaceCmd_23", "Защита", "🛡"),
        ("FaceCmd_24", "Упасть", "⬇"),
        ("FaceCmd_25", "Притворная смерть", "😵"),
        ("FaceCmd_26", "Оглядеться", "👀"),
        ("FaceCmd_27", "Танец 1", "💃"),
        ("FaceCmd_28", "Модное оружие", "⚔"),
        ("FaceCmd_29", "Кинуть монету", "🪙"),
        ("FaceCmd_30", "Действие спутника", "🐾"),
        ("FaceCmd_32", "Действие костюма", "👕"),
        ("FaceCmd_33", "Парное действие", "🤝"),
        ("FaceCmd_31", "Танец 2", "🕺"),
    ];
    ITEMS
        .iter()
        .map(|(marker, name, glyph)| Emote {
            marker: (*marker).into(),
            name: (*name).into(),
            glyph: (*glyph).into(),
            status: "подтверждено: действие персонажа, значок условный".into(),
            source: "interfaces.pck / actionpop.xml + configs_ru_strings.txt".into(),
        })
        .collect()
}

/// Действия персонажа для подстановки по явным маркерам: файл правит пользователь.
pub fn load_emotes() -> Vec<Emote> {
    let path = workspace::data_file(
        &workspace::reports_dir(),
        "character_actions.csv",
        &[workspace::root().join("character_actions.csv")],
    );
    let Ok(bytes) = fs::read(&path) else {
        return default_emotes();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut lines = text.lines();
    lines.next();
    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let row = split_row(line);
        if row.len() < 3 {
            continue;
        }
        out.push(Emote {
            marker: field(&row, 0),
            name: field(&row, 1),
            glyph: field(&row, 2),
            status: field(&row, 3),
            source: field(&row, 4),
        });
    }
    if out.is_empty() {
        default_emotes()
    } else {
        out
    }
}

/// Встроенная таблица чат-смайлов из файлов клиента.
pub fn default_faces() -> Vec<Face> {
    parse_faces(FACES_CSV)
}

/// Пользовательская таблица смайлов из `PWtool\Таблицы\chat_smileys.csv`.
/// Если файла нет или он пуст — используется встроенная.
pub fn load_faces() -> Vec<Face> {
    let path = workspace::data_file(
        &workspace::tables_dir(),
        "chat_smileys.csv",
        &[workspace::root().join("chat_smileys.csv")],
    );
    if let Ok(bytes) = fs::read(&path) {
        let text = String::from_utf8_lossy(&bytes);
        let faces = parse_faces(&text);
        if !faces.is_empty() {
            return faces;
        }
    }
    default_faces()
}

fn parse_faces(text: &str) -> Vec<Face> {
    let mut lines = text.lines();
    lines.next();
    let mut out = Vec::new();
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let row = split_row(line);
        if row.len() < 8 {
            continue;
        }
        let (Ok(set), Ok(index)) = (field(&row, 0).parse::<u32>(), field(&row, 1).parse::<u32>())
        else {
            continue;
        };
        out.push(Face {
            set,
            index,
            name: field(&row, 2),
            frame: field(&row, 3),
            frames: field(&row, 4),
            timing_markers: Vec::new(),
            glyph: field(&row, 5),
            status: field(&row, 6),
            source: field(&row, 7),
        });
    }
    let timings = parse_face_timings(FACE_TIMINGS_CSV);
    for face in &mut out {
        if let Some((frame, frames, markers)) = timings.get(&(face.set, face.index)) {
            // Если пользовательский CSV переопределил кадр/число кадров, не
            // приклеиваем к нему тайминги от другой версии ресурса.
            if face.frame.as_str() == frame.as_str() && face.frames.as_str() == frames.as_str() {
                face.timing_markers.clone_from(markers);
            }
        }
    }
    out
}

fn parse_face_timings(text: &str) -> BTreeMap<(u32, u32), (String, String, Vec<u32>)> {
    let mut out = BTreeMap::new();
    for line in text.lines().skip(1).filter(|line| !line.trim().is_empty()) {
        let row = split_row(line);
        if row.len() < 7 {
            continue;
        }
        let (Ok(set), Ok(index)) = (field(&row, 0).parse::<u32>(), field(&row, 1).parse::<u32>()) else {
            continue;
        };
        let markers: Vec<u32> = field(&row, 5)
            .split(',')
            .filter_map(|s| s.trim().parse().ok())
            .collect();
        if markers.len() != field(&row, 3).parse::<usize>().unwrap_or(0)
            || markers.windows(2).any(|pair| pair[0] >= pair[1])
        {
            continue;
        }
        out.insert((set, index), (field(&row, 2), field(&row, 3), markers));
    }
    out
}

/// Кадр анимации по относительным временным меткам из клиента.
/// Метки масштабируются на текущую длину цикла (120 мс на кадр), поскольку
/// единица исходных чисел пока не установлена; порядок и относительные паузы сохраняются.
pub fn animation_frame(face: &Face, elapsed_seconds: f64) -> usize {
    let start = face.frame.parse::<usize>().unwrap_or(0);
    let count = face.frames.parse::<usize>().unwrap_or(1).max(1);
    let elapsed = elapsed_seconds.max(0.0);
    if face.timing_markers.len() == count
        && face.timing_markers.last().copied().unwrap_or(0) > 0
    {
        let cycle_seconds = count as f64 * 0.12;
        let phase = elapsed.rem_euclid(cycle_seconds) / cycle_seconds
            * face.timing_markers.last().copied().unwrap_or(1) as f64;
        let offset = face
            .timing_markers
            .iter()
            .position(|marker| phase < *marker as f64)
            .unwrap_or(0);
        start + offset
    } else {
        start + ((elapsed / 0.12).floor() as usize % count)
    }
}

/// Найти смайл по `set:index`.
pub fn find_face(set: u32, index: u32, faces: &[Face]) -> Option<&Face> {
    faces.iter().find(|f| f.set == set && f.index == index)
}

fn parse_set_index(info: &str) -> Option<(u32, u32)> {
    let (set, index) = info.split_once(':')?;
    Some((set.trim().parse().ok()?, index.trim().parse().ok()?))
}

/// Тег `<...>` начиная с позиции `at`: содержимое и позиция после `>`.
fn tag_at(s: &str, at: usize) -> Option<(&str, usize)> {
    if !s[at..].starts_with('<') {
        return None;
    }
    let end = s[at..].find('>')?;
    Some((&s[at + 1..at + end], at + end + 1))
}

fn face_text(f: &Face, show: bool) -> String {
    if show {
        format!("<{}:{} {}>", f.set, f.index, f.name)
    } else if f.glyph.is_empty() {
        format!("[{}]", f.name)
    } else {
        format!("{} {}", f.glyph, f.name)
    }
}

fn unknown_face(set: u32, index: u32, show: bool) -> String {
    if show {
        format!("<{}:{}>", set, index)
    } else {
        format!("[смайл {}:{}]", set, index)
    }
}

/// Убрать служебную разметку чата. Видимый текст внутри `<^цвет[...]>`
/// сохраняется; PUA-коды по умолчанию скрываются, а не объявляются смайлами.
fn strip_markup(s: &str, show: bool, faces: &[Face]) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let Some(end) = rest[start..].find('>') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let tag = &rest[start + 1..start + end];
        let after = start + end + 1;

        // AUI-элемент: <PUA><0><set:index>. Тип 0 — эмоция/смайл.
        // PUA-символ перед тегом — только заглушка editbox, поэтому его
        // убираем и заменяем всю последовательность именем смайла.
        if tag == "0" {
            if let Some((info, next)) = tag_at(rest, after) {
                if let Some((set, index)) = parse_set_index(info) {
                    if let Some(c) = out.chars().last() {
                        if (0xe000..=0xe3ff).contains(&(c as u32)) {
                            out.pop();
                        }
                    }
                    match find_face(set, index, faces) {
                        Some(f) => out.push_str(&face_text(f, show)),
                        None => out.push_str(&unknown_face(set, index, show)),
                    }
                    rest = &rest[next..];
                    continue;
                }
            }
        }

        if let Some(color) = tag.strip_prefix('^') {
            let inner = if let Some(lb) = color.rfind('[') {
                color[lb + 1..].trim_end_matches(']')
            } else {
                color
            };
            if !inner.is_empty() {
                out.push_str(inner);
            }
        } else if show {
            out.push('<');
            out.push_str(tag);
            out.push('>');
        }
        rest = &rest[after..];
    }
    out.push_str(rest);
    out
}

/// Текст для показа: смайлы подставляются по явным маркерам, разметка —
/// по переключателю. Незнакомые коды остаются видимыми как коды.
///
/// `faces` — таблица `Surfaces\InGame\Emotions<set>.txt`; `emotes` —
/// действия персонажа `FaceCmd_NN`. Это разные вещи, поэтому и параметры
/// разные.
pub fn display_text(raw: &str, emotes: &[Emote], faces: &[Face], show_markup: bool) -> String {
    let mut out = strip_markup(raw, show_markup, faces);
    if show_markup {
        let mut marked = String::new();
        for c in out.chars() {
            let n = c as u32;
            if (0xe000..=0xe3ff).contains(&n) {
                marked.push_str(&format!("<U+{:04X}>", n));
            } else {
                marked.push(c);
            }
        }
        out = marked;
    } else {
        out.retain(|c| {
            let n = c as u32;
            !(0xe000..=0xe3ff).contains(&n)
        });
    }
    for e in emotes {
        if e.marker.is_empty() {
            continue;
        }
        let repl = format!("{} {}", e.glyph, e.name);
        for marker in [
            format!("[{}]", e.marker),
            format!("<{}>", e.marker),
            e.marker.clone(),
            format!("[{}]", e.name),
        ] {
            if out.contains(&marker) {
                out = out.replace(&marker, &repl);
            }
        }
    }
    replace_idicons(&out)
}

/// Заменить `{IDICON:N}` названием иконки состояния из `iconlist_state`.
///
/// В системном чате так приходят значки эффектов (щит, перенос урона и т.п.):
/// число — позиция в списке состояний, а не ID предмета.
fn replace_idicons(text: &str) -> String {
    const TAG: &str = "{IDICON:";
    let Some(cat) = crate::iconlists::categories()
        .iter()
        .find(|c| c.key == "state")
    else {
        return text.to_string();
    };
    let mut out = String::new();
    let mut rest = text;
    while let Some(start) = rest.find(TAG) {
        out.push_str(&rest[..start]);
        let after = &rest[start + TAG.len()..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let num = after[..end].trim();
        match num.parse::<usize>().ok().and_then(|i| cat.entries.get(i)) {
            Some(entry) => {
                let name = entry.name.trim_end_matches(".dds");
                out.push_str(&format!("[{}]", name));
            }
            None => out.push_str(&rest[start..start + TAG.len() + end + 1]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Подсказка для первого найденного в тексте действия персонажа.
pub fn marker_hint(raw: &str, emotes: &[Emote]) -> Option<String> {
    emotes
        .iter()
        .find(|e| raw.contains(&e.marker) || raw.contains(&format!("[{}]", e.name)))
        .map(|e| format!("{} — {}\n{}: {}", e.name, e.status, e.marker, e.source))
}

/// Фрагмент чата для визуального рендера: текст или кадр смайла.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChatPart {
    Text(String),
    Face { set: u32, index: u32 },
}

/// Разбить сообщение на текстовые части и реальные маркеры `<0><set:index>`.
/// При включённой отладочной разметке оставляем исходные теги текстом.
pub fn display_parts(
    raw: &str,
    emotes: &[Emote],
    faces: &[Face],
    show_markup: bool,
) -> Vec<ChatPart> {
    if show_markup {
        return vec![ChatPart::Text(display_text(raw, emotes, faces, true))];
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let Some(rel) = raw[cursor..].find("<0>") else {
            break;
        };
        let start = cursor + rel;
        let tag_at_pos = start + 3;
        let Some((tag, after)) = tag_at(raw, tag_at_pos) else {
            cursor = tag_at_pos;
            continue;
        };
        let Some((set, index)) = parse_set_index(tag) else {
            cursor = after;
            continue;
        };
        let text = display_text(&raw[cursor..start], emotes, faces, false);
        if !text.is_empty() {
            out.push(ChatPart::Text(text));
        }
        out.push(ChatPart::Face { set, index });
        cursor = after;
    }
    let text = display_text(&raw[cursor..], emotes, faces, false);
    if !text.is_empty() {
        out.push(ChatPart::Text(text));
    }
    if out.is_empty() {
        out.push(ChatPart::Text(display_text(raw, emotes, faces, false)));
    }
    out
}

/// Подсказка для первого чат-смайла `<0><set:index>`.
pub fn face_hint(raw: &str, faces: &[Face]) -> Option<String> {
    let mut rest = raw;
    while let Some(start) = rest.find("<0>") {
        let after = start + 3;
        if let Some((info, _)) = tag_at(rest, after) {
            if let Some((set, index)) = parse_set_index(info) {
                return Some(match find_face(set, index, faces) {
                    Some(f) => format!(
                        "Смайл {}:{} — {}\n{}\n{}",
                        f.set, f.index, f.name, f.status, f.source
                    ),
                    None => format!(
                        "Смайл {}:{}\nназвание не найдено в таблице chat_smileys.csv",
                        set, index
                    ),
                });
            }
        }
        rest = &rest[after..];
    }
    None
}

/// Подсказка по каналам из локализации: названя известны, привязка к ID — нет.
pub fn channel_reference() -> BTreeMap<&'static str, &'static str> {
    let mut m = BTreeMap::new();
    m.insert("", "обычный / локальный (say)");
    m.insert("$", "торговля (trade)");
    m.insert("/Имя", "личное (tell/whisper)");
    m.insert("!~", "клан / гильдия (guild)");
    m.insert("!!", "группа / отряд (party)");
    m.insert("!@", "мировой чат (world)");
    m.insert("!#", "горн (Gorn)");
    m.insert("система", "системный чат (system)");
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_time_is_displayed_as_elapsed_hms_without_changing_raw_value() {
        assert_eq!(format_capture_time("412.006"), "00:06:52.006");
        assert_eq!(format_capture_time("1291.409"), "00:21:31.409");
        assert_eq!(format_capture_time("86400.001"), "24:00:00.001");
        assert_eq!(format_capture_time(""), "");
        assert_eq!(format_capture_time("not-a-time"), "not-a-time");
        assert_eq!(format_capture_time("-1"), "-1");
    }

    #[test]
    fn world_channel_is_confirmed_and_unknown_codes_stay_unknown() {
        let aliases = default_aliases();
        assert_eq!(
            channel_label("реплика игрока", "1", &aliases),
            "Мировой чат (1)"
        );
        assert_eq!(
            channel_label("реплика игрока", "0", &aliases),
            "Канал 0 [неизв.]"
        );
        assert_eq!(
            channel_label("реплика игрока", "7", &aliases),
            "Канал 7 [неизв.]"
        );
        assert_eq!(
            channel_label("системное сообщение", "0", &aliases),
            "Система"
        );
    }

    #[test]
    fn csv_quotes_and_semicolons() {
        let row = split_row("20:00:00;1;0;7;Nick;\"a; b\";0x1");
        assert_eq!(row.len(), 7);
        assert_eq!(row[5], "a; b");
        assert_eq!(row[6], "0x1");
    }

    #[test]
    fn parse_report() {
        let text = "время;тип;канал;id;автор;текст;смещение\n\
                    20:00:00;1;0;7;Nick;привет;0x1\n\
                    20:00:01;8;0x38;8;Other;\"a; b\";0x2\n";
        let log = Log::parse(Path::new("x.csv"), text).unwrap();
        assert_eq!(log.messages.len(), 2);
        // Старый формат: третья колонка была набором смайлов, не каналом.
        assert_eq!(log.messages[1].channel, "");
        assert_eq!(log.messages[1].emotion, "0x38");
        assert!(log.channels().is_empty());
        assert_eq!(log.sets(), vec!["0", "0x38"]);
        // Канал в старом отчёте не сохранялся, поэтому ключ канала пустой.
        assert_eq!(log.count("1", "1|"), 1);
    }

    #[test]
    fn parse_new_report_with_channel_and_set() {
        let text = "время;тип;канал;набор;id;автор;текст;смещение\n\
                    20:00:00;реплика игрока;1;2;7;Nick;привет;0x1\n";
        let log = Log::parse(Path::new("x.csv"), text).unwrap();
        assert_eq!(log.messages.len(), 1);
        assert_eq!(log.messages[0].channel, "1");
        assert_eq!(log.messages[0].emotion, "2");
        assert_eq!(log.messages[0].author, "Nick");
        assert_eq!(log.messages[0].text, "привет");
        assert_eq!(log.messages[0].offset, "0x1");
        assert_eq!(log.channels().len(), 1);
    }

    #[test]
    fn real_chat_report_if_present() {
        let path = default_path();
        if !path.exists() {
            return;
        }
        let log = Log::load(&path).expect("готовый CSV чата должен читаться");
        assert!(!log.messages.is_empty());
        assert!(!log.channels().is_empty());
        assert!(log.kinds().iter().any(|k| k == "1"));
    }

    #[test]
    fn emote_and_markup() {
        let emotes = default_emotes();
        let faces = default_faces();
        assert_eq!(emotes.len(), 33);
        assert_eq!(
            display_text("привет [FaceCmd_02]", &emotes, &faces, false),
            "привет 👌 Кивнуть"
        );
        assert_eq!(display_text("\u{e000}<0><1>", &emotes, &faces, false), "");
        assert!(display_text("\u{e000}<0><1>", &emotes, &faces, true).contains("U+E000"));
        assert_eq!(
            display_text("<^ff0000[Item]>", &emotes, &faces, false),
            "Item"
        );
        assert!(marker_hint("Сесть рядом", &emotes).is_none());
        assert!(marker_hint("Сесть [FaceCmd_12]", &emotes).is_some());
    }

    #[test]
    fn display_parts_preserve_text_and_extract_face_marker() {
        let emotes = default_emotes();
        let faces = default_faces();
        assert_eq!(
            display_parts("до \u{e003}<0><2:32> после", &emotes, &faces, false),
            vec![
                ChatPart::Text("до ".into()),
                ChatPart::Face { set: 2, index: 32 },
                ChatPart::Text(" после".into()),
            ]
        );
        assert_eq!(
            display_parts("<0><2:32>", &emotes, &faces, true),
            vec![ChatPart::Text("<2:32 Бяка>".into())]
        );
    }

    #[test]
    fn readable_client_frame_markers_are_used_without_inventing_units() {
        let faces = default_faces();
        let known = find_face(0, 0, &faces).unwrap();
        assert_eq!(known.timing_markers, vec![66, 72, 78, 84]);
        let set3 = find_face(3, 0, &faces).unwrap();
        assert_eq!(set3.name, "Улыбаюсь");
        assert_eq!(
            set3.timing_markers,
            vec![8, 16, 24, 32, 40, 46, 52, 58, 64, 70, 76, 82, 88, 94]
        );
        assert_eq!(set3.timing_markers.len(), 14);
        let set5 = find_face(5, 0, &faces).unwrap();
        assert_eq!(set5.timing_markers, vec![35, 43, 51, 59]);
        let set9 = find_face(9, 0, &faces).unwrap();
        assert_eq!(set9.timing_markers, (10..=150).step_by(10).collect::<Vec<_>>());
        assert_eq!(animation_frame(known, 0.0), 0);
        // 80% of the normalized cycle is past marker 66 but before marker 72.
        assert_eq!(animation_frame(known, 0.48 * 0.80), 1);
        assert_eq!(animation_frame(known, 0.48), 0);
        // У набора 3 метки тоже настоящие: цикл 14 кадров по 120 мс.
        assert_eq!(animation_frame(set3, 0.0), 0);
        assert_eq!(animation_frame(set3, 0.24), 1);
        // Если меток нет, остаётся простой цикл 120 мс на кадр.
        let mut packed = set3.clone();
        packed.timing_markers.clear();
        assert!(packed.timing_markers.is_empty());
        assert_eq!(animation_frame(&packed, 0.0), 0);
        assert_eq!(animation_frame(&packed, 0.12), 1);
    }

    #[test]
    fn every_face_has_valid_timing_markers() {
        let faces = default_faces();
        assert_eq!(faces.len(), 533);
        for face in &faces {
            let frames = face.frames.parse::<usize>().unwrap();
            assert_eq!(
                face.timing_markers.len(),
                frames,
                "set {} index {}",
                face.set,
                face.index
            );
            assert!(face.timing_markers.windows(2).all(|pair| pair[0] < pair[1]));
            assert!(animation_frame(face, 0.0) >= face.frame.parse::<usize>().unwrap());
        }
    }

    #[test]
    fn chat_face_marker_is_resolved() {
        let emotes = default_emotes();
        let faces = default_faces();
        // Настоящий фрагмент из записи: PUA + <0> + <2:32>.
        let raw = "СТРАЖ ТАНК ДРУ \u{e003}<0><2:32>";
        assert_eq!(
            display_text(raw, &emotes, &faces, false),
            "СТРАЖ ТАНК ДРУ 🤢 Бяка"
        );
        let marked = display_text(raw, &emotes, &faces, true);
        assert!(marked.contains("<2:32 Бяка>"), "разметка: {}", marked);
        assert!(
            !marked.contains("U+E003"),
            "PUA съеден маркером: {}",
            marked
        );
    }

    #[test]
    fn unknown_face_and_foreign_pua() {
        let emotes = default_emotes();
        let faces = default_faces();
        assert_eq!(
            display_text("\u{e000}<0><9:99>", &emotes, &faces, false),
            "[смайл 9:99]"
        );
        // PUA вне диапазона editbox (E000..E3FF) — обычный текст.
        assert_eq!(
            display_text("x\u{f000}y", &emotes, &faces, false),
            "x\u{f000}y"
        );
        assert_eq!(
            display_text("x\u{f000}y", &emotes, &faces, true),
            "x\u{f000}y"
        );
    }

    #[test]
    fn face_hint_points_to_source() {
        let faces = default_faces();
        let hint = face_hint("...\u{e003}<0><2:32>", &faces).expect("подсказка должна быть");
        assert!(hint.contains("2:32"));
        assert!(hint.contains("Бяка"));
        assert!(hint.contains("Emotions2.txt"));
    }

    #[test]
    fn idicon_becomes_state_name() {
        let out = display_text("бой {IDICON:92}", &[], &[], false);
        assert!(out.contains("伤害转移"), "{}", out);
        let unknown = display_text("{IDICON:99999}", &[], &[], false);
        assert_eq!(unknown, "{IDICON:99999}");
    }

    #[test]
    fn embedded_face_table_matches_client_files() {
        let faces = default_faces();
        assert_eq!(faces.len(), 533, "ожидалось 533 смайла из Emotions0..11");
        let mut total_frames = 0u32;
        let mut by_set: BTreeMap<u32, Vec<&Face>> = BTreeMap::new();
        for f in &faces {
            assert!(
                !f.name.trim().is_empty(),
                "пустое имя у {}:{}",
                f.set,
                f.index
            );
            assert!(f.source.contains(&format!("Emotions{}.txt", f.set)));
            let count = f.frames.parse::<u32>().expect("число кадров — число");
            assert!(count > 0, "у смайла {}:{} есть кадры", f.set, f.index);
            total_frames += count;
            by_set.entry(f.set).or_default().push(f);
        }
        for (set, entries) in &mut by_set {
            entries.sort_by_key(|f| f.index);
            let mut next_frame = 0u32;
            for face in entries {
                let start = face.frame.parse::<u32>().expect("начальный кадр — число");
                let count = face.frames.parse::<u32>().expect("число кадров — число");
                assert_eq!(start, next_frame, "кадры набора {} идут подряд", set);
                next_frame += count;
            }
        }
        assert_eq!(total_frames, 3342, "общее число кадров из каталога");
        assert_eq!(find_face(0, 1, &faces).unwrap().frame, "4");
        assert_eq!(find_face(0, 1, &faces).unwrap().frames, "2");
        // Числа подтверждены на записи 2026-12-03_16-18-06.
        let byaka = find_face(2, 32, &faces).expect("2:32 должен быть в таблице");
        assert_eq!(byaka.name, "Бяка");
        let smile = find_face(4, 0, &faces).expect("4:0 должен быть в таблице");
        assert_eq!(smile.name, "Улыбаюсь");
        assert_eq!(
            find_face(9, 32, &faces),
            None,
            "в наборе 9 только 32 записи"
        );
    }
}
