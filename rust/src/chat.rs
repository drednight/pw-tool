// Просмотр чата из готового разбора боя.
//
// Источник — `PWtool\Разбор боя\чат_весь.csv` (UTF-16 декодирован, время
// восстановлено по MPPC-блокам). Числовые коды каналов сохраняются; имя
// показывается только с явной пометкой, если оно основано на наблюдениях.
//
// Смайлы: из `interfaces.pck` подтверждены 33 элемента панели `FaceCmd_01..33`
// с русскими названиями в локализации. Это icon ID интерфейса, а НЕ сетевой
// код; поэтому подстановка делается только для явных маркеров `FaceCmd_NN`
// или `[Название]`. Служебные PUA-коды и теги не выдаются за смайлы.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::workspace;

/// Заголовок отчёта чата. Порядок важен: он же используется при экспорте.
pub const HEADER: [&str; 7] = ["время", "тип", "канал", "id", "автор", "текст", "смещение"];

#[derive(Clone, Debug)]
pub struct Message {
    pub time: String,
    pub kind: String,
    pub channel: String,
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
        if head != expected {
            return Err(format!(
                "не тот заголовок CSV: ожидалось {}, получено {}",
                HEADER.join(";"),
                head.join(";")
            ));
        }
        let mut messages = Vec::new();
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let row = split_row(line);
            if row.len() < HEADER.len() {
                continue;
            }
            messages.push(Message {
                time: field(&row, 0),
                kind: field(&row, 1),
                channel: field(&row, 2),
                id: field(&row, 3),
                author: field(&row, 4),
                text: field(&row, 5),
                offset: field(&row, 6),
            });
        }
        Ok(Self {
            path: path.to_path_buf(),
            messages,
        })
    }

    /// Уникальные пары тип/канал в порядке появления — для комбобокса.
    pub fn channels(&self) -> Vec<(String, String)> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for m in &self.messages {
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
        aliases: &[Alias],
        show_markup: bool,
    ) -> Vec<Vec<String>> {
        indices
            .iter()
            .filter_map(|i| self.messages.get(*i))
            .map(|m| {
                vec![
                    m.time.clone(),
                    m.kind.clone(),
                    channel_label(&m.kind, &m.channel, aliases),
                    m.id.clone(),
                    m.author.clone(),
                    display_text(&m.text, emotes, show_markup),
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
    let presumed = "предположительно (по наблюдениям в записях)";
    let source = "чат_весь.csv (поле «канал»)";
    for (kind, id, label) in [
        ("реплика игрока", "0", "Мировой чат"),
        ("реплика игрока", "3", "Клан / гильдия"),
        ("короткая реплика", "0", "Мировой чат"),
        ("короткая реплика", "3", "Клан / гильдия"),
    ] {
        out.push(Alias {
            kind: kind.into(),
            id: id.into(),
            label: label.into(),
            status: presumed.into(),
            source: source.into(),
        });
    }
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

/// Убрать служебную разметку чата. Видимый текст внутри `<^цвет[...]>`
/// сохраняется; PUA-коды по умолчанию скрываются, а не объявляются смайлами.
fn strip_markup(s: &str, show: bool) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(start) = rest.find('<') {
        out.push_str(&rest[..start]);
        let Some(end) = rest[start..].find('>') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let tag = &rest[start + 1..start + end];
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
        rest = &rest[start + end + 1..];
    }
    out.push_str(rest);
    out
}

/// Текст для показа: смайлы подставляются по явным маркерам, разметка —
/// по переключателю. Незнакомые коды остаются видимыми как коды.
pub fn display_text(raw: &str, emotes: &[Emote], show_markup: bool) -> String {
    let mut out = strip_markup(raw, show_markup);
    if show_markup {
        let mut marked = String::new();
        for c in out.chars() {
            let n = c as u32;
            if (0xe000..=0xf8ff).contains(&n) {
                marked.push_str(&format!("<U+{:04X}>", n));
            } else {
                marked.push(c);
            }
        }
        out = marked;
    } else {
        out.retain(|c| {
            let n = c as u32;
            !(0xe000..=0xf8ff).contains(&n)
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
    out
}

/// Подсказка для первого найденного в тексте маркера смайла.
pub fn marker_hint(raw: &str, emotes: &[Emote]) -> Option<String> {
    emotes
        .iter()
        .find(|e| raw.contains(&e.marker) || raw.contains(&format!("[{}]", e.name)))
        .map(|e| format!("{} — {}\n{}: {}", e.name, e.status, e.marker, e.source))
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
    fn guessed_channels_are_marked_and_unknown_codes_stay_unknown() {
        let aliases = default_aliases();
        assert_eq!(
            channel_label("реплика игрока", "0", &aliases),
            "Мировой чат? (0)"
        );
        assert_eq!(
            channel_label("реплика игрока", "3", &aliases),
            "Клан / гильдия? (3)"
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
        assert_eq!(log.messages[1].channel, "0x38");
        assert_eq!(log.channels().len(), 2);
        assert_eq!(log.count("1", "1|0"), 1);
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
        assert_eq!(emotes.len(), 33);
        assert_eq!(
            display_text("привет [FaceCmd_02]", &emotes, false),
            "привет 👌 Кивнуть"
        );
        assert_eq!(display_text("\u{e000}<0><1>", &emotes, false), "");
        assert!(display_text("\u{e000}<0><1>", &emotes, true).contains("U+E000"));
        assert_eq!(display_text("<^ff0000[Item]>", &emotes, false), "Item");
        assert!(marker_hint("Сесть рядом", &emotes).is_none());
        assert!(marker_hint("Сесть [FaceCmd_12]", &emotes).is_some());
    }
}
