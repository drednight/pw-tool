// Общая база данных PWtool: накопительная, а не «перезапись разбором».
//
// Идея: каждая расшифровка приносит новые сведения — персонажей, гильдии,
// монстров, факты боя. Раньше эти сведения жили в разборе конкретной записи
// и терялись вместе с ней. Теперь всё собирается в одну базу рядом с
// записями, и база только растёт:
//
//   <корень>\PWtool\База\
//     pwtool.db         настоящая база: SQLite, со всеми значениями и их
//                       происхождением (см. base.rs)
//     персонажи.csv     выгрузка для внешних программ
//     гильдии.csv       выгрузка для внешних программ
//     монстры.csv       выгрузка для внешних программ
//     факты.csv         выгрузка для внешних программ
//     summary.txt       сводка: что собрано и откуда
//
// Настоящее хранилище — SQLite (`base.rs`). CSV-файлы остались выгрузкой:
// они удобны, чтобы посмотреть данные в блокноте или забрать в Excel, но
// хранить в них базу нельзя — они не хранит происхождение значений и не
// обновляются частично.
//
// Правила накопления:
//   * персонажи сливаются по `id` — ник и класс уточняются, но не затираются;
//   * ник не является ключом: в игре встречаются омофоны (кириллические
//     «Х» и латинские «X» выглядят одинаково), поэтому сливать по имени
//     нельзя;
//   * каждый факт хранит, из скольких записей он собран, — видно, что
//     подтверждено повторно, а что встретилось один раз;
//   * каждое значение помнит, из какой записи, пакета и смещения оно
//     получено: происхождение — то, ради чего база переехала в SQLite.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::actions::read_csv;
use crate::csv;
use crate::namespace::Namespace;
use crate::workspace;

/// Папка общей базы.
pub const DIR: &str = "База";
/// Файл персонажей.
pub const CHARACTERS: &str = "персонажи.csv";
/// Файл гильдий.
pub const GUILDS: &str = "гильдии.csv";
/// Файл фактов.
pub const FACTS: &str = "факты.csv";
/// Сводка по базе.
pub const SUMMARY: &str = "summary.txt";
/// Список записей, уже поглощённых в базу.
///
/// Нужен, чтобы повторный разбор одной и той же записи не удваивал урон:
/// факты суммируются, поэтому без этого списка база росла бы от каждого
/// повторного разбора. В SQLite эта же роль у таблицы `sessions`.
pub const ABSORBED: &str = "поглощённые.txt";

/// Папка базы внутри рабочего пространства.
pub fn dir() -> PathBuf {
    workspace::root().join(DIR)
}

/// Создать папку базы, если её нет.
pub fn ensure_dir() -> PathBuf {
    workspace::ensure_dir(&dir())
}

// ─────────────────────────────── персонажи ───────────────────────────────

/// Персонаж в общей базе.
#[derive(Clone, Debug, Default)]
pub struct Character {
    /// Игровой id — единственный надёжный ключ.
    pub id: u32,
    /// Никнейм.
    pub nickname: String,
    /// Класс.
    pub class: String,
    /// Название клана (гильдии), если удалось определить.
    pub clan: String,
    /// ID клана, если известен (из 4817 или по мастеру гильдии).
    pub guild_id: Option<u32>,
    /// Уровень.
    pub level: String,
    /// Должность в клане.
    pub post: String,
    /// Доблесть.
    pub merit: String,
    /// Сколько записей подтвердили этого персонажа.
    pub seen: usize,
    /// Прошлые ники через `; `, если в новых записях ник изменился.
    pub previous_nickname: String,
    /// Прошлые классы через `; `, если в новых записях класс изменился.
    pub previous_class: String,
}

impl Character {
    /// Запомнить прежнее значение в истории через `; ` без повторов.
    fn remember(history: &mut String, value: &str) {
        let value = value.trim();
        if value.is_empty() {
            return;
        }
        if history.split(';').any(|x| x.trim() == value) {
            return;
        }
        if !history.is_empty() {
            history.push_str("; ");
        }
        history.push_str(value);
    }

    /// Новое значение лучше старого, если оно не пустое.
    ///
    /// Если ник или класс меняется на другой, прежнее значение уходит в
    /// историю: `previous_nickname` / `previous_class`.
    fn take(&mut self, other: &Character) {
        if !other.nickname.is_empty() {
            if !self.nickname.is_empty() && self.nickname != other.nickname {
                Self::remember(&mut self.previous_nickname, &self.nickname);
            }
            self.nickname = other.nickname.clone();
        }
        if !other.class.is_empty() {
            if !self.class.is_empty() && self.class != other.class {
                Self::remember(&mut self.previous_class, &self.class);
            }
            self.class = other.class.clone();
        }
        if !other.clan.is_empty() {
            self.clan = other.clan.clone();
        }
        if other.guild_id.is_some() {
            self.guild_id = other.guild_id;
        }
        if !other.level.is_empty() {
            self.level = other.level.clone();
        }
        if !other.post.is_empty() {
            self.post = other.post.clone();
        }
        if !other.merit.is_empty() {
            self.merit = other.merit.clone();
        }
        // История, пришедшая из базы, тоже сохраняется.
        for value in other.previous_nickname.split(';') {
            Self::remember(&mut self.previous_nickname, value);
        }
        for value in other.previous_class.split(';') {
            Self::remember(&mut self.previous_class, value);
        }
    }
}

/// Всё дерево персонажей: id → запись.
#[derive(Clone, Debug, Default)]
pub struct Characters {
    pub by_id: BTreeMap<u32, Character>,
}

/// Доблесть персонажа по календарной неделе (Пн–Вс).
#[derive(Clone, Debug, Default)]
pub struct WeeklyMeritRow {
    /// День понедельника в формате дней от Unix-эпохи.
    pub week_start_day: i64,
    pub character_id: u32,
    pub nickname: String,
    /// Последнее наблюдение доблести за каждый день недели.
    pub daily: [Option<u64>; 7],
}

/// Сводка недельной доблести, рассчитанная из сохранённых наблюдений.
pub fn weekly_merit(store: &crate::base::Base) -> Result<Vec<WeeklyMeritRow>, String> {
    let characters = store.characters()?;
    let observations = store.merit_observations()?;
    Ok(weekly_merit_from_observations(&observations, &characters))
}

fn weekly_merit_from_observations(
    observations: &[crate::base::MeritObservation],
    characters: &BTreeMap<u32, Character>,
) -> Vec<WeeklyMeritRow> {
    let mut weeks = BTreeMap::<(i64, u32), WeeklyMeritRow>::new();
    for observation in observations {
        let Some(day) = crate::sessions::record_day(&observation.session) else {
            continue;
        };
        let Ok(value) = observation.value.trim().parse::<u64>() else {
            continue;
        };
        let weekday = (day + 3).rem_euclid(7) as usize;
        let week_start_day = day - weekday as i64;
        let character = characters.get(&observation.character_id);
        let row = weeks
            .entry((week_start_day, observation.character_id))
            .or_insert_with(|| WeeklyMeritRow {
                week_start_day,
                character_id: observation.character_id,
                nickname: character
                    .map(|c| c.nickname.clone())
                    .filter(|nickname| !nickname.is_empty())
                    .unwrap_or_else(|| format!("ID {}", observation.character_id)),
                daily: [None; 7],
            });
        row.daily[weekday] = Some(value);
    }
    weeks.into_values().collect()
}

/// Рейтинг единства гильдии по календарной неделе (Пн–Вс).
#[derive(Clone, Debug, Default)]
pub struct WeeklyGuildUnityRow {
    pub week_start_day: i64,
    pub guild_id: u32,
    pub guild_name: String,
    /// Последнее наблюдение рейтинга за каждый день недели.
    pub daily: [Option<u64>; 7],
}

/// Недельная история рейтинга единства из сохранённых наблюдений.
pub fn weekly_guild_unity(store: &crate::base::Base) -> Result<Vec<WeeklyGuildUnityRow>, String> {
    let guilds = store.guilds()?;
    let observations = store.guild_unity_observations()?;
    Ok(weekly_guild_unity_from_observations(&observations, &guilds))
}

/// Гильдия в сводке за месяц: значение каждой недели месяца.
#[derive(Clone, Debug, Default)]
pub struct MonthlyGuildUnityRow {
    pub guild_id: u32,
    pub guild_name: String,
    /// Значение последнего наблюдения каждой недели месяца.
    pub weekly: Vec<Option<u64>>,
}

impl MonthlyGuildUnityRow {
    /// Последнее известное значение месяца.
    pub fn last(&self) -> Option<u64> {
        self.weekly.iter().rev().find_map(|value| *value)
    }

    /// Первое известное значение месяца.
    pub fn first(&self) -> Option<u64> {
        self.weekly.iter().find_map(|value| *value)
    }

    /// Изменение от начала месяца к концу.
    pub fn change(&self) -> Option<i64> {
        match (self.first(), self.last()) {
            (Some(first), Some(last)) => Some(last as i64 - first as i64),
            _ => None,
        }
    }
}

/// Рейтинг единства гильдий за месяц: недели месяца и значения по гильдиям.
#[derive(Clone, Debug, Default)]
pub struct MonthlyGuildUnity {
    pub year: i64,
    pub month: u32,
    /// Недели месяца: понедельник каждой недели.
    pub weeks: Vec<i64>,
    /// Гильдии, у которых есть наблюдения в этом месяце.
    pub guilds: Vec<MonthlyGuildUnityRow>,
}

/// Понедельник недели, в которую попал день.
pub fn week_start_day(day: i64) -> i64 {
    day - (day + 3).rem_euclid(7)
}

/// Сколько дней в месяце.
pub fn days_in_month(year: i64, month: u32) -> i64 {
    let month = month.clamp(1, 12);
    crate::time::days_from_civil(year, month + 1, 1) - crate::time::days_from_civil(year, month, 1)
}

/// Рейтинг единства за месяц: недели месяца и значения по гильдиям.
pub fn monthly_guild_unity(
    store: &crate::base::Base,
    year: i64,
    month: u32,
) -> Result<MonthlyGuildUnity, String> {
    let weeks = weekly_guild_unity(store)?;
    Ok(monthly_guild_unity_from_weeks(&weeks, year, month))
}

/// Сводка месяца из недельных рядов.
///
/// Недели месяца — те, чей понедельник попал внутрь месяца: их четыре или
/// пять, и каждая соответствует одной колонке сводной таблицы.
fn monthly_guild_unity_from_weeks(
    weeks: &[WeeklyGuildUnityRow],
    year: i64,
    month: u32,
) -> MonthlyGuildUnity {
    let month = month.clamp(1, 12);
    let start = crate::time::days_from_civil(year, month, 1);
    let end = start + days_in_month(year, month) - 1;
    let mut week_starts: Vec<i64> = Vec::new();
    let add_week = |week: i64, week_starts: &mut Vec<i64>| {
        if !week_starts.contains(&week) {
            week_starts.push(week);
        }
    };
    // Недели месяца: те, чей понедельник попал внутрь месяца, и те, где в
    // этом месяце были наблюдения. Вторая часть нужна для записей, начавшихся
    // в прошлой неделе: их дни тоже относятся к этому месяцу.
    let weekday = (start + 3).rem_euclid(7);
    let mut monday = start + (7 - weekday).rem_euclid(7);
    while monday <= end {
        add_week(monday, &mut week_starts);
        monday += 7;
    }
    for row in weeks {
        for (day_index, value) in row.daily.iter().enumerate() {
            if value.is_none() {
                continue;
            }
            let day = row.week_start_day + day_index as i64;
            if day >= start && day <= end {
                add_week(row.week_start_day, &mut week_starts);
            }
        }
    }
    week_starts.sort_unstable();
    let mut guilds: BTreeMap<u32, MonthlyGuildUnityRow> = BTreeMap::new();
    for row in weeks {
        let Some(index) = week_starts
            .iter()
            .position(|start_of_week| *start_of_week == row.week_start_day)
        else {
            continue;
        };
        let value = row.daily.iter().rev().find_map(|value| *value);
        let entry = guilds
            .entry(row.guild_id)
            .or_insert_with(|| MonthlyGuildUnityRow {
                guild_id: row.guild_id,
                guild_name: row.guild_name.clone(),
                weekly: vec![None; week_starts.len()],
            });
        entry.weekly[index] = value;
    }
    MonthlyGuildUnity {
        year,
        month,
        weeks: week_starts,
        guilds: guilds.into_values().collect(),
    }
}

fn weekly_guild_unity_from_observations(
    observations: &[crate::base::GuildUnityObservation],
    guilds: &BTreeMap<u32, Guild>,
) -> Vec<WeeklyGuildUnityRow> {
    let mut weeks = BTreeMap::<(i64, u32), WeeklyGuildUnityRow>::new();
    for observation in observations {
        let Some(day) = crate::sessions::record_day(&observation.session) else {
            continue;
        };
        let Ok(value) = observation.value.trim().parse::<u64>() else {
            continue;
        };
        let weekday = (day + 3).rem_euclid(7) as usize;
        let week_start_day = day - weekday as i64;
        let guild = guilds.get(&observation.guild_id);
        let row = weeks
            .entry((week_start_day, observation.guild_id))
            .or_insert_with(|| WeeklyGuildUnityRow {
                week_start_day,
                guild_id: observation.guild_id,
                guild_name: guild
                    .map(|guild| guild.name.clone())
                    .filter(|name| !name.is_empty())
                    .unwrap_or_else(|| format!("ID {}", observation.guild_id)),
                daily: [None; 7],
            });
        row.daily[weekday] = Some(value);
    }
    weeks.into_values().collect()
}

impl Characters {
    /// Прочитать базу из файла.
    pub fn load(path: &Path) -> Self {
        let mut book = Characters::default();
        let Ok((header, rows)) = read_csv(path) else {
            return book;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
            return book;
        };
        let c_class = col("Класс");
        let c_clan = col("Клан");
        let c_level = col("Уровень");
        let c_post = col("Должность");
        let c_merit = col("Доблесть");
        let c_seen = col("Записей");
        for row in rows {
            let get = |i: Option<usize>| -> String {
                i.and_then(|i| row.get(i))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let Ok(id) = get(Some(c_id)).parse::<u32>() else {
                continue;
            };
            if id == 0 {
                continue;
            }
            let seen = get(c_seen).parse::<usize>().unwrap_or(0);
            book.by_id.insert(
                id,
                Character {
                    id,
                    nickname: get(Some(c_nick)),
                    class: get(c_class),
                    clan: get(c_clan),
                    guild_id: None,
                    level: get(c_level),
                    post: get(c_post),
                    merit: get(c_merit),
                    seen,
                    previous_nickname: String::new(),
                    previous_class: String::new(),
                },
            );
        }
        book
    }

    /// Записать базу в файл.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let header: Vec<String> = [
            "id",
            "Никнейм",
            "Класс",
            "Клан",
            "Уровень",
            "Должность",
            "Доблесть",
            "Записей",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let rows: Vec<Vec<String>> = self
            .by_id
            .values()
            .map(|c| {
                vec![
                    c.id.to_string(),
                    c.nickname.clone(),
                    c.class.clone(),
                    c.clan.clone(),
                    c.level.clone(),
                    c.post.clone(),
                    c.merit.clone(),
                    c.seen.to_string(),
                ]
            })
            .collect();
        csv::write(path, &header, &rows)
    }

    /// Добавить персонажа из разбора. Повторные записи уточняют данные и
    /// увеличивают счётчик «Записей», но не создают дублей.
    pub fn add(&mut self, c: &Character) -> bool {
        if c.id == 0 || c.nickname.is_empty() {
            return false;
        }
        match self.by_id.get_mut(&c.id) {
            Some(old) => {
                old.take(c);
                old.seen += 1;
                false
            }
            None => {
                let mut first = c.clone();
                first.seen = 1;
                self.by_id.insert(c.id, first);
                true
            }
        }
    }

    /// Сколько всего персонажей.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Пустая ли база.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}

// ──────────────────────────────── гильдии ────────────────────────────────

/// Гильдия в общей базе.
#[derive(Clone, Debug, Default)]
pub struct Guild {
    pub id: u32,
    pub name: String,
    pub members: String,
    /// Кадры иконки клана в атласе: `3_1613.dds (кадр 12078: строка 47, столбец 46)`.
    pub icon: String,
}

/// Дерево гильдий.
#[derive(Clone, Debug, Default)]
pub struct Guilds {
    pub by_id: BTreeMap<u32, Guild>,
}
impl Guilds {
    /// Прочитать базу из файла.
    pub fn load(path: &Path) -> Self {
        let mut book = Guilds::default();
        let Ok((header, rows)) = read_csv(path) else {
            return book;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(c_id), Some(c_name)) = (col("id"), col("Название")) else {
            return book;
        };
        let c_members = col("Участников");
        let c_icon = col("Иконка");
        for row in rows {
            let get = |i: Option<usize>| -> String {
                i.and_then(|i| row.get(i))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let Ok(id) = get(Some(c_id)).parse::<u32>() else {
                continue;
            };
            if id == 0 {
                continue;
            }
            book.by_id.insert(
                id,
                Guild {
                    id,
                    name: get(Some(c_name)),
                    members: get(c_members),
                    icon: get(c_icon),
                },
            );
        }
        book
    }

    /// Записать базу в файл.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let header: Vec<String> = ["id", "Название", "Участников", "Иконка"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let rows: Vec<Vec<String>> = self
            .by_id
            .values()
            .map(|g| {
                vec![
                    g.id.to_string(),
                    g.name.clone(),
                    g.members.clone(),
                    g.icon.clone(),
                ]
            })
            .collect();
        csv::write(path, &header, &rows)
    }

    /// Добавить гильдию из разбора.
    pub fn add(&mut self, g: &Guild) -> bool {
        if g.id == 0 || g.name.is_empty() {
            return false;
        }
        match self.by_id.get_mut(&g.id) {
            Some(old) => {
                if !g.members.is_empty() {
                    old.members = g.members.clone();
                }
                if !g.icon.is_empty() {
                    old.icon = g.icon.clone();
                }
                false
            }
            None => {
                let first = g.clone();
                self.by_id.insert(g.id, first);
                true
            }
        }
    }

    /// Сколько всего гильдий.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
}

// ───────────────────────────────── факты ─────────────────────────────────

/// Агрегируемый факт: вид, ключ, значение и единица измерения.
///
/// Факты — то, что не является справочником, но накапливается: сколько раз
/// встретился навык, сколько суммарно нанесено урона, сколько монстров
/// убито. Ключ факта задаёт, что именно считается, поэтому одинаковые
/// факты из разных записей складываются, а не дублируются.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fact {
    /// Вид факта: «урон», «убийство», «навык» и т.п.
    pub kind: String,
    /// Ключ внутри вида: id навыка, id монстра, id персонажа.
    pub key: String,
    /// Значение (сумма для числовых фактов).
    pub value: f64,
    /// Единица измерения: «урон», «штук», «секунды».
    pub unit: String,
    /// Сколько записей подтвердили факт.
    pub seen: usize,
}

impl Fact {
    /// Ключ для слияния: вид + ключ.
    pub fn id(&self) -> (String, String) {
        (self.kind.clone(), self.key.clone())
    }
}

/// Дерево фактов.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub by_id: BTreeMap<(String, String), Fact>,
}

impl Facts {
    /// Прочитать базу из файла.
    pub fn load(path: &Path) -> Self {
        let mut book = Facts::default();
        let Ok((header, rows)) = read_csv(path) else {
            return book;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(c_kind), Some(c_key), Some(c_value)) = (col("Вид"), col("Ключ"), col("Значение"))
        else {
            return book;
        };
        let c_unit = col("Единица");
        let c_seen = col("Записей");
        for row in rows {
            let get = |i: Option<usize>| -> String {
                i.and_then(|i| row.get(i))
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default()
            };
            let kind = get(Some(c_kind));
            let key = get(Some(c_key));
            if kind.is_empty() || key.is_empty() {
                continue;
            }
            let value = get(Some(c_value)).parse::<f64>().unwrap_or(0.0);
            book.by_id.insert(
                (kind.clone(), key.clone()),
                Fact {
                    kind,
                    key,
                    value,
                    unit: get(c_unit),
                    seen: get(c_seen).parse::<usize>().unwrap_or(0),
                },
            );
        }
        book
    }

    /// Записать базу в файл.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let header: Vec<String> = ["Вид", "Ключ", "Значение", "Единица", "Записей"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let rows: Vec<Vec<String>> = self
            .by_id
            .values()
            .map(|f| {
                vec![
                    f.kind.clone(),
                    f.key.clone(),
                    format!("{:.4}", f.value),
                    f.unit.clone(),
                    f.seen.to_string(),
                ]
            })
            .collect();
        csv::write(path, &header, &rows)
    }

    /// Добавить факт: значение суммируется, счётчик записей растёт.
    pub fn add(&mut self, f: &Fact) -> bool {
        if f.kind.is_empty() || f.key.is_empty() {
            return false;
        }
        match self.by_id.get_mut(&f.id()) {
            Some(old) => {
                old.value += f.value;
                if old.unit.is_empty() && !f.unit.is_empty() {
                    old.unit = f.unit.clone();
                }
                old.seen += 1;
                false
            }
            None => {
                let mut first = f.clone();
                first.seen = 1;
                self.by_id.insert(first.id(), first);
                true
            }
        }
    }

    /// Сколько всего фактов.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }
}

// ─────────────────────────────── всё вместе ───────────────────────────────

/// Общая база целиком.
#[derive(Clone, Debug, Default)]
pub struct Database {
    pub characters: Characters,
    pub guilds: Guilds,
    pub facts: Facts,
}

/// Что изменилось при слиянии.
#[derive(Clone, Copy, Debug, Default)]
pub struct Merge {
    /// Новых персонажей.
    pub new_characters: usize,
    /// Новых гильдий.
    pub new_guilds: usize,
    /// Новых фактов.
    pub new_facts: usize,
    /// Новых наблюдений (с происхождением).
    pub new_observations: usize,
    /// Персонажей всего.
    pub total_characters: usize,
    /// Гильдий всего.
    pub total_guilds: usize,
    /// Фактов всего.
    pub total_facts: usize,
    /// Наблюдений всего.
    pub total_observations: usize,
    /// Запись уже была поглощена ранее — ничего не изменилось.
    pub skipped: bool,
    /// Запись помечена «не вносить в общую базу» — пропущена намеренно.
    pub excluded: bool,
}

impl Merge {
    /// Короткая строка для журнала.
    pub fn summary(&self) -> String {
        if self.excluded {
            return format!(
                "база: запись помечена «не вносить» — пропущена ({} персонажей, {} гильдий, \
                 {} фактов, {} наблюдений)",
                self.total_characters, self.total_guilds, self.total_facts, self.total_observations
            );
        }
        if self.skipped {
            return format!(
                "база: запись уже учтена ({} персонажей, {} гильдий, {} фактов, {} наблюдений)",
                self.total_characters, self.total_guilds, self.total_facts, self.total_observations
            );
        }
        format!(
            "база: +{} персонажей ({} всего), +{} гильдий ({} всего), +{} фактов ({} всего), \
             +{} наблюдений ({} всего)",
            self.new_characters,
            self.total_characters,
            self.new_guilds,
            self.total_guilds,
            self.new_facts,
            self.total_facts,
            self.new_observations,
            self.total_observations
        )
    }
}

impl Database {
    /// Загрузить базу с диска.
    pub fn load() -> Self {
        let dir = ensure_dir();
        match crate::base::Base::open(&dir) {
            Ok(store) => {
                if let Err(e) = Self::sync_catalogs(&store) {
                    eprintln!("база: не удалось синхронизировать справочники: {}", e);
                }
            }
            Err(e) => eprintln!("база: не удалось открыть SQLite: {}", e),
        }
        Database::load_from(&dir)
    }

    /// Загрузить базу из указанной папки.
    ///
    /// Если SQLite недоступен в системе, читаем CSV-выгрузку — программа
    /// остаётся рабочей, просто без происхождения значений.
    pub fn load_from(dir: &Path) -> Self {
        match crate::base::Base::open(dir) {
            Ok(b) => {
                let characters = b.characters().unwrap_or_default();
                let guilds = b.guilds().unwrap_or_default();
                let facts = b.facts().unwrap_or_default();
                Database {
                    characters: Characters { by_id: characters },
                    guilds: Guilds { by_id: guilds },
                    facts: Facts { by_id: facts },
                }
            }
            Err(_) => Database {
                characters: Characters::load(&dir.join(CHARACTERS)),
                guilds: Guilds::load(&dir.join(GUILDS)),
                facts: Facts::load(&dir.join(FACTS)),
            },
        }
    }

    /// Сохранить базу в указанную папку.
    ///
    /// Пишем и в SQLite (настоящее хранилище), и в CSV (выгрузка).
    pub fn save_to(&self, dir: &Path) -> Result<(), String> {
        let _ = fs::create_dir_all(dir);
        match crate::base::Base::open(dir) {
            Ok(b) => {
                b.save_characters(&self.characters.by_id)?;
                b.save_guilds(&self.guilds.by_id)?;
                b.save_facts(&self.facts.by_id)?;
            }
            Err(e) => {
                // SQLite недоступен — не теряем данные, пишем хотя бы CSV.
                eprintln!("база: SQLite недоступен ({}), запись только в CSV", e);
            }
        }
        self.characters.save(&dir.join(CHARACTERS))?;
        self.guilds.save(&dir.join(GUILDS))?;
        self.facts.save(&dir.join(FACTS))?;
        fs::write(dir.join(SUMMARY), self.summary_text()).map_err(|e| e.to_string())
    }

    /// Импортировать локальные каталоги в SQLite, если их там ещё нет.
    ///
    /// Имена навыков читаются из `PWtool\skills\skills.db` (если он доступен),
    /// иначе из CSV-выгрузок. Монстры загружаются из `PWtool\Таблицы\monsters.csv`.
    pub fn sync_catalogs(store: &crate::base::Base) -> Result<(), String> {
        let (skills, skill_strings, skill_names, monsters) = store.catalog_counts()?;
        if monsters == 0 {
            let book = crate::monsters::Book::load_csv();
            if !book.by_id.is_empty() {
                store.replace_monsters(&book.by_id)?;
            }
        }
        if skills == 0 && skill_strings == 0 && skill_names == 0 {
            let source = workspace::root().join("skills").join("skills.db");
            if source.is_file() {
                store.import_skill_database(&source)?;
                let forum_rows: Vec<crate::base::SkillNameRow> =
                    crate::skill_names::Book::catalog_rows()
                        .into_iter()
                        .filter(|row| row.priority == 1)
                        .collect();
                store.add_skill_names(&forum_rows)?;
            } else {
                let rows = crate::skill_names::Book::catalog_rows();
                if !rows.is_empty() {
                    store.replace_skill_names(&rows)?;
                }
            }
        }
        Ok(())
    }

    /// Текст сводки по базе.
    pub fn summary_text(&self) -> String {
        let mut s = String::new();
        s.push_str("PWtool — общая база\n====================\n\n");
        s.push_str(&format!(
            "персонажей: {}\nгильдий: {}\nфактов: {}\n\n",
            self.characters.len(),
            self.guilds.len(),
            self.facts.len()
        ));
        s.push_str("Персонажи\n---------\n");
        for c in self.characters.by_id.values().take(20) {
            s.push_str(&format!(
                "{}  {}  {}{}\n",
                c.id,
                c.nickname,
                c.class,
                if c.clan.is_empty() {
                    String::new()
                } else {
                    format!("  [{}]", c.clan)
                }
            ));
        }
        if self.characters.len() > 20 {
            s.push_str(&format!("... и ещё {}\n", self.characters.len() - 20));
        }
        s.push_str("\nГильдии\n-------\n");
        for g in self.guilds.by_id.values().take(20) {
            s.push_str(&format!("{}  {}  участников {}\n", g.id, g.name, g.members));
        }
        if self.guilds.len() > 20 {
            s.push_str(&format!("... и ещё {}\n", self.guilds.len() - 20));
        }
        s.push_str("\nФакты\n-----\n");
        for f in self.facts.by_id.values().take(20) {
            s.push_str(&format!(
                "{} {} = {} {} (записей: {})\n",
                f.kind, f.key, f.value, f.unit, f.seen
            ));
        }
        if self.facts.len() > 20 {
            s.push_str(&format!("... и ещё {}\n", self.facts.len() - 20));
        }
        s
    }
}

/// Взять персонажей из таблицы `clan.csv` записи.
///
/// Колонки таблицы: id, Никнейм, Титул, Уровень, Класс, Должность, Доблесть.
pub fn characters_from_clan(path: &Path, clan: &str, guild_id: Option<u32>) -> Vec<Character> {
    let mut out = Vec::new();
    let Ok((header, rows)) = read_csv(path) else {
        return out;
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
        return out;
    };
    let c_class = col("Класс");
    let c_clan = col("Клан");
    let c_level = col("Уровень");
    let c_post = col("Должность");
    let c_merit = col("Доблесть");
    for row in rows {
        let get = |i: Option<usize>| -> String {
            i.and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let Ok(id) = get(Some(c_id)).parse::<u32>() else {
            continue;
        };
        let nickname = get(Some(c_nick));
        if id == 0 || nickname.is_empty() {
            continue;
        }
        out.push(Character {
            id,
            nickname,
            class: get(c_class),
            clan: if get(c_clan).is_empty() {
                clan.to_string()
            } else {
                get(c_clan)
            },
            guild_id,
            level: get(c_level),
            post: get(c_post),
            merit: get(c_merit),
            seen: 0,
            previous_nickname: String::new(),
            previous_class: String::new(),
        });
    }
    out
}

/// Взять связку «персонаж → клан» из таблицы `role_faction.csv` (пакет 4817).
///
/// Здесь есть и ID клана, и класс, и должность — это самый полный источник
/// сведений о встреченном персонаже.
pub fn role_faction_data(path: &Path, excluded: &BTreeSet<u32>) -> Vec<Character> {
    let mut out = Vec::new();
    let Ok((header, rows)) = read_csv(path) else {
        return out;
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick), Some(c_clan)) = (col("id"), col("Никнейм"), col("Клан"))
    else {
        return out;
    };
    let c_class = col("Класс");
    let c_post = col("Должность");
    for row in rows {
        let get = |i: Option<usize>| -> String {
            i.and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let Ok(id) = get(Some(c_id)).parse::<u32>() else {
            continue;
        };
        let nickname = get(Some(c_nick));
        if id == 0 || nickname.is_empty() || excluded.contains(&id) {
            continue;
        }
        let guild_id = get(Some(c_clan))
            .parse::<u32>()
            .ok()
            .filter(|id| *id > 0);
        out.push(Character {
            id,
            nickname,
            class: get(c_class),
            clan: String::new(),
            guild_id,
            level: String::new(),
            post: get(c_post),
            merit: String::new(),
            seen: 0,
            previous_nickname: String::new(),
            previous_class: String::new(),
        });
    }
    out
}

/// Взять гильдии из таблицы `guilds.csv` записи.
///
/// Колонки: ID, Название, Участников (в старых таблицах ещё и Поле2).
pub fn guilds_from_table(path: &Path) -> Vec<Guild> {
    let mut out = Vec::new();
    let Ok((header, rows)) = read_csv(path) else {
        return out;
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_name)) = (col("ID"), col("Название")) else {
        return out;
    };
    let c_members = col("Участников");
    for row in rows {
        let get = |i: Option<usize>| -> String {
            i.and_then(|i| row.get(i))
                .map(|s| s.trim().to_string())
                .unwrap_or_default()
        };
        let Ok(id) = get(Some(c_id)).parse::<u32>() else {
            continue;
        };
        let name = get(Some(c_name));
        if id == 0 || name.is_empty() {
            continue;
        }
        out.push(Guild {
            id,
            name,
            members: get(c_members),
            icon: String::new(),
        });
    }
    out
}

/// События гильдии из `guild_events.csv`.
fn guild_events_from_csv(path: &Path) -> Vec<crate::base::GuildEventRow> {
    let Ok((header, rows)) = read_csv(path) else {
        return Vec::new();
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_char), Some(c_guild)) = (col("Персонаж"), col("Гильдия")) else {
        return Vec::new();
    };
    let c_second = col("Второй");
    let c_event = col("Событие");
    let c_kind = col("Тип");
    let c_nick = col("Никнейм");
    let num = |row: &Vec<String>, i: Option<usize>| {
        i.and_then(|i| row.get(i))
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(0)
    };
    rows.iter()
        .filter_map(|row| {
            let character_id = num(row, Some(c_char));
            if character_id == 0 {
                return None;
            }
            Some(crate::base::GuildEventRow {
                session: String::new(),
                character_id,
                second_id: num(row, c_second),
                guild_id: num(row, Some(c_guild)),
                event: num(row, c_event),
                kind: num(row, c_kind),
                nickname: c_nick
                    .and_then(|i| row.get(i))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// Дипломатия/атрибуты гильдий из `diplomacy.csv`.
fn diplomacy_from_csv(path: &Path) -> Vec<crate::base::DiplomacyRow> {
    let Ok((header, rows)) = read_csv(path) else {
        return Vec::new();
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_number), Some(c_kind), Some(c_value)) =
        (col("номер"), col("вид"), col("значение"))
    else {
        return Vec::new();
    };
    let c_name = col("гильдия");
    rows.iter()
        .map(|row| {
            let num = |i: usize| {
                row.get(i)
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(0)
            };
            crate::base::DiplomacyRow {
                session: String::new(),
                number: num(c_number),
                kind: num(c_kind),
                value: num(c_value),
                guild_name: c_name
                    .and_then(|i| row.get(i))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// Собрать факты боя из готового разбора.
pub fn facts_from_damage(a: &crate::damage::Analysis) -> Vec<Fact> {
    let mut out = Vec::new();
    for s in &a.skills {
        out.push(Fact {
            kind: "урон_навыка".into(),
            key: s.skill.to_string(),
            value: s.total as f64,
            unit: "урон".into(),
            seen: 0,
        });
    }
    for t in &a.targets {
        out.push(Fact {
            kind: "урон_по_цели".into(),
            key: t.target.to_string(),
            value: t.total as f64,
            unit: "урон".into(),
            seen: 0,
        });
    }
    for h in &a.hits {
        out.push(Fact {
            kind: "ударов".into(),
            key: h.skill.to_string(),
            value: 1.0,
            unit: "ударов".into(),
            seen: 0,
        });
    }
    out
}

/// Ключ записи: хеш расшифрованных потоков.
///
/// Ключ строится по содержимому, а не по пути, поэтому одна и та же запись
/// даёт один ключ независимо от того, разбирали её в папке сессии или в
/// отдельной папке результата. Если потоков нет (запись не расшифровалась),
/// берём исходный трафик; если и его нет — запись без ключа, и она будет
/// поглощена как обычно.
fn record_key(dir: &Path) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut any = false;
    let mut feed = |data: &[u8]| {
        for b in data {
            h ^= *b as u64;
            h = h.wrapping_mul(0x1000_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x1000_0000_01b3);
    };
    // Потоки читаем кусками: они бывают десятки мегабайт.
    let mut buf = vec![0u8; 64 * 1024];
    for name in ["s2c.bin", "c2s.bin"] {
        let p = dir.join(name);
        let Ok(mut f) = fs::File::open(&p) else {
            continue;
        };
        use std::io::Read;
        loop {
            let n = f.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            feed(&buf[..n]);
        }
        any = true;
    }
    if !any {
        let p = dir.join(crate::sessions::RAW_PCAP);
        let Ok(data) = fs::read(&p) else {
            // Записи без потоков и без pcap опознаются по пути — так же,
            // как это делает таблица `sessions` в SQLite.
            return format!("path:{}", dir.to_string_lossy());
        };
        feed(&data);
    }
    format!("{:016x}", h)
}

/// Прочитать список уже поглощённых записей.
///
/// Старый способ — файл `поглощённые.txt`. Он остаётся совместимым с
/// прежними базами, но настоящим источником правды теперь служит таблица
/// `sessions` в SQLite.
fn load_absorbed(base: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(base.join(ABSORBED)) else {
        return Vec::new();
    };
    text.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

/// Сохранить список уже поглощённых записей.
fn save_absorbed(base: &Path, keys: &[String]) -> Result<(), String> {
    let mut text = String::new();
    for k in keys {
        text.push_str(k);
        text.push('\n');
    }
    fs::write(base.join(ABSORBED), text).map_err(|e| e.to_string())
}

/// Происхождение значений одной таблицы: где в потоке лежит каждое поле.
///
/// Читается из файла `.provenance`, который кладёт рядом с CSV разбор
/// таблиц (`tables::write_provenance`). Если файла нет — значит, запись
/// разобрана старой версией программы, и происхождение неизвестно.
struct Provenance {
    /// Смещения и длины по строкам и колонкам.
    cells: Vec<Vec<(i64, i64, i64, i64)>>,
}

impl Provenance {
    /// Прочитать файл происхождения.
    fn load(path: &Path) -> Option<Provenance> {
        let text = fs::read_to_string(path).ok()?;
        let mut rows: Vec<Vec<(i64, i64, i64, i64)>> = Vec::new();
        for line in text.lines() {
            // Строки «поля=…», «поток=…», «строк=…» — служебные.
            if line.is_empty()
                || line.starts_with("поля=")
                || line.starts_with("поток=")
                || line.starts_with("строк=")
            {
                continue;
            }
            let mut cells = Vec::new();
            for part in line.split(';') {
                let mut it = part.split(':');
                let off = it.next().and_then(|x| x.parse().ok()).unwrap_or(-1);
                let len = it.next().and_then(|x| x.parse().ok()).unwrap_or(-1);
                let pid = it.next().and_then(|x| x.parse().ok()).unwrap_or(-1);
                let poff = it.next().and_then(|x| x.parse().ok()).unwrap_or(-1);
                cells.push((off, len, pid, poff));
            }
            rows.push(cells);
        }
        if rows.is_empty() {
            None
        } else {
            Some(Provenance { cells: rows })
        }
    }

    /// Данные о происхождении ячейки: (смещение, длина, пакет, смещение пакета).
    fn at(&self, row: usize, col: usize) -> Option<(i64, i64, i64, i64)> {
        self.cells.get(row)?.get(col).copied()
    }
}

/// Наблюдения из таблицы `clan.csv` — персонажи с происхождением.
fn clan_observations(
    path: &Path,
    prov: Option<&Provenance>,
    stream: &str,
    excluded: &BTreeSet<u32>,
) -> Vec<crate::base::Observation> {
    let Ok((header, rows)) = read_csv(path) else {
        return Vec::new();
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
        return Vec::new();
    };
    // Поля персонажа, которые кладём в базу: имя и всё, что о нём известно.
    let tracked: [(&str, Option<usize>); 8] = [
        ("id", Some(c_id)),
        ("Никнейм", Some(c_nick)),
        ("Титул", col("Титул")),
        ("Уровень", col("Уровень")),
        ("Класс", col("Класс")),
        ("Должность", col("Должность")),
        ("Доблесть", col("Доблесть")),
        ("Клан", col("Клан")),
    ];
    let mut observations = table_observations(
        &rows,
        prov,
        stream,
        "tables.clan",
        "character",
        c_id,
        &tracked,
    );
    observations.retain(|observation| {
        observation
            .entity_key
            .parse::<u32>()
            .map(|id| !excluded.contains(&id))
            .unwrap_or(false)
    });
    observations
}

/// Класс персонажа из таблицы `classes.csv` (пакет 108).
///
/// Возвращает наблюдения «Класс»/«Никнейм» с происхождением и карточки
/// персонажей: новый ID из пакета сразу появляется в базе.
fn class_data(
    path: &Path,
    prov: Option<&Provenance>,
    stream: &str,
    excluded: &BTreeSet<u32>,
) -> (Vec<crate::base::Observation>, Vec<Character>) {
    let Ok((header, rows)) = read_csv(path) else {
        return (Vec::new(), Vec::new());
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick), Some(c_class)) = (col("id"), col("Никнейм"), col("Класс"))
    else {
        return (Vec::new(), Vec::new());
    };
    let tracked: [(&str, Option<usize>); 3] = [
        ("id", Some(c_id)),
        ("Никнейм", Some(c_nick)),
        ("Класс", Some(c_class)),
    ];
    let mut observations = table_observations(
        &rows,
        prov,
        stream,
        "tables.classes",
        "character",
        c_id,
        &tracked,
    );
    observations.retain(|observation| {
        observation
            .entity_key
            .parse::<u32>()
            .map(|id| !excluded.contains(&id))
            .unwrap_or(false)
    });
    let characters = rows
        .iter()
        .filter_map(|row| {
            let id = row.get(c_id)?.trim().parse::<u32>().ok()?;
            if id == 0 || excluded.contains(&id) {
                return None;
            }
            Some(Character {
                id,
                nickname: row
                    .get(c_nick)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                class: row
                    .get(c_class)
                    .map(|s| s.trim().to_string())
                    .unwrap_or_default(),
                ..Character::default()
            })
        })
        .collect();
    (observations, characters)
}

fn character_name_index(
    characters: &Characters,
    history: &BTreeMap<u32, Vec<String>>,
    excluded: &BTreeSet<u32>,
) -> BTreeMap<String, BTreeSet<u32>> {    let mut names: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
    for (id, character) in &characters.by_id {
        if excluded.contains(id) {
            continue;
        }
        if !character.nickname.is_empty() {
            names
                .entry(character.nickname.clone())
                .or_default()
                .insert(*id);
        }
    }
    for (id, nicknames) in history {
        if excluded.contains(id) {
            continue;
        }
        for nickname in nicknames {
            if !nickname.is_empty() {
                names.entry(nickname.clone()).or_default().insert(*id);
            }
        }
    }
    names
}

/// Как найден персонаж, с которым связана сущность из таблицы.
///
/// `Id` — совпал игровой ID с составом записи; `Nickname` — совпал ник
/// (ID в таблице сущностей составу не соответствует); `Conflict` — признаки
/// противоречат друг другу, связь не создана.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchKind {
    Id,
    Nickname,
    Conflict,
}

impl MatchKind {
    /// Название признака для базы и интерфейса.
    pub fn as_str(self) -> &'static str {
        match self {
            MatchKind::Id => "id",
            MatchKind::Nickname => "nickname",
            MatchKind::Conflict => "conflict",
        }
    }
}

/// Результат сопоставления сущности из таблицы с персонажем базы.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Персонаж найден: `renamed` — ник в таблице сущностей отличается от
    /// ника в составе записи (переименование).
    Linked {
        character_id: u32,
        kind: MatchKind,
        renamed: bool,
    },
    /// Признаки противоречат друг другу: ID указывает на одного персонажа,
    /// а ник — на другого. Связь не создаётся.
    Conflict,
    /// Подходящих признаков нет.
    Unlinked,
}

/// Связь сущности из таблицы с персонажем базы.
#[derive(Clone, Debug)]
pub struct EntityLink {
    /// ID сущности в пакете (`id` в `entities.csv`), если он разобран.
    pub entity_id: Option<u32>,
    /// Никнейм из таблицы сущностей.
    pub nickname: String,
    /// ID персонажа, с которым связана сущность; 0 — связи нет.
    pub character_id: u32,
    /// Как найден персонаж.
    pub kind: MatchKind,
}

/// Персонаж состава записи: ники этой записи и класс.
///
/// Класс из состава — независимый признак: при переименовании ник
/// меняется, а класс остаётся прежним. Поэтому по нему можно отличить
/// переименование от переиспользования ID: у нового персонажа класс
/// обычно другой.
#[derive(Clone, Debug, Default)]
pub struct RosterEntry {
    /// Ники, которые были у персонажа в этой записи.
    pub nicknames: BTreeSet<String>,
    /// Класс из состава записи.
    pub class: String,
}

impl RosterEntry {
    /// Известен ли персонажу этот ник: из состава записи или из справочника.
    fn knows(&self, nickname: &str, catalog: &CharacterCatalog, id: u32) -> bool {
        if self.nicknames.contains(nickname) {
            return true;
        }
        catalog
            .by_id
            .get(&id)
            .map(|entry| entry.nickname.trim() == nickname)
            .unwrap_or(false)
    }

    /// Занят ли этот ID в справочнике другим персонажем.
    ///
    /// Ник в справочнике отличается от ников состава И класс отличается —
    /// значит, ID переиспользован, и доверять ему как признаку персонажа
    /// нельзя. Один лишь другой ник — это переименование, а один лишь
    /// другой класс — смена класса тем же персонажем.
    fn id_reused(&self, catalog: &CharacterCatalog, id: u32) -> bool {
        let Some(entry) = catalog.by_id.get(&id) else {
            return false;
        };
        let (own_class, other_class) = (self.class.trim(), entry.class.trim());
        if own_class.is_empty() || other_class.is_empty() || own_class == other_class {
            return false;
        }
        let other_nick = entry.nickname.trim();
        if other_nick.is_empty() {
            return false;
        }
        !self.nicknames.iter().any(|nick| nick.trim() == other_nick)
    }
}

/// Запись глобального справочника персонажей.
#[derive(Clone, Debug, Default)]
pub struct CatalogEntry {
    /// Никнейм.
    pub nickname: String,
    /// Класс.
    pub class: String,
}

/// Глобальный справочник персонажей: ID → ник и класс.
///
/// Это независимый взгляд на те же ID: справочник собран из всех записей
/// проекта, а состав — из одной записи. Расхождение между ними и позволяет
/// различать случаи, когда ID говорит о персонаже больше, чем ник.
#[derive(Clone, Debug, Default)]
pub struct CharacterCatalog {
    /// ID персонажа → ник и класс.
    pub by_id: BTreeMap<u32, CatalogEntry>,
}

impl CharacterCatalog {
    /// Собрать справочник из книги персонажей (`characters.csv`).
    pub fn from_book(book: &crate::characters::Book) -> CharacterCatalog {
        let mut catalog = CharacterCatalog::default();
        for (id, character) in &book.by_id {
            catalog.by_id.insert(
                *id,
                CatalogEntry {
                    nickname: character.nickname.clone(),
                    class: character.class.clone(),
                },
            );
        }
        catalog
    }

    /// Указывает ли ID на другого персонажа, чем ник.
    ///
    /// Разные ID и разные ники ещё ничего не доказывают: персонаж мог
    /// переименоваться. Но если вместе с ником различается и класс, то ID
    /// занимает уже другой персонаж — признаки спорят.
    pub fn contradicts(&self, id: Option<u32>, nickname: &str, roster_class: &str) -> bool {
        let Some(id) = id else {
            return false;
        };
        let Some(entry) = self.by_id.get(&id) else {
            return false;
        };
        let (other_nick, other_class) = (entry.nickname.trim(), entry.class.trim());
        if other_nick.is_empty() || other_nick == nickname.trim() {
            return false;
        }
        let roster_class = roster_class.trim();
        if roster_class.is_empty() || other_class.is_empty() {
            return false;
        }
        roster_class != other_class
    }
}

/// Сведения о сущности, которые видны в таблице записи.
#[derive(Clone, Debug, Default)]
pub struct EntityEvidence {
    /// Пространство ID: персонаж, монстр или неизвестно.
    pub namespace: Namespace,
    /// Числовой ID из пакета.
    pub id: Option<u32>,
    /// Ник из пакета.
    pub nickname: String,
}

/// Состав клана одной записи: кто был в клане и под каким ником.
///
/// Это источник истины для сопоставления сущностей с персонажами: игровой
/// ID из состава — главный признак, ник — подтверждение и запасной признак.
/// Состав у каждой записи свой: между записями клан меняется, а ники
/// переименовываются, поэтому состав соседней записи нельзя выдавать за
/// состав текущей.
#[derive(Clone, Debug, Default)]
pub struct SessionRoster {
    /// ID персонажа → ники этой записи и класс.
    pub by_id: BTreeMap<u32, RosterEntry>,
    /// Ник → ID персонажей, которым он принадлежал в этой записи.
    pub by_nick: BTreeMap<String, BTreeSet<u32>>,
}

impl SessionRoster {
    /// Прочитать состав из таблицы `clan.csv` записи.
    ///
    /// Строка без ника тоже попадает в состав: ID — главный признак, и по
    /// нему персонажа опознать можно даже тогда, когда ник не разобрался.
    pub fn from_clan(path: &Path) -> SessionRoster {
        let mut roster = SessionRoster::default();
        let Ok((header, rows)) = read_csv(path) else {
            return roster;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
            return roster;
        };
        let c_class = col("Класс");
        for row in rows {
            let get = |i: usize| row.get(i).map(|s| s.trim().to_string()).unwrap_or_default();
            let Ok(id) = get(c_id).parse::<u32>() else {
                continue;
            };
            if id == 0 {
                continue;
            }
            let nickname = get(c_nick);
            let class = c_class.map(|i| get(i)).unwrap_or_default();
            let entry = roster.by_id.entry(id).or_default();
            entry.nicknames.insert(nickname.clone());
            if !class.is_empty() {
                entry.class = class;
            }
            if !nickname.is_empty() {
                roster.by_nick.entry(nickname).or_default().insert(id);
            }
        }
        roster
    }

    /// Состав списком «ID — ник» — так он сохраняется в базу.
    pub fn entries(&self) -> Vec<(u32, String)> {
        let mut out = Vec::new();
        for (id, entry) in &self.by_id {
            for nickname in &entry.nicknames {
                out.push((*id, nickname.clone()));
            }
        }
        out
    }

    /// Сопоставить сущность из таблицы с персонажем состава записи.
    ///
    /// Порядок признаков такой: сперва пространство — монстр не бывает
    /// персонажем, даже если его ID совпал с чужим; потом игровой ID; потом
    /// ник. Ник засчитывается запасным признаком только тогда, когда он
    /// однозначен; если признаки указывают на разных персонажей, связь не
    /// создаётся вовсе.
    ///
    /// `catalog` — глобальный справочник персонажей: он нужен, чтобы
    /// отличить переименование (класс тот же) от переиспользования ID
    /// (класс другой). Без справочника resolver работает как раньше.
    pub fn resolve(&self, entity: &EntityEvidence, catalog: &CharacterCatalog) -> Resolution {
        // Пространство важнее любого числа: ID монстра и ID персонажа
        // могут совпадать, и связь по такому ID была бы ложной.
        if entity.namespace == Namespace::Monster {
            return Resolution::Unlinked;
        }
        let nickname = entity.nickname.trim();
        let nick_ids = if nickname.is_empty() {
            None
        } else {
            self.by_nick.get(nickname)
        };
        if let Some(id) = entity.id {
            if let Some(entry) = self.by_id.get(&id) {
                if nickname.is_empty() || entry.knows(nickname, catalog, id) {
                    return Resolution::Linked {
                        character_id: id,
                        kind: MatchKind::Id,
                        renamed: false,
                    };
                }
                // Ник из таблицы сущностей не совпал с составом. Если он при
                // этом указывает на другого персонажа — признаки спорят, и
                // связь создавать нельзя. Если ник никому не принадлежит —
                // это переименование, и ID остаётся главным признаком.
                let points_to_other = nick_ids
                    .map(|ids| ids.len() == 1 && !ids.contains(&id))
                    .unwrap_or(false);
                if points_to_other {
                    return Resolution::Conflict;
                }
                // Ник никому не принадлежит, но в справочнике этот ID занят
                // другим персонажем — значит, ID переиспользован, и признак
                // не годится.
                if entry.id_reused(catalog, id) {
                    return Resolution::Conflict;
                }
                return Resolution::Linked {
                    character_id: id,
                    kind: MatchKind::Id,
                    renamed: true,
                };
            }
        }
        if let Some(ids) = nick_ids {
            if ids.len() == 1 {
                let id = ids.iter().next().copied().unwrap_or_default();
                // Если ID указывает на другого персонажа, чем ник, —
                // признаки спорят, и связь не создаём.
                let class = self
                    .by_id
                    .get(&id)
                    .map(|entry| entry.class.as_str())
                    .unwrap_or("");
                if catalog.contradicts(entity.id, nickname, class) {
                    return Resolution::Conflict;
                }
                return Resolution::Linked {
                    character_id: id,
                    kind: MatchKind::Nickname,
                    renamed: false,
                };
            }
        }
        Resolution::Unlinked
    }
}

fn entity_observations(
    path: &Path,
    prov: Option<&Provenance>,
    roster: &SessionRoster,
    catalog: &CharacterCatalog,
    excluded: &BTreeSet<u32>,
) -> (Vec<crate::base::Observation>, Vec<EntityLink>) {
    let Ok((header, rows)) = read_csv(path) else {
        return (Vec::new(), Vec::new());
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_name)) = (col("id"), col("Никнейм")) else {
        return (Vec::new(), Vec::new());
    };
    let tracked = [
        ("Никнейм", Some(c_name)),
        ("ID сущности в пакете", Some(c_id)),
        ("Пакет", col("Пакет")),
        ("Время", col("Время")),
        ("Цель", col("Цель")),
    ];
    let prov = match prov {
        Some(p) if p.cells.len() == rows.len() => Some(p),
        _ => None,
    };
    let mut out = Vec::new();
    let mut links = Vec::new();
    for (row_index, row) in rows.iter().enumerate() {
        let value = |column: Option<usize>| -> &str {
            column
                .and_then(|i| row.get(i))
                .map(|s| s.trim())
                .unwrap_or("")
        };
        let nickname = value(Some(c_name));
        let entity_id = value(Some(c_id)).parse::<u32>().ok().filter(|id| *id != 0);
        // Игровой ID — главный признак, ник — подтверждение и запасной.
        //
        // Вида в таблице записи нет: пакеты 92 и 108 перечисляют игроков,
        // поэтому пространство определяется ником — у монстра его не бывает.
        let evidence = EntityEvidence {
            namespace: Namespace::from_nickname(nickname),
            id: entity_id,
            nickname: nickname.to_string(),
        };
        let resolution = roster.resolve(&evidence, catalog);
        let (entity, entity_key, character_id) = match resolution {
            Resolution::Linked {
                character_id,
                kind,
                renamed: _,
            } => {
                if excluded.contains(&character_id) {
                    // Исключённый персонаж в базу не попадает.
                    ("character_candidate", nickname.to_string(), None)
                } else {
                    links.push(EntityLink {
                        entity_id,
                        nickname: nickname.to_string(),
                        character_id,
                        kind,
                    });
                    ("character", character_id.to_string(), Some(character_id))
                }
            }
            Resolution::Conflict => {
                // Признаки противоречат друг другу: связь не создаём, но
                // запомним, что расхождение было.
                if !nickname.is_empty() {
                    links.push(EntityLink {
                        entity_id,
                        nickname: nickname.to_string(),
                        character_id: 0,
                        kind: MatchKind::Conflict,
                    });
                }
                ("character_candidate", nickname.to_string(), None)
            }
            Resolution::Unlinked => ("character_candidate", nickname.to_string(), None),
        };
        if nickname.is_empty() && character_id.is_none() {
            continue;
        }
        for (field, column) in tracked {
            let Some(column) = column else { continue };
            let value = value(Some(column));
            if value.is_empty() {
                continue;
            }
            let (offset, length, packet_id, packet_offset) = prov
                .and_then(|p| p.at(row_index, column))
                .unwrap_or((-1, -1, -1, -1));
            out.push(crate::base::Observation {
                parser: "tables.entities".into(),
                entity: entity.into(),
                entity_key: entity_key.clone(),
                field: field.into(),
                value: value.to_string(),
                num: value.parse::<f64>().ok(),
                unit: if field == "Время" {
                    "Unix секунды UTC".into()
                } else {
                    String::new()
                },
                stream: "s2c".into(),
                packet_id: (packet_id >= 0).then_some(packet_id),
                packet_offset: (packet_offset >= 0).then_some(packet_offset),
                packet_len: None,
                offset: (offset >= 0).then_some(offset),
                length: (length >= 0).then_some(length),
                time: None,
                skill: None,
                target: None,
                direction: None,
            });
        }
    }
    (out, links)
}

fn chat_author_observations(
    dir: &Path,
    characters: &Characters,
    history: &BTreeMap<u32, Vec<String>>,
    excluded: &BTreeSet<u32>,
) -> Vec<crate::base::Observation> {
    let names = character_name_index(characters, history, excluded);
    let mut authors: Vec<(String, Option<usize>, Option<f64>, Option<i64>)> = Vec::new();
    let s2c = dir.join(crate::sessions::S2C);
    if let Ok(bytes) = fs::read(&s2c) {
        let lines = crate::chatwire::extract(&bytes);
        let time_map = crate::chatextract::load_time_map(&dir.join("s2c_time.csv"));
        let mut seen = BTreeSet::new();
        for line in &lines {
            // У коротких реплик (4803) ника в пакете нет — только ID автора.
            let nickname = if !line.author.trim().is_empty() {
                line.author.trim().to_string()
            } else {
                line.author_id
                    .and_then(|id| characters.by_id.get(&id))
                    .map(|c| c.nickname.trim().to_string())
                    .unwrap_or_default()
            };
            if nickname.is_empty() || !seen.insert(nickname.clone()) {
                continue;
            }
            let time = time_map
                .iter()
                .take_while(|(offset, _)| *offset <= line.offset)
                .last()
                .map(|(_, seconds)| *seconds);
            authors.push((
                nickname,
                Some(line.offset),
                time,
                Some(line.kind as i64),
            ));
        }
    }
    if authors.is_empty() {
        for path in [
            dir.join(crate::chatextract::FILE_NAME),
            dir.join("Разборы").join(crate::chatextract::FILE_NAME),
        ] {
            let Ok((header, rows)) = read_csv(&path) else {
                continue;
            };
            let col = |name: &str| header.iter().position(|h| h.trim() == name);
            let (Some(c_author), Some(c_offset)) = (col("автор"), col("смещение"))
            else {
                continue;
            };
            let c_time = col("время");
            let mut seen = BTreeSet::new();
            for row in rows {
                let nickname = row.get(c_author).map(|s| s.trim()).unwrap_or("");
                if nickname.is_empty() || !seen.insert(nickname.to_string()) {
                    continue;
                }
                authors.push((
                    nickname.to_string(),
                    row.get(c_offset)
                        .and_then(|v| v.trim().parse::<usize>().ok()),
                    c_time
                        .and_then(|i| row.get(i))
                        .and_then(|v| v.trim().parse::<f64>().ok()),
                    None,
                ));
            }
            if !authors.is_empty() {
                break;
            }
        }
    }
    authors
        .into_iter()
        .map(|(nickname, offset, time, packet_id)| {
            let ids = names.get(&nickname);
            let character_id = ids
                .filter(|ids| ids.len() == 1)
                .and_then(|ids| ids.iter().next().copied());
            crate::base::Observation {
                parser: "chat".into(),
                entity: if character_id.is_some() {
                    "character"
                } else {
                    "character_candidate"
                }
                .into(),
                entity_key: character_id
                    .map(|id| id.to_string())
                    .unwrap_or_else(|| nickname.clone()),
                field: "Никнейм".into(),
                value: nickname,
                num: None,
                unit: String::new(),
                stream: "s2c".into(),
                packet_id,
                packet_offset: offset.map(|x| x as i64),
                packet_len: None,
                offset: None,
                length: None,
                time,
                skill: None,
                target: None,
                direction: None,
            }
        })
        .collect()
}

/// Название и ID гильдии, к которой относится состав клана.
///
/// Гильдия определяется по мастеру: в составе ровно один «Мастер», и в
/// `guilds.csv` у гильдии тот же мастер. Если совпадение неоднозначно,
/// возвращаются пустые значения — лучше не угадывать.
fn inferred_clan(clan_path: &Path, guild_paths: &[PathBuf]) -> (String, Option<u32>) {
    let Ok((clan_header, clan_rows)) = read_csv(clan_path) else {
        return (String::new(), None);
    };
    let clan_col = |name: &str| clan_header.iter().position(|h| h.trim() == name);
    let (Some(id_col), Some(post_col)) = (clan_col("id"), clan_col("Должность")) else {
        return (String::new(), None);
    };
    let masters: BTreeSet<u32> = clan_rows
        .iter()
        .filter(|row| row.get(post_col).map(|v| v.trim()) == Some("Мастер"))
        .filter_map(|row| row.get(id_col)?.trim().parse::<u32>().ok())
        .collect();
    if masters.len() != 1 {
        return (String::new(), None);
    }
    let master_id = masters.iter().next().copied().unwrap_or_default();
    let mut guilds = BTreeSet::new();
    for path in guild_paths {
        let Ok((header, rows)) = read_csv(path) else {
            continue;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(id_col), Some(name_col), Some(master_col)) =
            (col("ID"), col("Название"), col("Мастер"))
        else {
            continue;
        };
        for row in rows {
            if row
                .get(master_col)
                .and_then(|value| value.trim().parse::<u32>().ok())
                == Some(master_id)
            {
                let name = row.get(name_col).map(|v| v.trim()).unwrap_or("");
                let id = row
                    .get(id_col)
                    .and_then(|v| v.trim().parse::<u32>().ok())
                    .unwrap_or(0);
                if !name.is_empty() && id > 0 {
                    guilds.insert((name.to_string(), id));
                }
            }
        }
    }
    if guilds.len() == 1 {
        let (name, id) = guilds.into_iter().next().unwrap_or_default();
        (name, Some(id))
    } else {
        (String::new(), None)
    }
}

/// Общая часть: значения ячеек таблицы превращаются в наблюдения.
///
/// `key_col` — колонка с идентификатором объекта; `tracked` — поля, которые
/// кладутся в базу вместе с их колонками.
fn table_observations(
    rows: &[Vec<String>],
    prov: Option<&Provenance>,
    stream: &str,
    parser: &str,
    entity: &str,
    key_col: usize,
    tracked: &[(&str, Option<usize>)],
) -> Vec<crate::base::Observation> {
    let mut out = Vec::new();
    // Если строк в CSV и в файле происхождения разное число — они
    // рассинхронизированы (например, значение с переводом строки внутри).
    // Тогда происхождение не привязываем: лучше его нет, чем неверное.
    let prov = match prov {
        Some(p) if p.cells.len() == rows.len() => Some(p),
        _ => None,
    };
    for (r, row) in rows.iter().enumerate() {
        let id = row
            .get(key_col)
            .map(|s| s.trim())
            .unwrap_or("")
            .parse::<u32>()
            .unwrap_or(0);
        if id == 0 {
            continue;
        }
        for (name, c) in tracked.iter().map(|(n, c)| (*n, *c)) {
            let Some(c) = c else { continue };
            let value = row.get(c).map(|s| s.trim()).unwrap_or("");
            if value.is_empty() {
                continue;
            }
            let (off, len, pid, poff) = prov.and_then(|p| p.at(r, c)).unwrap_or((-1, -1, -1, -1));
            out.push(crate::base::Observation {
                parser: parser.into(),
                entity: entity.into(),
                entity_key: id.to_string(),
                field: name.into(),
                value: value.to_string(),
                num: value.parse::<f64>().ok(),
                unit: String::new(),
                stream: stream.into(),
                packet_id: (pid >= 0).then_some(pid),
                packet_offset: (poff >= 0).then_some(poff),
                packet_len: None,
                offset: (off >= 0).then_some(off),
                length: (len >= 0).then_some(len),
                time: None,
                skill: None,
                target: None,
                direction: None,
            });
        }
    }
    out
}

/// Наблюдения из таблицы `guilds.csv` — гильдии с происхождением.
fn guild_observations(
    path: &Path,
    prov: Option<&Provenance>,
    stream: &str,
) -> Vec<crate::base::Observation> {
    let Ok((header, rows)) = read_csv(path) else {
        return Vec::new();
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_name)) = (col("ID"), col("Название")) else {
        return Vec::new();
    };
    // «Участников» — тот же счётчик, что и раньше, только теперь он читается
    // по-настоящему: запись гильда разбирается по границам пакета типа 4815,
    // а не по маркеру во всём потоке.
    let unity_rating = col("Рейтинг единства").or_else(|| col("Фонд"));
    let tracked: [(&str, Option<usize>); 6] = [
        ("ID", Some(c_id)),
        ("Название", Some(c_name)),
        ("Участников", col("Участников")),
        ("Ранг", col("Ранг")),
        ("Мастер", col("Мастер")),
        ("Рейтинг единства", unity_rating),
    ];
    table_observations(
        &rows,
        prov,
        stream,
        "tables.guilds",
        "guild",
        c_id,
        &tracked,
    )
}

/// Наблюдения из разбора боя — каждый удар со своим пакетом и смещением.
fn damage_observations(a: &crate::damage::Analysis) -> Vec<crate::base::Observation> {
    let mut out = Vec::new();
    for (i, h) in a.hits.iter().enumerate() {
        let dir = match h.direction {
            crate::damage::Side::Outgoing => 0,
            crate::damage::Side::Incoming => 1,
            crate::damage::Side::Unknown => 2,
        };
        out.push(crate::base::Observation {
            parser: "damage".into(),
            entity: "hit".into(),
            entity_key: format!("{}", i),
            field: "урон".into(),
            value: h.damage.to_string(),
            num: Some(h.damage as f64),
            unit: "урон".into(),
            stream: h.stream.clone(),
            packet_id: h.packet_id.map(|p| p as i64),
            packet_offset: h.packet_offset.map(|p| p as i64),
            packet_len: None,
            offset: h.value_offset.map(|p| p as i64),
            length: h.value_len.map(|p| p as i64),
            time: h.time,
            skill: Some(h.skill as i64),
            target: Some(h.target as i64),
            direction: Some(dir),
        });
    }
    out
}

/// Слить данные одной записи в общую базу и сохранить её.
///
/// Запись не перезаписывает базу: новые сведения добавляются, старые
/// уточняются. Поэтому база накапливается от записи к записи.
pub fn absorb(dir: &Path, a: Option<&crate::damage::Analysis>) -> Result<Merge, String> {
    absorb_into(dir, a, &ensure_dir())
}

/// То же, но база лежит в указанной папке.
pub fn absorb_into(
    dir: &Path,
    a: Option<&crate::damage::Analysis>,
    base: &Path,
) -> Result<Merge, String> {
    absorb_inner(dir, a, base, false)
}

/// Имя файла-отметки «не вносить эту запись в общую базу».
pub const NO_BASE_FILE: &str = "не_в_базу.txt";

/// Запись помечена как «не вносить в общую базу»?
///
/// Отметка нужна для тестовых записей (например, со своего сервера): они не
/// должны смешиваться с базой, собранной с официального сервера.
pub fn marked_no_base(dir: &Path) -> bool {
    dir.join(NO_BASE_FILE).is_file()
}

/// Поставить или снять отметку «не вносить в общую базу».
pub fn set_marked_no_base(dir: &Path, skip: bool) -> std::io::Result<()> {
    let path = dir.join(NO_BASE_FILE);
    if skip {
        if !path.is_file() {
            fs::write(&path, "Тестовая запись: не вносить в общую базу.\n")?;
        }
    } else if path.is_file() {
        fs::remove_file(&path)?;
    }
    Ok(())
}

/// Поглотить запись; `force` игнорирует отметку «уже поглощена».
///
/// Пересборка базы проходит с `force = true`: она строит базу заново, и
/// каждая запись должна попасть в неё независимо от прежних отметок.
fn absorb_inner(
    dir: &Path,
    a: Option<&crate::damage::Analysis>,
    base: &Path,
    force: bool,
) -> Result<Merge, String> {
    // Отметка «не вносить» сильнее `force`: тестовая запись не попадает в
    // базу ни при обычном разборе, ни при полной пересборке.
    if marked_no_base(dir) {
        let db = Database::load_from(base);
        let (tc, tg, tf, to) = crate::base::Base::open(base)
            .and_then(|b| b.counts())
            .map(|(c, g, f, o, _)| (c, g, f, o))
            .unwrap_or((db.characters.len(), db.guilds.len(), db.facts.len(), 0));
        return Ok(Merge {
            total_characters: tc,
            total_guilds: tg,
            total_facts: tf,
            total_observations: to,
            skipped: true,
            excluded: true,
            ..Merge::default()
        });
    }
    let mut db = Database::load_from(base);
    let store = crate::base::Base::open(base)?;
    let excluded = store.excluded_character_ids()?;
    let nickname_history = store.character_nickname_history()?;
    drop(store);
    // Глобальный справочник персонажей — независимый взгляд на те же ID.
    // Он нужен, чтобы отличить переименование от переиспользования ID:
    // при переименовании меняется ник, а класс остаётся прежним. Справочник
    // берём до того, как состав записи вольётся в базу, иначе он перестанет
    // быть независимым.
    let catalog = CharacterCatalog::from_book(&crate::characters::Book::load());
    let before_c = db.characters.len();
    let before_g = db.guilds.len();
    let before_f = db.facts.len();

    // Повторный разбор той же записи ничего не должен добавлять: факты
    // суммируются, и без этой проверки урон в базе удваивался бы.
    let mut absorbed = load_absorbed(base);
    let key = record_key(dir);
    if !force {
        // Запись считается поглощённой, если она есть либо в списке, либо в
        // таблице сессий SQLite. Списки живут в разных местах, и раньше
        // потеря одного из них приводила к повторному заносу урона.
        let store = crate::base::Base::open(base).ok();
        let known = absorbed.iter().any(|x| x == &key)
            || store
                .as_ref()
                .and_then(|b| b.is_absorbed(&key).ok())
                .unwrap_or(false);
        if known {
            let (tc, tg, tf, to, _) = store.as_ref().and_then(|b| b.counts().ok()).unwrap_or((
                db.characters.len(),
                db.guilds.len(),
                db.facts.len(),
                0,
                0,
            ));
            return Ok(Merge {
                new_characters: 0,
                new_guilds: 0,
                new_facts: 0,
                new_observations: 0,
                total_characters: tc,
                total_guilds: tg,
                total_facts: tf,
                total_observations: to,
                skipped: true,
                excluded: false,
            });
        }
    }

    // Таблицы записи: и в корне (старые записи), и в подпапке (новые).
    let mut tables = vec![dir.to_path_buf()];
    let sub = dir.join(crate::sessions::TABLES_DIR);
    if sub.is_dir() {
        tables.push(sub);
    }
    // Наблюдения: откуда взялось каждое значение.
    //
    // Если таблица лежит в двух местах (старая запись, разобранная заново),
    // берём ту копию, у которой есть файл происхождения: без него значения
    // всё равно попадут в базу, но без привязки к пакету — а такая копия
    // только засоряет базу дублями.
    let mut observations: Vec<crate::base::Observation> = Vec::new();
    let guild_paths: Vec<PathBuf> = tables
        .iter()
        .flat_map(|table| {
            ["guilds.csv", "guilds_local.csv"]
                .iter()
                .map(move |name| table.join(name))
        })
        .filter(|path| path.is_file())
        .collect();
    // Состав клана этой записи: он решает, кому принадлежит сущность из
    // таблицы `entities.csv`. Состав соседних записей для этого не годится.
    let mut session_roster: Option<SessionRoster> = None;
    let empty_roster = SessionRoster::default();
    let mut entity_links: Vec<EntityLink> = Vec::new();
    for name in [
        "clan",
        "guilds",
        "guilds_local",
        "entities",
        "classes",
        "role_faction",
    ] {
        // Что выбрано для раздела: таблица с происхождением, её наблюдения,
        // её состав и её связи «сущность → персонаж».
        let mut chosen: Option<(
            bool,
            Vec<crate::base::Observation>,
            Option<SessionRoster>,
            Vec<EntityLink>,
        )> = None;
        for t in &tables {
            let has_prov = t.join(format!("{}.provenance", name)).is_file();
            let csv = t.join(format!("{}.csv", name));
            if !csv.is_file() {
                continue;
            }
            let (obs, roster_now, links) = if name == "clan" {
                let (inferred_clan, inferred_guild) = inferred_clan(&csv, &guild_paths);
                let roster = characters_from_clan(&csv, &inferred_clan, inferred_guild);
                let has_clan_column = read_csv(&csv)
                    .ok()
                    .map(|(header, _)| header.iter().any(|h| h.trim() == "Клан"))
                    .unwrap_or(false);
                let mut observations = clan_observations(
                    &csv,
                    Provenance::load(&t.join("clan.provenance")).as_ref(),
                    "s2c",
                    &excluded,
                );
                for character in &roster {
                    if !excluded.contains(&character.id) {
                        db.characters.add(character);
                        // Гильдия состава: название и ID, найденные по мастеру.
                        // Пишем как наблюдения — тогда в базе видна и история.
                        let mut inferred = |field: &str, value: String| {
                            observations.push(crate::base::Observation {
                                parser: "tables.guilds.master_match".into(),
                                entity: "character".into(),
                                entity_key: character.id.to_string(),
                                field: field.into(),
                                value,
                                num: None,
                                unit: String::new(),
                                stream: "s2c".into(),
                                packet_id: None,
                                packet_offset: None,
                                packet_len: None,
                                offset: None,
                                length: None,
                                time: None,
                                skill: None,
                                target: None,
                                direction: None,
                            });
                        };
                        if !has_clan_column && !inferred_clan.is_empty() {
                            inferred("Клан", inferred_clan.clone());
                        }
                        if let Some(guild_id) = inferred_guild {
                            inferred("Гильдия ID", guild_id.to_string());
                        }
                    }
                }
                (observations, Some(SessionRoster::from_clan(&csv)), Vec::new())
            } else if name == "guilds" || name == "guilds_local" {
                for g in guilds_from_table(&csv) {
                    db.guilds.add(&g);
                }
                let prov = Provenance::load(&t.join(format!("{}.provenance", name)));
                (guild_observations(&csv, prov.as_ref(), "s2c"), None, Vec::new())
            } else if name == "role_faction" {
                // 4817: персонаж, его класс, должность и ID клана.
                for character in role_faction_data(&csv, &excluded) {
                    db.characters.add(&character);
                }
                (Vec::new(), None, Vec::new())
            } else if name == "classes" {
                // Класс из пакета 108: точнее состава клана, поэтому пишется
                // отдельными наблюдениями с происхождением.
                let prov = Provenance::load(&t.join("classes.provenance"));
                let (observations, characters) =
                    class_data(&csv, prov.as_ref(), "s2c", &excluded);
                for character in &characters {
                    db.characters.add(character);
                }
                (observations, None, Vec::new())
            } else {
                let prov = Provenance::load(&t.join("entities.provenance"));
                let roster_ref = session_roster.as_ref().unwrap_or(&empty_roster);
                let (obs, links) =
                    entity_observations(&csv, prov.as_ref(), roster_ref, &catalog, &excluded);
                (obs, None, links)
            };
            let better = match &chosen {
                None => true,
                Some((was_prov, _, _, _)) => has_prov && !was_prov,
            };
            if better {
                chosen = Some((has_prov, obs, roster_now, links));
            }
        }
        if let Some((_, obs, roster_now, links)) = chosen {
            observations.extend(obs);
            if let Some(roster) = roster_now {
                session_roster = Some(roster);
            }
            entity_links.extend(links);
        }
    }
    // Названия кланов: у персонажей из 4817 есть только ID клана.
    for character in db.characters.by_id.values_mut() {
        if !character.clan.is_empty() {
            continue;
        }
        if let Some(guild_id) = character.guild_id {
            if let Some(guild) = db.guilds.by_id.get(&guild_id) {
                if !guild.name.is_empty() {
                    character.clan = guild.name.clone();
                }
            }
        }
    }
    observations.extend(chat_author_observations(
        dir,
        &db.characters,
        &nickname_history,
        &excluded,
    ));

    // Урон: факты и удары, из которых они сложились.
    // Удары добавляются после таблиц — запоминаем, где они начинаются,
    // чтобы потом связать факты с конкретными ударами.
    let mut hit_base = observations.len();
    let mut fact_sources: Vec<(String, String, usize)> = Vec::new();
    if let Some(a) = a {
        hit_base = observations.len();
        for (i, h) in a.hits.iter().enumerate() {
            // Факт «ударов» по навыку подтверждается этим ударом.
            fact_sources.push(("ударов".into(), h.skill.to_string(), i));
            if h.direction == crate::damage::Side::Outgoing {
                fact_sources.push(("урон_навыка".into(), h.skill.to_string(), i));
                fact_sources.push(("урон_по_цели".into(), h.target.to_string(), i));
            }
        }
        for f in facts_from_damage(a) {
            db.facts.add(&f);
        }
        observations.extend(damage_observations(a));
    }

    let merge = Merge {
        new_characters: db.characters.len() - before_c,
        new_guilds: db.guilds.len() - before_g,
        new_facts: db.facts.len() - before_f,
        new_observations: observations.len(),
        total_characters: db.characters.len(),
        total_guilds: db.guilds.len(),
        total_facts: db.facts.len(),
        total_observations: observations.len(),
        skipped: false,
        excluded: false,
    };
    db.save_to(base)?;
    // Запоминаем запись, чтобы повторный разбор её не поглощал снова.
    if !absorbed.iter().any(|x| *x == key) {
        absorbed.push(key.clone());
    }
    save_absorbed(base, &absorbed)?;
    // Происхождение — в SQLite: там оно и живёт вместе с базой.
    let roster_entries = session_roster
        .as_ref()
        .map(|roster| roster.entries())
        .unwrap_or_default();
    if !observations.is_empty() || !roster_entries.is_empty() || !entity_links.is_empty() {
        let store = crate::base::Base::open(base)?;
        let name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let sid = store.session_id(&key, dir, &name)?;
        if !observations.is_empty() {
            let ids = store.add_observations(sid, &observations)?;
            for (kind, fkey, hit_idx) in &fact_sources {
                // Факты боя собираются из ударов: связываем их.
                if let Some(obs_id) = ids.get(hit_base + hit_idx) {
                    store.link_fact_sources(kind, fkey, &[*obs_id])?;
                }
            }
        }
        // Состав записи и связи «сущность → персонаж» живут рядом с
        // наблюдениями: по ним видно, чем подтверждена каждая связь.
        store.save_roster(sid, &roster_entries)?;
        store.save_entity_links(sid, &entity_links)?;
        store.link_character_candidates()?;
    }
    // Гильдейские события и дипломатия — отдельными таблицами.
    let mut guild_event_rows = Vec::new();
    let mut diplomacy_rows = Vec::new();
    for t in &tables {
        if guild_event_rows.is_empty() {
            let p = t.join("guild_events.csv");
            if p.is_file() {
                guild_event_rows = guild_events_from_csv(&p);
            }
        }
        if diplomacy_rows.is_empty() {
            let p = t.join("diplomacy.csv");
            if p.is_file() {
                diplomacy_rows = diplomacy_from_csv(&p);
            }
        }
    }
    if !guild_event_rows.is_empty() || !diplomacy_rows.is_empty() {
        let store = crate::base::Base::open(base)?;
        let name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let sid = store.session_id(&key, dir, &name)?;
        store.replace_guild_events(sid, &guild_event_rows)?;
        store.replace_diplomacy(sid, &diplomacy_rows)?;
    }
    Ok(merge)
}

fn snapshot_player_data(
    path: &Path,
    excluded: &BTreeSet<u32>,
) -> (Vec<Character>, Vec<crate::base::Observation>) {
    let Ok((header, rows)) = read_csv(path) else {
        return (Vec::new(), Vec::new());
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_kind), Some(c_wid), Some(c_name)) = (col("вид"), col("wid"), col("имя"))
    else {
        return (Vec::new(), Vec::new());
    };
    let tracked = [
        ("Никнейм", col("имя")),
        ("Уровень", col("уровень")),
        ("HP", col("hp")),
        ("Макс. HP", col("max_hp")),
        ("Координата X", col("x")),
        ("Координата Y", col("y")),
        ("Координата Z", col("z")),
        ("Дистанция", col("дистанция")),
        ("Количество баффов", col("count_buffs")),
        ("ID объекта", col("id")),
    ];
    let mut characters = Vec::new();
    let mut observations = Vec::new();
    for row in rows {
        let value = |column: Option<usize>| -> &str {
            column
                .and_then(|i| row.get(i))
                .map(|s| s.trim())
                .unwrap_or("")
        };
        if value(Some(c_kind)) != "игрок" {
            continue;
        }
        let Some(id) = value(Some(c_wid)).parse::<u32>().ok() else {
            continue;
        };
        let nickname = value(Some(c_name));
        if id == 0 || nickname.is_empty() || excluded.contains(&id) {
            continue;
        }
        characters.push(Character {
            id,
            nickname: nickname.to_string(),
            level: value(col("уровень")).to_string(),
            ..Character::default()
        });
        for (field, column) in tracked {
            let Some(column) = column else { continue };
            let value = value(Some(column));
            if value.is_empty() || (field == "Уровень" && value == "0") {
                continue;
            }
            observations.push(crate::base::Observation {
                parser: "probe.snapshot".into(),
                entity: "character".into(),
                entity_key: id.to_string(),
                field: field.into(),
                value: value.to_string(),
                num: value.parse::<f64>().ok(),
                unit: String::new(),
                stream: "client".into(),
                packet_id: None,
                packet_offset: None,
                packet_len: None,
                offset: None,
                length: None,
                time: None,
                skill: None,
                target: None,
                direction: None,
            });
        }
    }
    (characters, observations)
}

/// Добавить снимок клиента в накопительную базу персонажей.
///
/// `wid` в строках игроков — игровой ID персонажа; локальный `id` объекта
/// сохраняется как отдельное наблюдение и не используется как ключ.
pub fn absorb_probe_snapshot(dir: &Path) -> Result<usize, String> {
    absorb_probe_snapshot_into(dir, &ensure_dir())
}

fn absorb_probe_snapshot_into(dir: &Path, base: &Path) -> Result<usize, String> {
    let store = crate::base::Base::open(&base)?;
    let excluded = store.excluded_character_ids()?;
    let key = record_key(dir);
    if store.is_absorbed(&key)? {
        return Ok(0);
    }
    drop(store);

    let (characters, observations) = snapshot_player_data(&dir.join("entities.csv"), &excluded);
    if characters.is_empty() {
        return Ok(0);
    }
    let mut db = Database::load_from(&base);
    for character in &characters {
        db.characters.add(character);
    }
    db.save_to(&base)?;

    let store = crate::base::Base::open(&base)?;
    let name = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let session_id = store.session_id(&key, dir, &name)?;
    store.add_observations(session_id, &observations)?;
    store.link_character_candidates()?;
    Ok(characters.len())
}

/// Пересобрать базу по всем записям: полный проход по `PWtool\Записи`.
///
/// Нужен после того, как структура папок изменилась, — чтобы старые записи
/// тоже попали в базу. Пересборка идёт с нуля: прежние наблюдения и записи
/// удаляются, иначе в базе остались бы следы уже несуществующих разборов.
///
/// Пройдены не только записи из `PWtool\Записи`, но и те, что были
/// поглощены из других папок: их пути хранятся в таблице `sessions`, и без
/// них пересборка молча выбросила бы из базы то, что в неё попало.
pub fn rebuild_from_recordings() -> Result<(Merge, usize), String> {
    let base = ensure_dir();
    let snapshots_root = workspace::snapshots();
    // Пути записей, которые база уже знает: их надо пересобрать тоже.
    let mut known: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(store) = crate::base::Base::open(&base) {
        for (_key, path, _name) in store.sessions()? {
            if path.is_empty() {
                continue;
            }
            let p = std::path::PathBuf::from(&path);
            if p.starts_with(&snapshots_root) {
                continue;
            }
            if p.is_dir() && !known.iter().any(|x| *x == p) {
                known.push(p);
            }
        }
    }
    // Записи из папки записей плюс те, что помнит база.
    let mut dirs: Vec<std::path::PathBuf> =
        crate::sessions::list().into_iter().map(|s| s.dir).collect();
    for p in known {
        if !dirs.iter().any(|x| *x == p) {
            dirs.push(p);
        }
    }
    // Записи обрабатываются от старых к новым: при поглощении значения
    // персонажа перезаписываются более свежими, иначе база сохранила бы
    // данные самой ранней записи вместо последней.
    dirs.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    let (mut merge, count) = rebuild_from_dirs(&dirs, &base)?;
    sync_probe_snapshots(&base)?;
    let db = Database::load_from(&base);
    let store = crate::base::Base::open(&base)?;
    let (_, _, _, observations, _) = store.counts()?;
    merge.new_characters = db.characters.len();
    merge.total_characters = db.characters.len();
    merge.total_guilds = db.guilds.len();
    merge.total_facts = db.facts.len();
    merge.total_observations = observations;
    merge.new_observations = observations;
    Ok((merge, count))
}

fn sync_probe_snapshots(base: &Path) -> Result<usize, String> {
    let root = workspace::snapshots();
    if !root.is_dir() {
        return Ok(0);
    }
    let entries = fs::read_dir(&root)
        .map_err(|error| format!("не удалось прочитать {}: {}", root.display(), error))?;
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| error.to_string())?;
        let path = entry.path();
        if path.is_dir() && path.join("entities.csv").is_file() {
            dirs.push(path);
        }
    }
    dirs.sort();
    let mut imported = 0;
    for dir in dirs {
        if absorb_probe_snapshot_into(&dir, base)? > 0 {
            imported += 1;
        }
    }
    Ok(imported)
}

/// Пересобрать базу по указанным записям.
///
/// Прежние наблюдения, связи с фактами и отметки о записях удаляются, и
/// всё собирается заново: повторов не остаётся, потому что запись
/// поглощается без проверки «уже учтена».
pub fn rebuild_from_dirs(
    dirs: &[std::path::PathBuf],
    base: &Path,
) -> Result<(Merge, usize), String> {
    // Удаляем агрегаты перед полной сборкой; каталоги и исключённые ID
    // остаются нетронутыми.
    let store = crate::base::Base::open(base)?;
    store.clear_rebuild_data()?;
    // Соединение нужно закрыть до поглощения записей: иначе следующий
    // `Base::open` ждёт освобождения базы и пересборка зависает.
    drop(store);

    let mut count = 0usize;
    let mut total_obs = 0usize;
    let mut last = Merge {
        new_characters: 0,
        new_guilds: 0,
        new_facts: 0,
        new_observations: 0,
        total_characters: 0,
        total_guilds: 0,
        total_facts: 0,
        total_observations: 0,
        skipped: false,
        excluded: false,
    };
    for dir in dirs {
        count += 1;
        let analysis = crate::damage::analyze_dir(dir).ok();
        // force = true: запись должна попасть в базу, даже если раньше
        // она уже считалась поглощённой.
        let m = absorb_inner(dir, analysis.as_ref(), base, true)?;
        total_obs += m.new_observations;
        last = m;
    }

    let db = Database::load_from(base);
    let merge = Merge {
        new_characters: db.characters.len(),
        new_guilds: db.guilds.len(),
        new_facts: db.facts.len(),
        new_observations: total_obs,
        total_characters: db.characters.len(),
        total_guilds: db.guilds.len(),
        total_facts: db.facts.len(),
        total_observations: total_obs,
        skipped: false,
        excluded: false,
    };
    db.save_to(base)?;
    // Полная пересборка: список поглощённых записей тоже пересобирается,
    // иначе после пересборки записи считались бы «уже учтёнными».
    // В список идут все пересобранные записи — включая те, что лежат
    // вне `PWtool\Записи`.
    let mut keys: Vec<String> = Vec::new();
    for dir in dirs {
        let k = record_key(dir);
        if !keys.iter().any(|x| *x == k) {
            keys.push(k);
        }
    }
    save_absorbed(base, &keys)?;
    let _ = last;
    Ok((merge, count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weekly_merit_keeps_last_daily_value_and_resets_on_monday() {
        let observations = vec![
            crate::base::MeritObservation {
                character_id: 7,
                value: "2".into(),
                session: "2026-11-23_08-00-00".into(),
            },
            crate::base::MeritObservation {
                character_id: 7,
                value: "5".into(),
                session: "2026-11-23_09-00-00".into(),
            },
            crate::base::MeritObservation {
                character_id: 7,
                value: "9".into(),
                session: "2026-11-29_23-59-59".into(),
            },
            crate::base::MeritObservation {
                character_id: 7,
                value: "1".into(),
                session: "2026-11-30_00-00-00".into(),
            },
            crate::base::MeritObservation {
                character_id: 7,
                value: "not a number".into(),
                session: "2026-11-30_01-00-00".into(),
            },
        ];
        let mut characters = BTreeMap::new();
        characters.insert(
            7,
            Character {
                id: 7,
                nickname: "Тест".into(),
                ..Character::default()
            },
        );

        let weeks = weekly_merit_from_observations(&observations, &characters);
        assert_eq!(weeks.len(), 2);
        assert_eq!(
            weeks[0].week_start_day,
            crate::time::days_from_civil(2026, 11, 23)
        );
        assert_eq!(weeks[0].nickname, "Тест");
        assert_eq!(weeks[0].daily[0], Some(5));
        assert_eq!(weeks[0].daily[6], Some(9));
        assert_eq!(
            weeks[1].week_start_day,
            crate::time::days_from_civil(2026, 11, 30)
        );
        assert_eq!(weeks[1].daily[0], Some(1));
    }

    #[test]
    fn weekly_unity_keeps_last_daily_rating_and_separates_weeks() {
        let observations = vec![
            crate::base::GuildUnityObservation {
                guild_id: 41,
                value: "4".into(),
                session: "2026-11-23_08-00-00".into(),
            },
            crate::base::GuildUnityObservation {
                guild_id: 41,
                value: "8".into(),
                session: "2026-11-23_10-00-00".into(),
            },
            crate::base::GuildUnityObservation {
                guild_id: 41,
                value: "20".into(),
                session: "2026-11-29_23-59-59".into(),
            },
            crate::base::GuildUnityObservation {
                guild_id: 41,
                value: "3".into(),
                session: "2026-11-30_00-00-00".into(),
            },
        ];
        let mut guilds = BTreeMap::new();
        guilds.insert(
            41,
            Guild {
                id: 41,
                name: "Клан".into(),
                ..Guild::default()
            },
        );

        let weeks = weekly_guild_unity_from_observations(&observations, &guilds);
        assert_eq!(weeks.len(), 2);
        assert_eq!(weeks[0].guild_name, "Клан");
        assert_eq!(
            weeks[0].week_start_day,
            crate::time::days_from_civil(2026, 11, 23)
        );
        assert_eq!(weeks[0].daily[0], Some(8));
        assert_eq!(weeks[0].daily[6], Some(20));
        assert_eq!(
            weeks[1].week_start_day,
            crate::time::days_from_civil(2026, 11, 30)
        );
        assert_eq!(weeks[1].daily[0], Some(3));
    }

    #[test]
    fn месячная_сводка_берёт_недели_месяца_и_значения_гильдий() {
        let weeks = vec![
            WeeklyGuildUnityRow {
                week_start_day: crate::time::days_from_civil(2026, 11, 23),
                guild_id: 41,
                guild_name: "Клан".into(),
                daily: [Some(8), None, None, None, None, None, Some(20)],
            },
            WeeklyGuildUnityRow {
                week_start_day: crate::time::days_from_civil(2026, 11, 30),
                guild_id: 41,
                guild_name: "Клан".into(),
                daily: [Some(3), None, None, None, None, None, None],
            },
            WeeklyGuildUnityRow {
                week_start_day: crate::time::days_from_civil(2026, 11, 16),
                guild_id: 41,
                guild_name: "Клан".into(),
                daily: [Some(100), None, None, None, None, None, None],
            },
        ];
        let monthly = monthly_guild_unity_from_weeks(&weeks, 2026, 11);
        // Недели ноября 2026: понедельники 2, 9, 16, 23 и 30 — пять недель.
        assert_eq!(monthly.weeks.len(), 5);
        assert_eq!(monthly.weeks[0], crate::time::days_from_civil(2026, 11, 2));
        assert_eq!(monthly.weeks[4], crate::time::days_from_civil(2026, 11, 30));
        assert_eq!(monthly.guilds.len(), 1);
        let guild = &monthly.guilds[0];
        assert_eq!(guild.weekly.len(), 5);
        // Неделя 16 ноября — третья колонка, недели 23 и 30 — четвёртая и пятая.
        assert_eq!(guild.weekly[2], Some(100));
        assert_eq!(guild.weekly[3], Some(20));
        assert_eq!(guild.weekly[4], Some(3));
        assert_eq!(guild.first(), Some(100));
        assert_eq!(guild.last(), Some(3));
        assert_eq!(guild.change(), Some(-97));
    }

    #[test]
    fn месяц_считает_свою_длину_и_недели() {
        assert_eq!(days_in_month(2026, 12), 31);
        assert_eq!(days_in_month(2026, 2), 28);
        assert_eq!(days_in_month(2028, 2), 29);
        assert_eq!(days_in_month(2026, 4), 30);
        // Недели месяца: четыре или пять, по понедельникам внутри месяца.
        let weeks = Vec::new();
        let monthly = monthly_guild_unity_from_weeks(&weeks, 2026, 2);
        assert!((4..=5).contains(&monthly.weeks.len()));
        for start in &monthly.weeks {
            let (year, month, _day) = crate::time::civil_from_days(*start);
            assert_eq!((year, month), (2026, 2));
        }
    }

    #[test]
    fn неделя_прошлого_месяца_попадает_в_сводку_если_в_месяце_были_наблюдения() {
        // Запись началась в понедельник 30 ноября, а наблюдения — 3 и 4 декабря.
        let weeks = vec![WeeklyGuildUnityRow {
            week_start_day: crate::time::days_from_civil(2026, 11, 30),
            guild_id: 41,
            guild_name: "Клан".into(),
            daily: [None, None, None, Some(120), Some(140), None, None],
        }];
        let december = monthly_guild_unity_from_weeks(&weeks, 2026, 12);
        assert_eq!(december.weeks.len(), 5);
        assert_eq!(december.weeks[0], crate::time::days_from_civil(2026, 11, 30));
        assert_eq!(december.guilds[0].weekly[0], Some(140));
        // В ноябре эта неделя — последняя: понедельник 30 ноября внутри месяца.
        let november = monthly_guild_unity_from_weeks(&weeks, 2026, 11);
        assert_eq!(november.weeks.len(), 5);
        assert_eq!(
            november.weeks.last().copied(),
            Some(crate::time::days_from_civil(2026, 11, 30))
        );
    }

    #[test]
    fn guild_unity_observations_normalize_legacy_fund_header() {
        let dir = std::env::temp_dir().join(format!(
            "pwtool_guild_unity_{}_{}",
            std::process::id(),
            crate::time::now_unix()
        ));
        std::fs::create_dir_all(&dir).expect("временная папка");
        let legacy = dir.join("legacy.csv");
        let current = dir.join("current.csv");
        std::fs::write(
            &legacy,
            "ID;Название;Участников;Фонд;Ранг;Мастер\n41;Клан;10;17;1;7\n",
        )
        .expect("старая таблица");
        std::fs::write(
            &current,
            "ID;Название;Участников;Рейтинг единства;Ранг;Мастер\n41;Клан;10;18;1;7\n",
        )
        .expect("новая таблица");

        for (path, expected) in [(&legacy, "17"), (&current, "18")] {
            let observations = guild_observations(path, None, "s2c");
            let rating = observations
                .iter()
                .find(|observation| observation.field == "Рейтинг единства")
                .expect("наблюдение рейтинга");
            assert_eq!(rating.value, expected);
            assert_eq!(rating.entity, "guild");
            assert_eq!(rating.entity_key, "41");
        }

        std::fs::remove_file(legacy).expect("удалить старую таблицу");
        std::fs::remove_file(current).expect("удалить новую таблицу");
        std::fs::remove_dir(dir).expect("удалить временную папку");
    }

    /// Обе схемы `guilds.csv` читаются одинаково.
    ///
    /// Старая схема: `ID;Название;Участников;Поле2`.
    /// Новая: `Сцена;ID;Название;Участников;Рейтинг единства;Ранг;Мастер`.
    /// Колонки ищутся по ИМЕНИ, а не по номеру, поэтому обе работают.
    #[test]
    fn guilds_table_reads_both_schemas() {
        let dir = std::env::temp_dir().join("pwtool_guild_schema_test");
        let _ = fs::create_dir_all(&dir);
        let old = dir.join("guilds_old.csv");
        fs::write(
            &old,
            "ID;Название;Участников;Поле2\n6;Murr;193;16229\n619;SCD;199;46682\n",
        )
        .unwrap();
        let new = dir.join("guilds_new.csv");
        fs::write(
            &new,
            "Сцена;ID;Название;Участников;Рейтинг единства;Ранг;Мастер\n449093;6;Murr;193;25919;1;7760769\n\
             449093;619;SCD;199;23222;2;154147025\n",
        )
        .unwrap();

        let a = guilds_from_table(&old);
        let b = guilds_from_table(&new);
        assert_eq!(a.len(), 2, "старая схема: {}", a.len());
        assert_eq!(b.len(), 2, "новая схема: {}", b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.id, y.id);
            assert_eq!(x.name, y.name);
            assert_eq!(x.members, y.members);
        }
        assert_eq!(a[0].id, 6);
        assert_eq!(a[0].name, "Murr");
        assert_eq!(a[0].members, "193");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn characters_merge_by_id_not_nick() {
        let mut book = Characters::default();
        let a = Character {
            id: 7,
            nickname: "Вася".into(),
            class: "Воин".into(),
            ..Default::default()
        };
        assert!(book.add(&a));
        // Тот же id, другой ник (омоглиф) — это тот же персонаж.
        let b = Character {
            id: 7,
            nickname: "Vаsya".into(),
            class: "Воин".into(),
            ..Default::default()
        };
        assert!(!book.add(&b));
        assert_eq!(book.len(), 1);
        assert_eq!(book.by_id.get(&7).unwrap().seen, 2);
        // Другой id с тем же ником — другой персонаж.
        let c = Character {
            id: 8,
            nickname: "Вася".into(),
            ..Default::default()
        };
        assert!(book.add(&c));
        assert_eq!(book.len(), 2);
    }

    #[test]
    fn characters_keep_known_values() {
        let mut book = Characters::default();
        book.add(&Character {
            id: 1,
            nickname: "A".into(),
            class: "Маг".into(),
            clan: "Клан".into(),
            ..Default::default()
        });
        // Пустые поля не затирают известные значения.
        book.add(&Character {
            id: 1,
            nickname: "A".into(),
            class: String::new(),
            clan: String::new(),
            ..Default::default()
        });
        let c = book.by_id.get(&1).unwrap();
        assert_eq!(c.class, "Маг");
        assert_eq!(c.clan, "Клан");
        assert_eq!(c.seen, 2);
    }

    #[test]
    fn facts_sum_values() {
        let mut facts = Facts::default();
        for _ in 0..3 {
            facts.add(&Fact {
                kind: "урон".into(),
                key: "100".into(),
                value: 10.0,
                unit: "урон".into(),
                seen: 0,
            });
        }
        assert_eq!(facts.len(), 1);
        let f = facts.by_id.values().next().unwrap();
        assert_eq!(f.value, 30.0);
        assert_eq!(f.seen, 3);
    }

    #[test]
    fn guilds_merge_by_id() {
        let mut g = Guilds::default();
        assert!(g.add(&Guild {
            id: 5,
            name: "Order".into(),
            members: "200".into(),
            icon: "3_5.dds".into()
        }));
        assert!(!g.add(&Guild {
            id: 5,
            name: "Order".into(),
            members: "201".into(),
            icon: String::new()
        }));
        assert_eq!(g.len(), 1);
        assert_eq!(g.by_id.get(&5).unwrap().members, "201");
        assert_eq!(g.by_id.get(&5).unwrap().icon, "3_5.dds");
    }

    #[test]
    fn read_characters_from_clan_csv() {
        let dir = std::env::temp_dir().join(format!("pwtool_db_test_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clan.csv");
        let header = vec![
            "id".to_string(),
            "Никнейм".to_string(),
            "Титул".to_string(),
            "Уровень".to_string(),
            "Класс".to_string(),
            "Должность".to_string(),
            "Доблесть".to_string(),
        ];
        csv::write(
            &path,
            &header,
            &[
                vec![
                    "1".into(),
                    "Вася".into(),
                    "Т".into(),
                    "50".into(),
                    "Маг".into(),
                    "Рядовой".into(),
                    "10".into(),
                ],
                vec![
                    "0".into(),
                    "Худший".into(),
                    "Т".into(),
                    "1".into(),
                    "Воин".into(),
                    "Рядовой".into(),
                    "0".into(),
                ],
            ],
        )
        .unwrap();
        let list = characters_from_clan(&path, "Клан", None);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].nickname, "Вася");
        assert_eq!(list[0].clan, "Клан");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn entity_rows_never_use_packet_id_as_character_id() {
        let dir =
            std::env::temp_dir().join(format!("pwtool_entities_candidates_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entities.csv");
        fs::write(
            &path,
            "id;Никнейм;Пакет;Время;Цель\n101;Чужое имя;4503;1700000000;9\n1;Известный;4503;1700000001;9\n",
        )
        .unwrap();
        // Состав записи: игровой ID 7 и его ник.
        let roster = roster_of(&[(7, "Известный")]);
        let (observations, links) = entity_observations(
            &path,
            None,
            &roster,
            &CharacterCatalog::default(),
            &BTreeSet::new(),
        );
        assert!(observations.iter().any(|o| {
            o.entity == "character_candidate" && o.entity_key == "Чужое имя" && o.field == "Никнейм"
        }));
        assert!(observations.iter().any(|o| {
            o.entity == "character"
                && o.entity_key == "7"
                && o.field == "Никнейм"
                && o.value == "Известный"
        }));
        // ID сущности из пакета не стал ID персонажа: связь подтверждена
        // ником, а чужое имя осталось кандидатом.
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].character_id, 7);
        assert_eq!(links[0].kind, MatchKind::Nickname);
        assert!(links
            .iter()
            .all(|link| link.nickname != "Чужое имя" || link.character_id == 0));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Состав записи: только своя запись, чужие ники не берутся.
    fn roster_of(pairs: &[(u32, &str)]) -> SessionRoster {
        let mut roster = SessionRoster::default();
        for (id, nickname) in pairs {
            roster
                .by_id
                .entry(*id)
                .or_default()
                .nicknames
                .insert((*nickname).to_string());
            if !nickname.is_empty() {
                roster
                    .by_nick
                    .entry((*nickname).to_string())
                    .or_default()
                    .insert(*id);
            }
        }
        roster
    }

    /// Состав записи вместе с классом — «ID — ник — класс».
    fn roster_with_class(pairs: &[(u32, &str, &str)]) -> SessionRoster {
        let mut roster = SessionRoster::default();
        for (id, nickname, class) in pairs {
            let entry = roster.by_id.entry(*id).or_default();
            entry.nicknames.insert((*nickname).to_string());
            if !class.is_empty() {
                entry.class = (*class).to_string();
            }
            if !nickname.is_empty() {
                roster
                    .by_nick
                    .entry((*nickname).to_string())
                    .or_default()
                    .insert(*id);
            }
        }
        roster
    }

    /// Сведения о сущности для проверок резолвера.
    fn evidence(id: Option<u32>, nickname: &str) -> EntityEvidence {
        EntityEvidence {
            namespace: Namespace::from_nickname(nickname),
            id,
            nickname: nickname.to_string(),
        }
    }

    /// Сведения о сущности с заданным пространством.
    fn evidence_in(namespace: Namespace, id: Option<u32>, nickname: &str) -> EntityEvidence {
        EntityEvidence {
            namespace,
            id,
            nickname: nickname.to_string(),
        }
    }

    /// Справочник персонажей для проверок резолвера.
    fn catalog_of(pairs: &[(u32, &str, &str)]) -> CharacterCatalog {
        let mut catalog = CharacterCatalog::default();
        for (id, nickname, class) in pairs {
            catalog.by_id.insert(
                *id,
                CatalogEntry {
                    nickname: (*nickname).to_string(),
                    class: (*class).to_string(),
                },
            );
        }
        catalog
    }

    #[test]
    fn сущность_сопоставляется_по_игровому_id_из_состава() {
        let dir =
            std::env::temp_dir().join(format!("pwtool_entities_by_id_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entities.csv");
        fs::write(
            &path,
            "id;Никнейм;Пакет\n2069964641;ЛаЛин;4503\n999;Чужой;4503\n",
        )
        .unwrap();
        let roster = roster_of(&[(2069964641, "ЛаЛин"), (7, "Другой")]);
        let catalog = CharacterCatalog::default();
        let (observations, links) =
            entity_observations(&path, None, &roster, &catalog, &BTreeSet::new());
        assert!(observations.iter().any(|o| {
            o.entity == "character" && o.entity_key == "2069964641" && o.field == "Никнейм"
        }));
        assert!(observations.iter().any(|o| {
            o.entity == "character_candidate" && o.entity_key == "Чужой" && o.field == "Никнейм"
        }));
        assert_eq!(links.len(), 1);
        assert_eq!(links[0].character_id, 2069964641);
        assert_eq!(links[0].kind, MatchKind::Id);
        assert_eq!(links[0].entity_id, Some(2069964641));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn переименование_не_разрывает_связь_по_id() {
        let roster = roster_of(&[(42, "Старое имя")]);
        let catalog = CharacterCatalog::default();
        // Ник изменился: ID остался прежним.
        let linked = roster.resolve(&evidence(Some(42), "Новое имя"), &catalog);
        assert_eq!(
            linked,
            Resolution::Linked {
                character_id: 42,
                kind: MatchKind::Id,
                renamed: true
            }
        );
        // Тот же ник без смены ID — обычное подтверждение.
        assert_eq!(
            roster.resolve(&evidence(Some(42), "Старое имя"), &catalog),
            Resolution::Linked {
                character_id: 42,
                kind: MatchKind::Id,
                renamed: false
            }
        );
    }

    #[test]
    fn спорные_признаки_не_создают_связь() {
        // ID указывает на 42, а ник принадлежит другому персонажу.
        let roster = roster_of(&[(42, "Старое имя"), (43, "Новое имя")]);
        let catalog = CharacterCatalog::default();
        assert_eq!(roster.resolve(&evidence(Some(42), "Новое имя"), &catalog), Resolution::Conflict);
        // Неоднозначный ник тоже связи не даёт.
        let ambiguous = roster_of(&[(1, "Один"), (2, "Один")]);
        assert_eq!(ambiguous.resolve(&evidence(None, "Один"), &catalog), Resolution::Unlinked);
        // Но если ID совпал и ник этому ID не противоречит — связь есть.
        assert_eq!(
            ambiguous.resolve(&evidence(Some(1), "Один"), &catalog),
            Resolution::Linked {
                character_id: 1,
                kind: MatchKind::Id,
                renamed: false
            }
        );
        // Чужой ID неоднозначный ник не спасает.
        assert_eq!(ambiguous.resolve(&evidence(Some(3), "Один"), &catalog), Resolution::Unlinked);
    }

    #[test]
    fn ник_из_состава_подтверждает_персонажа_когда_id_неизвестен() {
        let roster = roster_of(&[(7, "Известный"), (8, "Другой")]);
        let catalog = CharacterCatalog::default();
        assert_eq!(
            roster.resolve(&evidence(None, "Известный"), &catalog),
            Resolution::Linked {
                character_id: 7,
                kind: MatchKind::Nickname,
                renamed: false
            }
        );
        // Чужой ник — связи нет.
        assert_eq!(roster.resolve(&evidence(None, "Посторонний"), &catalog), Resolution::Unlinked);
        // ID не из состава — ничем не подтверждён.
        assert_eq!(roster.resolve(&evidence(Some(999), "Посторонний"), &catalog), Resolution::Unlinked);
    }

    #[test]
    fn согласованный_игрок_связывается_по_id_и_нику() {
        // Обычный случай: ID из состава совпал, ник совпал.
        let roster = roster_with_class(&[(2069964641, "шepcть", "Друид")]);
        let catalog = catalog_of(&[(2069964641, "шepcть", "Друид")]);
        assert_eq!(
            roster.resolve(&evidence(Some(2069964641), "шepcть"), &catalog),
            Resolution::Linked {
                character_id: 2069964641,
                kind: MatchKind::Id,
                renamed: false
            }
        );
    }

    #[test]
    fn неизвестный_числовой_id_остаётся_кандидатом() {
        // ID нет ни в составе, ни в справочнике: персонаж не опознан.
        let roster = roster_with_class(&[(42, "Известный", "Воин")]);
        let catalog = catalog_of(&[(42, "Известный", "Воин")]);
        assert_eq!(
            roster.resolve(&evidence(Some(999), "Посторонний"), &catalog),
            Resolution::Unlinked
        );
    }

    #[test]
    fn id_монстра_не_связывается_с_персонажем() {
        // ID 87681 в справочнике монстров — это «Озорный лисенок», а в
        // записи под тем же номером стоит игрок «~BаD_BоY~». Персонажа с
        // таким ID в составе нет, поэтому связь не создаётся: номер из
        // чужого пространства персонажем не делает.
        let roster = roster_with_class(&[(42, "Известный", "Воин")]);
        let catalog = catalog_of(&[(42, "Известный", "Воин")]);
        assert_eq!(
            roster.resolve(&evidence(Some(87681), "~BаD_BоY~"), &catalog),
            Resolution::Unlinked
        );
    }

    #[test]
    fn монстр_не_связывается_даже_если_его_id_есть_в_составе() {
        // Вид сущности важнее номера: монстр остаётся монстром, даже если
        // его ID совпал с игровым ID персонажа из состава.
        let roster = roster_with_class(&[(36448, "NеvеrSm1l", "Оборотень")]);
        let catalog = catalog_of(&[(36448, "NеvеrSm1l", "Оборотень")]);
        assert_eq!(
            roster.resolve(
                &evidence_in(Namespace::Monster, Some(36448), "NеvеrSm1l"),
                &catalog
            ),
            Resolution::Unlinked
        );
        // Тот же самый номер, но вид — игрок: связь есть.
        assert_eq!(
            roster.resolve(&evidence(Some(36448), "NеvеrSm1l"), &catalog),
            Resolution::Linked {
                character_id: 36448,
                kind: MatchKind::Id,
                renamed: false
            }
        );
    }

    #[test]
    fn переименование_подтверждается_справочником() {
        // ID 2069964641: в составе ник «шepcть», в справочнике «пупунинг» —
        // тот же персонаж под прежним ником. Ник из таблицы совпал с
        // составом, значит, это не переименование, а обычное подтверждение.
        let roster = roster_with_class(&[(2069964641, "шepcть", "Друид")]);
        let catalog = catalog_of(&[(2069964641, "пупунинг", "Друид")]);
        assert_eq!(
            roster.resolve(&evidence(Some(2069964641), "шepcть"), &catalog),
            Resolution::Linked {
                character_id: 2069964641,
                kind: MatchKind::Id,
                renamed: false
            }
        );
        // Ника, который не знает ни состав, ни справочник: переименование,
        // класс тот же — ID остаётся главным признаком.
        assert_eq!(
            roster.resolve(&evidence(Some(2069964641), "Новый ник"), &catalog),
            Resolution::Linked {
                character_id: 2069964641,
                kind: MatchKind::Id,
                renamed: true
            }
        );
    }

    #[test]
    fn смена_класса_не_разрывает_связь() {
        // ID 2074875412: в составе «Lауlesone» и класс «Мистик», в
        // справочнике тот же ник и класс «Шаман». Класс персонаж менял —
        // это тот же человек, связь остаётся.
        let roster = roster_with_class(&[(2074875412, "Lауlesone", "Мистик")]);
        let catalog = catalog_of(&[(2074875412, "Lауlesone", "Шаман")]);
        assert_eq!(
            roster.resolve(&evidence(Some(2074875412), "Lауlesone"), &catalog),
            Resolution::Linked {
                character_id: 2074875412,
                kind: MatchKind::Id,
                renamed: false
            }
        );
    }

    #[test]
    fn переиспользованный_id_не_связывается() {
        // В составе ID 42 — «Старое имя», класс «Воин». В справочнике тот
        // же номер принадлежит другому персонажу: и ник другой, и класс
        // другой. Значит, номер занят другим человеком, и доверять ему
        // как признаку персонажа нельзя.
        let roster = roster_with_class(&[(42, "Старое имя", "Воин")]);
        let catalog = catalog_of(&[(42, "Чужое имя", "Маг")]);
        assert_eq!(
            roster.resolve(&evidence(Some(42), "Совсем третье имя"), &catalog),
            Resolution::Conflict
        );
        // Тот же класс — значит, это переименование, а не чужой персонаж.
        let same_class = catalog_of(&[(42, "Чужое имя", "Воин")]);
        assert_eq!(
            roster.resolve(&evidence(Some(42), "Совсем третье имя"), &same_class),
            Resolution::Linked {
                character_id: 42,
                kind: MatchKind::Id,
                renamed: true
            }
        );
    }

    #[test]
    fn ник_противоречащий_справочнику_не_создаёт_связь() {
        // Ник «Известный» принадлежит ID 7, а ID 5 в справочнике у другого
        // персонажа с другим классом: признаки спорят.
        let roster = roster_with_class(&[(7, "Известный", "Воин")]);
        let catalog = catalog_of(&[(5, "Другой", "Маг")]);
        assert_eq!(
            roster.resolve(&evidence(Some(5), "Известный"), &catalog),
            Resolution::Conflict
        );
        // Тот же класс — признаки не спорят, и ник подтверждает персонажа.
        let same_class = catalog_of(&[(5, "Другой", "Воин")]);
        assert_eq!(
            roster.resolve(&evidence(Some(5), "Известный"), &same_class),
            Resolution::Linked {
                character_id: 7,
                kind: MatchKind::Nickname,
                renamed: false
            }
        );
    }

    #[test]
    fn состав_записи_читается_из_clan_даже_без_ника() {
        let dir = std::env::temp_dir().join(format!("pwtool_roster_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("clan.csv");
        fs::write(&path, "id;Никнейм;Класс\n5;Воин;\n6;Лучник\n").unwrap();
        let roster = SessionRoster::from_clan(&path);
        let catalog = CharacterCatalog::default();
        assert!(roster.by_id.contains_key(&5));
        assert_eq!(roster.by_id.get(&5).unwrap().nicknames.len(), 1);
        assert!(roster.by_nick.contains_key("Лучник"));
        assert!(!roster.by_nick.contains_key(""));
        // Персонаж без ника опознаётся по ID.
        assert_eq!(
            roster.resolve(&evidence(Some(5), ""), &catalog),
            Resolution::Linked {
                character_id: 5,
                kind: MatchKind::Id,
                renamed: false
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chat_authors_link_only_by_exact_unique_nickname() {
        let dir = std::env::temp_dir().join(format!("pwtool_chat_authors_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(crate::chatextract::FILE_NAME),
            "время;тип;канал;id;автор;текст;смещение\n\
             1.5;реплика игрока;3;;Известный;сообщение;44\n\
             2.0;реплика игрока;0;;Неизвестный;сообщение;88\n",
        )
        .unwrap();
        let mut characters = Characters::default();
        characters.add(&Character {
            id: 7,
            nickname: "Известный".into(),
            ..Character::default()
        });

        let observations =
            chat_author_observations(&dir, &characters, &BTreeMap::new(), &BTreeSet::new());
        assert_eq!(observations.len(), 2);
        assert!(observations.iter().any(|o| {
            o.entity == "character"
                && o.entity_key == "7"
                && o.packet_offset == Some(44)
                && o.time == Some(1.5)
        }));
        assert!(observations.iter().any(|o| {
            o.entity == "character_candidate" && o.entity_key == "Неизвестный"
        }));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_import_uses_player_wid_and_records_stats() {
        let dir =
            std::env::temp_dir().join(format!("pwtool_snapshot_players_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("entities.csv");
        fs::write(
            &path,
            "вид;wid;id;имя;уровень;hp;max_hp;x;y;z;дистанция;count_buffs\n\
             игрок;2081098224;44;Игрок;105;3200;4000;1.25;2.50;3.75;8.5;2\n\
             моб;2081098224;44;Не персонаж;90;100;100;0;0;0;0;0\n",
        )
        .unwrap();
        let (characters, observations) = snapshot_player_data(&path, &BTreeSet::new());
        assert_eq!(characters.len(), 1);
        assert_eq!(characters[0].id, 2081098224);
        assert_eq!(characters[0].nickname, "Игрок");
        assert!(observations
            .iter()
            .any(|o| o.field == "HP" && o.value == "3200"));
        assert!(observations
            .iter()
            .any(|o| o.field == "ID объекта" && o.value == "44"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clan_name_is_inferred_only_from_a_unique_master_match() {
        let dir =
            std::env::temp_dir().join(format!("pwtool_clan_inference_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let clan = dir.join("clan.csv");
        let guilds = dir.join("guilds.csv");
        fs::write(
            &clan,
            "id;Никнейм;Должность\n7;Мастер;Мастер\n8;Участник;Рядовой\n",
        )
        .unwrap();
        fs::write(&guilds, "ID;Название;Мастер\n88;Клан-А;7\n").unwrap();
        assert_eq!(
            inferred_clan(&clan, std::slice::from_ref(&guilds)),
            ("Клан-А".to_string(), Some(88))
        );
        fs::write(&guilds, "ID;Название;Мастер\n88;Клан-А;7\n89;Клан-Б;7\n").unwrap();
        assert_eq!(
            inferred_clan(&clan, std::slice::from_ref(&guilds)),
            (String::new(), None)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rebuild_clears_aggregates_but_preserves_excluded_ids() {
        let dir = std::env::temp_dir().join(format!("pwtool_rebuild_clear_{}", std::process::id()));
        let base_dir = dir.join("base");
        fs::create_dir_all(&base_dir).unwrap();
        if !crate::sqlite::available() {
            let _ = fs::remove_dir_all(&dir);
            return;
        }
        let mut initial = Database::default();
        initial.characters.add(&Character {
            id: 123,
            nickname: "Удалённый".into(),
            ..Character::default()
        });
        initial.facts.add(&Fact {
            kind: "старый факт".into(),
            key: "1".into(),
            value: 10.0,
            unit: String::new(),
            seen: 1,
        });
        initial.save_to(&base_dir).expect("начальные данные");
        crate::base::Base::open(&base_dir)
            .expect("база")
            .delete_character(123)
            .expect("исключение");
        let recording = dir.join("recording");
        fs::create_dir_all(&recording).unwrap();
        fs::write(
            recording.join("clan.csv"),
            "id;Никнейм;Титул;Уровень;Класс;Должность;Доблесть\n\
             123;Повреждённый;Титул;96;Воин;Рядовой;0\n\
             7;Обычный;Титул;90;Маг;Рядовой;10\n",
        )
        .unwrap();

        rebuild_from_dirs(&[recording], &base_dir).expect("пересборка");

        let rebuilt = Database::load_from(&base_dir);
        assert!(!rebuilt.characters.by_id.contains_key(&123));
        assert!(rebuilt.characters.by_id.contains_key(&7));
        assert!(rebuilt.facts.by_id.is_empty());
        let store = crate::base::Base::open(&base_dir).expect("база после пересборки");
        assert!(store
            .excluded_character_ids()
            .expect("список исключений")
            .contains(&123));
        assert!(store
            .observations_of("character", "123")
            .expect("наблюдения исключённого")
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_key_depends_on_content_not_path() {
        let dir = std::env::temp_dir().join(format!("pwtool_db_key_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("s2c.bin"), "поток".as_bytes()).unwrap();
        let k1 = record_key(&dir);
        // Тот же поток в другой папке — тот же ключ.
        let other = dir.join("другая");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("s2c.bin"), "поток".as_bytes()).unwrap();
        assert_eq!(k1, record_key(&other));
        // Другой поток — другой ключ.
        fs::write(other.join("s2c.bin"), "другой".as_bytes()).unwrap();
        assert_ne!(k1, record_key(&other));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absorb_twice_changes_nothing() {
        let root = std::env::temp_dir().join(format!("pwtool_db_abs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let rec = root.join("запись");
        let base = root.join("база");
        fs::create_dir_all(&rec).unwrap();
        fs::create_dir_all(&base).unwrap();
        fs::write(rec.join("s2c.bin"), "поток".as_bytes()).unwrap();
        fs::write(rec.join("c2s.bin"), "ответ".as_bytes()).unwrap();
        // Таблица клана: один персонаж.
        let clan = rec.join("clan.csv");
        csv::write(
            &clan,
            &[
                "id".to_string(),
                "Никнейм".to_string(),
                "Титул".to_string(),
                "Уровень".to_string(),
                "Класс".to_string(),
                "Должность".to_string(),
                "Доблесть".to_string(),
            ],
            &[vec![
                "1".into(),
                "Вася".into(),
                "Т".into(),
                "50".into(),
                "Маг".into(),
                "Рядовой".into(),
                "10".into(),
            ]],
        )
        .unwrap();
        let m1 = absorb_into(&rec, None, &base).unwrap();
        assert!(!m1.skipped);
        assert_eq!(m1.new_characters, 1);
        // Второй раз — ничего не добавляем.
        let m2 = absorb_into(&rec, None, &base).unwrap();
        assert!(m2.skipped);
        assert_eq!(m2.new_characters, 0);
        assert_eq!(m2.total_characters, 1);
        let _ = fs::remove_dir_all(&root);
    }

    /// Запись с отметкой «не вносить в базу» не поглощается даже при пересборке.
    #[test]
    fn marked_recording_never_enters_base() {
        let root = std::env::temp_dir().join(format!("pwtool_db_nobase_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let rec = root.join("запись");
        let base = root.join("база");
        fs::create_dir_all(&rec).unwrap();
        fs::create_dir_all(&base).unwrap();
        fs::write(rec.join("s2c.bin"), "поток".as_bytes()).unwrap();
        assert!(!marked_no_base(&rec));
        set_marked_no_base(&rec, true).unwrap();
        assert!(marked_no_base(&rec));
        let m = absorb_into(&rec, None, &base).unwrap();
        assert!(m.excluded, "отметка должна исключать запись");
        assert_eq!(m.new_characters, 0);
        // Снятая отметка возвращает обычное поведение.
        set_marked_no_base(&rec, false).unwrap();
        assert!(!marked_no_base(&rec));
        let m2 = absorb_into(&rec, None, &base).unwrap();
        assert!(!m2.excluded);
        let _ = fs::remove_dir_all(&root);
    }

    /// Происхождение из файла `.provenance` доходит до базы SQLite.
    #[test]
    fn происхождение_попадает_в_sqlite() {
        if !crate::sqlite::available() {
            return;
        }
        let root = std::env::temp_dir().join(format!("pwtool_db_prov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let rec = root.join("запись");
        let base = root.join("база");
        fs::create_dir_all(&rec).unwrap();
        fs::create_dir_all(&base).unwrap();
        fs::write(rec.join("s2c.bin"), "поток".as_bytes()).unwrap();
        csv::write(
            &rec.join("clan.csv"),
            &[
                "id".to_string(),
                "Никнейм".to_string(),
                "Уровень".to_string(),
            ],
            &[vec!["42".into(), "Страж".into(), "50".into()]],
        )
        .unwrap();
        // Файл происхождения: смещение 100, длина 4, пакет 7 со смещением 90.
        fs::write(
            rec.join("clan.provenance"),
            "поля=id;Никнейм;Уровень\nпоток=s2c\nстрок=1\n100:4:7:90;120:12:7:90;140:2:7:90\n",
        )
        .unwrap();

        let m = absorb_into(&rec, None, &base).unwrap();
        assert!(!m.skipped);
        assert_eq!(m.new_observations, 3, "три поля персонажа с происхождением");

        let store = crate::base::Base::open(&base).expect("открытие базы");
        let rows = store.observations_of("character", "42").expect("чтение");
        assert_eq!(rows.len(), 3);
        let nick = rows
            .iter()
            .find(|r| r.observation.field == "Никнейм")
            .expect("никнейм");
        assert_eq!(nick.observation.value, "Страж");
        assert_eq!(nick.observation.offset, Some(120));
        assert_eq!(nick.observation.length, Some(12));
        assert_eq!(nick.observation.packet_id, Some(7));
        assert_eq!(nick.observation.packet_offset, Some(90));
        assert_eq!(nick.observation.parser, "tables.clan");
        // Персонаж при этом попал и в каноническую таблицу.
        let chars = store.characters().expect("персонажи");
        assert!(chars.contains_key(&42));
        let _ = fs::remove_dir_all(&root);
    }

    /// Если файла происхождения нет, значения всё равно попадают в базу —
    /// просто без привязки к пакету.
    #[test]
    fn без_файла_происхождения_данные_сохраняются() {
        if !crate::sqlite::available() {
            return;
        }
        let root = std::env::temp_dir().join(format!("pwtool_db_noprov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let rec = root.join("запись");
        let base = root.join("база");
        fs::create_dir_all(&rec).unwrap();
        fs::create_dir_all(&base).unwrap();
        fs::write(rec.join("s2c.bin"), "поток".as_bytes()).unwrap();
        csv::write(
            &rec.join("clan.csv"),
            &["id".to_string(), "Никнейм".to_string()],
            &[vec!["7".into(), "Маг".into()]],
        )
        .unwrap();
        let m = absorb_into(&rec, None, &base).unwrap();
        assert_eq!(m.new_observations, 2);
        let store = crate::base::Base::open(&base).expect("открытие базы");
        let rows = store.observations_of("character", "7").expect("чтение");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.observation.packet_id.is_none()));
        let _ = fs::remove_dir_all(&root);
    }
}
