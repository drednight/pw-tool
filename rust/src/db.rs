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

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::actions::read_csv;
use crate::csv;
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
    /// Уровень.
    pub level: String,
    /// Должность в клане.
    pub post: String,
    /// Доблесть.
    pub merit: String,
    /// Сколько записей подтвердили этого персонажа.
    pub seen: usize,
}

impl Character {
    /// Новое значение лучше старого, если оно не пустое.
    fn take(&mut self, other: &Character) {
        if !other.nickname.is_empty() {
            self.nickname = other.nickname.clone();
        }
        if !other.class.is_empty() {
            self.class = other.class.clone();
        }
        if !other.clan.is_empty() {
            self.clan = other.clan.clone();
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
    }
}

/// Всё дерево персонажей: id → запись.
#[derive(Clone, Debug, Default)]
pub struct Characters {
    pub by_id: BTreeMap<u32, Character>,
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
                    level: get(c_level),
                    post: get(c_post),
                    merit: get(c_merit),
                    seen,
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
    pub seen: usize,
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
            book.by_id.insert(
                id,
                Guild {
                    id,
                    name: get(Some(c_name)),
                    members: get(c_members),
                    seen: get(c_seen).parse::<usize>().unwrap_or(0),
                },
            );
        }
        book
    }

    /// Записать базу в файл.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let header: Vec<String> = ["id", "Название", "Участников", "Записей"]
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
                    g.seen.to_string(),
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
                old.seen += 1;
                false
            }
            None => {
                let mut first = g.clone();
                first.seen = 1;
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
        let (Some(c_kind), Some(c_key), Some(c_value)) =
            (col("Вид"), col("Ключ"), col("Значение"))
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
}

impl Merge {
    /// Короткая строка для журнала.
    pub fn summary(&self) -> String {
        if self.skipped {
            return format!(
                "база: запись уже учтена ({} персонажей, {} гильдий, {} фактов, {} наблюдений)",
                self.total_characters,
                self.total_guilds,
                self.total_facts,
                self.total_observations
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
        Database::load_from(&ensure_dir())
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
pub fn characters_from_clan(path: &Path, clan: &str) -> Vec<Character> {
    let mut out = Vec::new();
    let Ok((header, rows)) = read_csv(path) else {
        return out;
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
        return out;
    };
    let c_class = col("Класс");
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
            clan: clan.to_string(),
            level: get(c_level),
            post: get(c_post),
            merit: get(c_merit),
            seen: 0,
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
            seen: 0,
        });
    }
    out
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
) -> Vec<crate::base::Observation> {
    let Ok((header, rows)) = read_csv(path) else {
        return Vec::new();
    };
    let col = |name: &str| header.iter().position(|h| h.trim() == name);
    let (Some(c_id), Some(c_nick)) = (col("id"), col("Никнейм")) else {
        return Vec::new();
    };
    // Поля персонажа, которые кладём в базу: имя и всё, что о нём известно.
    let tracked: [(&str, Option<usize>); 7] = [
        ("id", Some(c_id)),
        ("Никнейм", Some(c_nick)),
        ("Титул", col("Титул")),
        ("Уровень", col("Уровень")),
        ("Класс", col("Класс")),
        ("Должность", col("Должность")),
        ("Доблесть", col("Доблесть")),
    ];
    table_observations(
        &rows,
        prov,
        stream,
        "tables.clan",
        "character",
        c_id,
        &tracked,
    )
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
            let (off, len, pid, poff) = prov
                .and_then(|p| p.at(r, c))
                .unwrap_or((-1, -1, -1, -1));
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
    let tracked: [(&str, Option<usize>); 5] = [
        ("ID", Some(c_id)),
        ("Название", Some(c_name)),
        ("Участников", col("Участников")),
        ("Ранг", col("Ранг")),
        ("Мастер", col("Мастер")),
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
    let mut db = Database::load_from(base);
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
            let (tc, tg, tf, to, _) = store
                .as_ref()
                .and_then(|b| b.counts().ok())
                .unwrap_or((db.characters.len(), db.guilds.len(), db.facts.len(), 0, 0));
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
    for name in ["clan", "guilds"] {
        let mut chosen: Option<(bool, Vec<crate::base::Observation>)> = None;
        for t in &tables {
            let has_prov = t.join(format!("{}.provenance", name)).is_file();
            let csv = t.join(format!("{}.csv", name));
            if !csv.is_file() {
                continue;
            }
            let obs = if name == "clan" {
                for c in characters_from_clan(&csv, "") {
                    db.characters.add(&c);
                }
                let prov = Provenance::load(&t.join("clan.provenance"));
                clan_observations(&csv, prov.as_ref(), "s2c")
            } else {
                for g in guilds_from_table(&csv) {
                    db.guilds.add(&g);
                }
                let prov = Provenance::load(&t.join("guilds.provenance"));
                guild_observations(&csv, prov.as_ref(), "s2c")
            };
            let better = match &chosen {
                None => true,
                Some((was_prov, _)) => has_prov && !was_prov,
            };
            if better {
                chosen = Some((has_prov, obs));
            }
        }
        if let Some((_, obs)) = chosen {
            observations.extend(obs);
        }
    }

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
    };
    db.save_to(base)?;
    // Запоминаем запись, чтобы повторный разбор её не поглощал снова.
    if !absorbed.iter().any(|x| *x == key) {
        absorbed.push(key.clone());
    }
    save_absorbed(base, &absorbed)?;
    // Происхождение — в SQLite: там оно и живёт вместе с базой.
    if !observations.is_empty() {
        if let Ok(store) = crate::base::Base::open(base) {
            let name = dir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let sid = store.session_id(&key, dir, &name)?;
            let ids = store.add_observations(sid, &observations)?;
            for (kind, fkey, hit_idx) in &fact_sources {
                // Факты боя собираются из ударов: связываем их.
                if let Some(obs_id) = ids.get(hit_base + hit_idx) {
                    store.link_fact_sources(kind, fkey, &[*obs_id])?;
                }
            }
        }
    }
    Ok(merge)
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
    // Пути записей, которые база уже знает: их надо пересобрать тоже.
    let mut known: Vec<std::path::PathBuf> = Vec::new();
    if let Ok(store) = crate::base::Base::open(&base) {
        for (_key, path, _name) in store.sessions()? {
            if path.is_empty() {
                continue;
            }
            let p = std::path::PathBuf::from(&path);
            if p.is_dir() && !known.iter().any(|x| *x == p) {
                known.push(p);
            }
        }
    }
    // Записи из папки записей плюс те, что помнит база.
    let mut dirs: Vec<std::path::PathBuf> = crate::sessions::list()
        .into_iter()
        .map(|s| s.dir)
        .collect();
    for p in known {
        if !dirs.iter().any(|x| *x == p) {
            dirs.push(p);
        }
    }
    rebuild_from_dirs(&dirs, &base)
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
    // Чистим то, что собирается заново: наблюдения, их связи и записи.
    // Канонические таблицы (персонажи, гильдии, факты) перезапишутся сами.
    if let Ok(store) = crate::base::Base::open(base) {
        store.clear_observations()?;
        store.clear_sessions()?;
    }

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

    /// Обе схемы `guilds.csv` читаются одинаково.
    ///
    /// Старая схема: `ID;Название;Участников;Поле2`.
    /// Новая: `Сцена;ID;Название;Участников;Фонд;Ранг;Мастер`.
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
            "Сцена;ID;Название;Участников;Фонд;Ранг;Мастер\n449093;6;Murr;193;25919;1;7760769\n\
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
            seen: 0
        }));
        assert!(!g.add(&Guild {
            id: 5,
            name: "Order".into(),
            members: "201".into(),
            seen: 0
        }));
        assert_eq!(g.len(), 1);
        assert_eq!(g.by_id.get(&5).unwrap().members, "201");
        assert_eq!(g.by_id.get(&5).unwrap().seen, 2);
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
                vec!["1".into(), "Вася".into(), "Т".into(), "50".into(), "Маг".into(), "Рядовой".into(), "10".into()],
                vec!["0".into(), "Худший".into(), "Т".into(), "1".into(), "Воин".into(), "Рядовой".into(), "0".into()],
            ],
        )
        .unwrap();
        let list = characters_from_clan(&path, "Клан");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].nickname, "Вася");
        assert_eq!(list[0].clan, "Клан");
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
