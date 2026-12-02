// Общая база данных PWtool: накопительная, а не «перезапись разбором».
//
// Идея: каждая расшифровка приносит новые сведения — персонажей, гильдии,
// монстров, факты боя. Раньше эти сведения жили в разборе конкретной записи
// и терялись вместе с ней. Теперь всё собирается в одну базу рядом с
// записями, и база только растёт:
//
//   <корень>\PWtool\База\
//     персонажи.csv     id;Никнейм;Класс;Клан;Уровень;Должность;Доблесть;Записей
//     гильдии.csv       id;Название;Участников;Записей
//     монстры.csv       id;Имя;Группа;Уровень;ХП;Записей
//     факты.csv         Вид;Ключ;Значение;Единица;Записей
//     summary.txt       сводка: что собрано и откуда
//
// Правила накопления:
//   * персонажи сливаются по `id` — ник и класс уточняются, но не затираются;
//   * ник не является ключом: в игре встречаются омофоны (кириллические
//     «Х» и латинские «X» выглядят одинаково), поэтому сливать по имени
//     нельзя;
//   * каждый факт хранит, из скольких записей он собран, — видно, что
//     подтверждено повторно, а что встретилось один раз.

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
/// Файл монстров.
pub const MONSTERS: &str = "монстры.csv";
/// Файл фактов.
pub const FACTS: &str = "факты.csv";
/// Сводка по базе.
pub const SUMMARY: &str = "summary.txt";
/// Список записей, уже поглощённых в базу.
///
/// Нужен, чтобы повторный разбор одной и той же записи не удваивал урон:
/// факты суммируются, поэтому без этого списка база росла бы от каждого
/// повторного разбора.
pub const ABSORBED: &str = "поглощённые.txt";

/// Папка базы внутри рабочего пространства.
pub fn dir() -> PathBuf {
    workspace::root().join(DIR)
}

/// Создать папку базы, если её нет.
pub fn ensure_dir() -> PathBuf {
    workspace::ensure_dir(&dir())
}

/// Путь к файлу базы.
pub fn path(name: &str) -> PathBuf {
    ensure_dir().join(name)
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

    /// Пустая ли база.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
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

    /// Пустая ли база.
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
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
    /// Персонажей всего.
    pub total_characters: usize,
    /// Гильдий всего.
    pub total_guilds: usize,
    /// Фактов всего.
    pub total_facts: usize,
    /// Запись уже была поглощена ранее — ничего не изменилось.
    pub skipped: bool,
}

impl Merge {
    /// Короткая строка для журнала.
    pub fn summary(&self) -> String {
        if self.skipped {
            return format!(
                "база: запись уже учтена ({} персонажей, {} гильдий, {} фактов)",
                self.total_characters, self.total_guilds, self.total_facts
            );
        }
        format!(
            "база: +{} персонажей ({} всего), +{} гильдий ({} всего), +{} фактов ({} всего)",
            self.new_characters,
            self.total_characters,
            self.new_guilds,
            self.total_guilds,
            self.new_facts,
            self.total_facts
        )
    }
}

impl Database {
    /// Загрузить базу с диска.
    pub fn load() -> Self {
        Database::load_from(&ensure_dir())
    }

    /// Загрузить базу из указанной папки.
    pub fn load_from(dir: &Path) -> Self {
        Database {
            characters: Characters::load(&dir.join(CHARACTERS)),
            guilds: Guilds::load(&dir.join(GUILDS)),
            facts: Facts::load(&dir.join(FACTS)),
        }
    }

    /// Сохранить базу на диск и обновить сводку.
    pub fn save(&self) -> Result<(), String> {
        self.save_to(&ensure_dir())
    }

    /// Сохранить базу в указанную папку.
    pub fn save_to(&self, dir: &Path) -> Result<(), String> {
        let _ = fs::create_dir_all(dir);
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
/// Колонки: ID, Название, Участников, Поле2.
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
fn record_key(dir: &Path) -> Option<String> {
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
            return None;
        };
        feed(&data);
    }
    Some(format!("{:016x}", h))
}

/// Прочитать список уже поглощённых записей.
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
    let mut db = Database::load_from(base);
    let before_c = db.characters.len();
    let before_g = db.guilds.len();
    let before_f = db.facts.len();

    // Повторный разбор той же записи ничего не должен добавлять: факты
    // суммируются, и без этой проверки урон в базе удваивался бы.
    let mut absorbed = load_absorbed(base);
    let key = record_key(dir);
    if let Some(k) = key.as_ref() {
        if absorbed.iter().any(|x| x == k) {
            return Ok(Merge {
                new_characters: 0,
                new_guilds: 0,
                new_facts: 0,
                total_characters: db.characters.len(),
                total_guilds: db.guilds.len(),
                total_facts: db.facts.len(),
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
    for t in &tables {
        let clan = t.join("clan.csv");
        if clan.is_file() {
            for c in characters_from_clan(&clan, "") {
                db.characters.add(&c);
            }
        }
        let guilds = t.join("guilds.csv");
        if guilds.is_file() {
            for g in guilds_from_table(&guilds) {
                db.guilds.add(&g);
            }
        }
    }

    if let Some(a) = a {
        for f in facts_from_damage(a) {
            db.facts.add(&f);
        }
    }

    let merge = Merge {
        new_characters: db.characters.len() - before_c,
        new_guilds: db.guilds.len() - before_g,
        new_facts: db.facts.len() - before_f,
        total_characters: db.characters.len(),
        total_guilds: db.guilds.len(),
        total_facts: db.facts.len(),
        skipped: false,
    };
    db.save_to(base)?;
    // Запоминаем запись, чтобы повторный разбор её не поглощал снова.
    if let Some(k) = key {
        if !absorbed.iter().any(|x| *x == k) {
            absorbed.push(k);
        }
        save_absorbed(base, &absorbed)?;
    }
    Ok(merge)
}

/// Пересобрать базу по всем записям: полный проход по `PWtool\Записи`.
///
/// Нужен после того, как структура папок изменилась, — чтобы старые записи
/// тоже попали в базу.
pub fn rebuild_from_recordings() -> Result<(Merge, usize), String> {
    let mut db = Database::default();
    let mut count = 0usize;
    for s in crate::sessions::list() {
        count += 1;
        let mut tables = vec![s.dir.clone()];
        let sub = s.tables_dir();
        if sub.is_dir() {
            tables.push(sub);
        }
        for t in &tables {
            let clan = t.join("clan.csv");
            if clan.is_file() {
                for c in characters_from_clan(&clan, "") {
                    db.characters.add(&c);
                }
            }
            let guilds = t.join("guilds.csv");
            if guilds.is_file() {
                for g in guilds_from_table(&guilds) {
                    db.guilds.add(&g);
                }
            }
        }
        let damage = crate::damage::analyze_dir(&s.dir).ok();
        if let Some(a) = damage.as_ref() {
            for f in facts_from_damage(a) {
                db.facts.add(&f);
            }
        }
    }
    let merge = Merge {
        new_characters: db.characters.len(),
        new_guilds: db.guilds.len(),
        new_facts: db.facts.len(),
        total_characters: db.characters.len(),
        total_guilds: db.guilds.len(),
        total_facts: db.facts.len(),
        skipped: false,
    };
    db.save()?;
    // Полная пересборка: список поглощённых записей тоже пересобирается,
    // иначе после пересборки записи считались бы «уже учтёнными».
    let mut keys: Vec<String> = Vec::new();
    for s in crate::sessions::list() {
        if let Some(k) = record_key(&s.dir) {
            if !keys.iter().any(|x| *x == k) {
                keys.push(k);
            }
        }
    }
    save_absorbed(&ensure_dir(), &keys)?;
    Ok((merge, count))
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let k1 = record_key(&dir).unwrap();
        // Тот же поток в другой папке — тот же ключ.
        let other = dir.join("другая");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("s2c.bin"), "поток".as_bytes()).unwrap();
        assert_eq!(k1, record_key(&other).unwrap());
        // Другой поток — другой ключ.
        fs::write(other.join("s2c.bin"), "другой".as_bytes()).unwrap();
        assert_ne!(k1, record_key(&other).unwrap());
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
}
