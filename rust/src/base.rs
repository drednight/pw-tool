// Постоянная база PWtool: SQLite вместо набора CSV.
//
// Раньше база была набором CSV-файлов в `PWtool\База\`. Это работало, но
// файл нельзя было открыть из программы безопасно: нельзя было обновить
// часть данных, показать, откуда взялось конкретное значение, и нельзя было
// расти неограниченно, не переписывая всё целиком. Теперь база — один файл
// `pwtool.db`, а CSV остались только как выгрузка для внешних программ.
//
// Что лежит в базе:
//   * `sessions`     — записи (папки разборов), из которых собраны данные;
//   * `observations` — каждое отдельное значение вместе с его происхождением:
//                      каким парсером получено, из какой записи, из какого
//                      пакета GNET и по какому смещению в потоке;
//   * `characters`   — канонические персонажи;
//   * `guilds`       — канонические гильдии;
//   * `facts`        — канонические факты (урон, удары и т.п.).
//   * `skills`, `skill_strings`, `skill_names` — каталог навыков, локализация
//                                               и подписи с источником;
//   * `monsters`     — каталог монстров.
//
// Происхождение — главное отличие от прежней базы: по любому значению можно
// сказать, откуда оно взялось, и открыть нужное место в потоке.
//
// Схема помечена версией в `PRAGMA user_version`: при изменении структуры
// версия поднимается, и миграция выполняется по шагам.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::sqlite::{Conn, Value};

/// Имя файла базы в папке базы.
pub const DB_FILE: &str = "pwtool.db";
/// Текущая версия схемы.
pub const SCHEMA_VERSION: i64 = 6;

/// Строка каталога названий умений с уровнем достоверности и источником.
#[derive(Clone, Debug)]
pub struct SkillNameRow {
    pub id: u32,
    pub name: String,
    pub source: String,
    pub status: String,
    pub priority: i64,
    pub source_id: u32,
}

/// Исходная ссылка навыка на ресурс графики. Имя ресурса не обязательно
/// является именно UI-иконкой, поэтому сопоставление с atlas всегда кандидат.
#[derive(Clone, Debug)]
pub struct SkillIconRef {
    pub id: u32,
    pub name: String,
    pub icon: String,
    pub pack: String,
}

// ─────────────────────────────── наблюдения ───────────────────────────────

/// Откуда взялось значение: парсер, запись, пакет и смещение.
///
/// Это ровно тот след, который нужен, чтобы проверить число «своими
/// руками»: парсер говорит, КАК значение получено, запись — ОТКУДА,
/// пакет и смещение — ГДЕ именно в потоке.
#[derive(Clone, Debug, Default)]
pub struct Observation {
    /// Парсер: `tables.clan`, `tables.guilds`, `damage`.
    pub parser: String,
    /// Что за объект: `character`, `guild`, `hit`, `fact`.
    pub entity: String,
    /// Ключ объекта: id персонажа, id гильдии, номер удара или `вид:ключ`.
    pub entity_key: String,
    /// Имя поля: `Никнейм`, `Класс`, `Участников`, `урон` и т.п.
    pub field: String,
    /// Значение текстом.
    pub value: String,
    /// Значение числом — если поле числовое.
    pub num: Option<f64>,
    /// Единица измерения.
    pub unit: String,
    /// Поток: `s2c` или `c2s`.
    pub stream: String,
    /// Тип пакета GNET.
    pub packet_id: Option<i64>,
    /// Смещение пакета в потоке.
    pub packet_offset: Option<i64>,
    /// Длина пакета целиком.
    pub packet_len: Option<i64>,
    /// Смещение самого значения в потоке.
    pub offset: Option<i64>,
    /// Длина значения в байтах.
    pub length: Option<i64>,
    /// Секунда от начала записи — если привязка к pcap есть.
    pub time: Option<f64>,
    /// Навык удара — только для `hit`.
    pub skill: Option<i64>,
    /// Цель удара — только для `hit`.
    pub target: Option<i64>,
    /// Направление удара: 0 — исходящий, 1 — входящий, 2 — не определён.
    pub direction: Option<i64>,
}

/// Наблюдение вместе с данными записи, из которой оно получено.
#[derive(Clone, Debug, Default)]
pub struct ObservationRow {
    pub observation: Observation,
    /// Имя записи (папки разбора).
    pub session: String,
    /// Путь к записи.
    pub path: String,
    /// Ключ записи (хеш потоков).
    pub session_key: String,
}

#[derive(Clone, Debug, Default)]
pub struct CharacterFieldValue {
    pub character_id: u32,
    pub field: String,
    pub value: String,
}

#[derive(Clone, Debug, Default)]
pub struct MeritObservation {
    pub character_id: u32,
    pub value: String,
    pub session: String,
}

#[derive(Clone, Debug, Default)]
pub struct GuildUnityObservation {
    pub guild_id: u32,
    pub value: String,
    pub session: String,
}

/// Событие гильдии из пакета 4505.
#[derive(Clone, Debug, Default)]
pub struct GuildEventRow {
    pub session: String,
    pub character_id: u32,
    pub second_id: u32,
    pub guild_id: u32,
    pub event: u32,
    pub kind: u32,
    pub nickname: String,
}

/// Запись дипломатии/атрибутов гильдии из пакета 851.
#[derive(Clone, Debug, Default)]
pub struct DiplomacyRow {
    pub session: String,
    pub number: u32,
    pub kind: u32,
    pub value: u32,
    pub guild_name: String,
}

/// Как персонаж сопоставлен с сущностями из таблиц записей.
#[derive(Clone, Debug, Default)]
pub struct CharacterLink {
    pub character_id: u32,
    /// Сколько связей подтверждено игровым ID из состава записи.
    pub by_id: usize,
    /// Сколько связей подтверждено ником из состава записи.
    pub by_nickname: usize,
    /// Сколько связей оказались спорными: ID и ник указывали на разных
    /// персонажей, поэтому связь не создана.
    pub conflicts: usize,
}

// ─────────────────────────────── сама база ───────────────────────────────

/// Открытая база.
pub struct Base {
    conn: Conn,
    path: PathBuf,
}

#[derive(Clone, Debug, Default)]
pub struct DatabaseImportReport {
    pub added_sessions: usize,
    pub duplicate_sessions: usize,
    pub added_observations: usize,
    pub added_characters: usize,
    pub added_guilds: usize,
    pub added_facts: usize,
    pub conflicts: Vec<String>,
    pub conflict_count: usize,
    pub unmerged_facts: usize,
}

fn record_import_conflicts(
    report: &mut DatabaseImportReport,
    source: &str,
    table: &str,
    rows: Vec<Vec<Value>>,
) {
    for row in rows {
        report.conflict_count += 1;
        if report.conflicts.len() < 1000 {
            report.conflicts.push(format!(
                "{} [{}:{}] {}: {} -> {}",
                source,
                table,
                row.first().map(Value::as_text).unwrap_or_default(),
                row.get(1).map(Value::as_text).unwrap_or_default(),
                row.get(2).map(Value::as_text).unwrap_or_default(),
                row.get(3).map(Value::as_text).unwrap_or_default()
            ));
        }
    }
}

impl Base {
    /// Открыть базу в папке, создав её при необходимости.
    ///
    /// Если базы ещё нет, но рядом лежат старые CSV-файлы, они один раз
    /// переносятся в SQLite — иначе накопленное за прошлые дни пропало бы.
    pub fn open(dir: &Path) -> Result<Base, String> {
        fs::create_dir_all(dir).map_err(|e| format!("нет папки {}: {}", dir.display(), e))?;
        let path = dir.join(DB_FILE);
        let existed = path.exists();
        let conn = Conn::open(&path)?;
        let base = Base { conn, path };
        base.ensure_schema()?;
        base.backfill_guild_icons()?;
        base.backfill_guild_ids()?;
        if !existed {
            base.migrate_legacy(dir)?;
        }
        Ok(base)
    }

    /// Заполнить иконки гильдий, у которых их ещё нет (в том числе после миграции).
    fn backfill_guild_icons(&self) -> Result<(), String> {
        let rows = self
            .conn
            .query("select id from guilds where trim(icon) = ''", &[])?;
        for row in rows {
            let Some(id) = row[0].as_i64().filter(|v| *v > 0) else {
                continue;
            };
            let icon = crate::iconlists::guild_frames(id as u32);
            if icon.is_empty() {
                continue;
            }
            self.conn.query(
                "update guilds set icon = ? where id = ?",
                &[Value::Text(icon), Value::Int(id)],
            )?;
        }
        Ok(())
    }

    /// Заполнить ID гильдии там, где известно только название и оно однозначно.
    fn backfill_guild_ids(&self) -> Result<(), String> {
        for table in ["characters", "clan"] {
            self.conn.exec(&format!(
                "update {table}
                 set guild_id = (
                    select g.id from guilds g where g.name = {table}.guild_name
                 )
                 where (guild_id is null or guild_id = 0)
                   and guild_name <> ''
                   and (select count(*) from guilds g where g.name = {table}.guild_name) = 1",
                table = table
            ))?;
        }
        Ok(())
    }

    /// Путь к файлу базы.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Перевести старую схему на новую без потери данных.
    ///
    /// Раньше `characters` означала участников клана. Теперь это `clan`,
    /// а `characters` — все встреченные персонажи. У гильдий вместо счётчика
    /// `seen` хранятся кадры иконки.
    fn migrate_schema(&self) -> Result<(), String> {
        let names = self.table_names()?;
        let has = |n: &str| names.iter().any(|x| x == n);
        if has("characters") && self.column_exists("characters", "clan") {
            self.conn.exec(
                "create table clan_new (
                    id integer primary key,
                    nickname text not null default '',
                    class text not null default '',
                    guild_id integer,
                    guild_name text not null default '',
                    level text not null default '',
                    post text not null default '',
                    merit text not null default ''
                 );
                 insert into clan_new(id, nickname, class, guild_id, guild_name, level, post, merit)
                    select id, nickname, class, null, clan, level, post, merit from characters;
                 drop table characters;
                 alter table clan_new rename to clan;",
            )?;
            self.conn.exec(
                "create table if not exists characters (
                    id integer primary key,
                    nickname text not null default '',
                    class text not null default '',
                    guild_id integer,
                    guild_name text not null default '',
                    previous_nickname text not null default '',
                    previous_class text not null default '',
                    seen integer not null default 0
                 );
                 insert or ignore into characters(
                    id, nickname, class, guild_id, guild_name,
                    previous_nickname, previous_class, seen)
                    select id, nickname, class, guild_id, guild_name, '', '', 0 from clan;",
            )?;
        }
        if has("guilds") && self.column_exists("guilds", "seen") {
            self.conn.exec(
                "create table guilds_new (
                    id integer primary key,
                    name text not null default '',
                    members text not null default '',
                    icon text not null default ''
                 );
                 insert into guilds_new(id, name, members, icon)
                    select id, name, members, '' from guilds;
                 drop table guilds;
                 alter table guilds_new rename to guilds;",
            )?;
        }
        Ok(())
    }

    fn table_names(&self) -> Result<Vec<String>, String> {
        let rows = self
            .conn
            .query("select name from sqlite_master where type = 'table'", &[])?;
        Ok(rows.into_iter().map(|r| r[0].as_text()).collect())
    }

    fn column_exists(&self, table: &str, column: &str) -> bool {
        self.conn
            .query(&format!("pragma table_info({})", table), &[])
            .map(|rows| rows.iter().any(|r| r[1].as_text() == column))
            .unwrap_or(false)
    }

    /// Создать таблицы, если их ещё нет, и обновить версию схемы.
    fn ensure_schema(&self) -> Result<(), String> {
        self.migrate_schema()?;
        self.conn.exec(
            "create table if not exists meta (
                key text primary key,
                value text not null
             );
             create table if not exists sessions (
                id integer primary key autoincrement,
                key text not null default '' unique,
                path text not null default '',
                name text not null default '',
                absorbed_at text not null default ''
             );
             create table if not exists clan (
                id integer primary key,
                nickname text not null default '',
                class text not null default '',
                guild_id integer,
                guild_name text not null default '',
                level text not null default '',
                post text not null default '',
                merit text not null default ''
             );
             create table if not exists characters (
                id integer primary key,
                nickname text not null default '',
                class text not null default '',
                guild_id integer,
                guild_name text not null default '',
                previous_nickname text not null default '',
                previous_class text not null default '',
                seen integer not null default 0
             );
             create table if not exists excluded_characters (
                id integer primary key,
                excluded_at text not null default ''
             );
             create table if not exists guilds (
                id integer primary key,
                name text not null default '',
                members text not null default '',
                icon text not null default ''
             );
             create table if not exists guild_events (
                id integer primary key autoincrement,
                session_id integer not null,
                character_id integer not null default 0,
                second_id integer not null default 0,
                guild_id integer not null default 0,
                event integer not null default 0,
                kind integer not null default 0,
                nickname text not null default ''
             );
             create table if not exists diplomacy (
                id integer primary key autoincrement,
                session_id integer not null,
                number integer not null default 0,
                kind integer not null default 0,
                value integer not null default 0,
                guild_name text not null default ''
             );
             create table if not exists facts (
                kind text not null,
                key text not null,
                value real not null default 0,
                unit text not null default '',
                seen integer not null default 0,
                primary key (kind, key)
             );
             create table if not exists observations (
                id integer primary key autoincrement,
                session_id integer not null,
                parser text not null,
                entity text not null,
                entity_key text not null,
                field text not null,
                value text not null default '',
                num real,
                unit text not null default '',
                stream text not null default '',
                packet_id integer,
                packet_offset integer,
                packet_len integer,
                offset integer,
                length integer,
                time real,
                skill integer,
                target integer,
                direction integer
             );
             create table if not exists fact_sources (
                fact_kind text not null,
                fact_key text not null,
                observation_id integer not null,
                primary key (fact_kind, fact_key, observation_id)
             );
             create table if not exists skills (
                id integer primary key,
                id_hex text not null default '',
                name_rus text not null default '',
                name_en text not null default '',
                name_raw text not null default '',
                icon text not null default '',
                icon_pack text not null default '',
                hits integer not null default 0,
                total_damage integer not null default 0,
                known_name integer not null default 0,
                known_icon integer not null default 0,
                sources text not null default '',
                name_str text not null default ''
             );
             create table if not exists skill_strings (
                id integer primary key,
                network_id integer,
                name_rus text not null default '',
                desc_rus text not null default '',
                facts text not null default ''
             );
             create table if not exists skill_names (
                id integer not null,
                name text not null,
                source text not null,
                status text not null,
                priority integer not null,
                source_id integer not null default 0,
                primary key (id, source)
             );
             create table if not exists monsters (
                id integer primary key,
                name text not null default '',
                group_name text not null default '',
                level integer not null default 0,
                hp integer not null default 0,
                phys_attack text not null default '',
                magic_attack text not null default '',
                max_damage integer not null default 0
             );
             create table if not exists character_roster (
                session_id integer not null,
                character_id integer not null,
                nickname text not null default '',
                primary key (session_id, character_id, nickname)
             );
             create table if not exists entity_links (
                session_id integer not null,
                entity_id integer not null default 0,
                nickname text not null default '',
                character_id integer not null default 0,
                match_kind text not null default '',
                primary key (session_id, entity_id, nickname)
             );
             create index if not exists obs_session on observations(session_id);
             create index if not exists obs_entity on observations(entity, entity_key);
             create index if not exists obs_fact on fact_sources(fact_kind, fact_key);
             create index if not exists skill_names_id on skill_names(id, priority);
             create index if not exists roster_character on character_roster(character_id);
             create index if not exists links_character on entity_links(character_id);
             create index if not exists links_session on entity_links(session_id);
            ",
        )?;
        // Версия схемы — чтобы миграции знали, откуда пришли данные.
        let cur = self
            .conn
            .scalar("pragma user_version", &[])
            .ok()
            .and_then(|v| v.as_i64())
            .unwrap_or(0);
        if cur < SCHEMA_VERSION {
            self.conn
                .exec(&format!("pragma user_version = {}", SCHEMA_VERSION))?;
        }
        Ok(())
    }

    // ─────────────────────────────── метаданные ───────────────────────────

    /// Прочитать значение из таблицы `meta`.
    pub fn meta(&self, key: &str) -> Option<String> {
        self.conn
            .query(
                "select value from meta where key = ?",
                &[Value::Text(key.to_string())],
            )
            .ok()
            .and_then(|rows| rows.first().map(|r| r[0].as_text()))
    }

    /// Записать значение в таблицу `meta`.
    pub fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        self.conn.query(
            "insert into meta(key, value) values(?, ?)
             on conflict(key) do update set value = excluded.value",
            &[Value::Text(key.to_string()), Value::Text(value.to_string())],
        )?;
        Ok(())
    }

    // ─────────────────────────────── записи ───────────────────────────────

    /// Ключ записи уже поглощён?
    pub fn is_absorbed(&self, key: &str) -> Result<bool, String> {
        if key.is_empty() {
            return Ok(false);
        }
        let n = self
            .conn
            .scalar(
                "select count(*) from sessions where key = ?",
                &[Value::Text(key.to_string())],
            )?
            .as_i64()
            .unwrap_or(0);
        Ok(n > 0)
    }

    /// Записать, что запись поглощена.
    pub fn mark_absorbed(&self, key: &str, path: &Path, name: &str) -> Result<(), String> {
        // Пустой ключ не годится: он был бы одинаков у всех записей без
        // потоков. Тогда запись опознаётся по пути.
        let key = if key.is_empty() {
            format!("path:{}", path.to_string_lossy())
        } else {
            key.to_string()
        };
        self.conn.query(
            "insert into sessions(key, path, name, absorbed_at)
             values(?, ?, ?, ?)
             on conflict(key) do update set
                path = excluded.path,
                name = excluded.name,
                absorbed_at = excluded.absorbed_at",
            &[
                Value::Text(key),
                Value::Text(path.to_string_lossy().into_owned()),
                Value::Text(name.to_string()),
                Value::Text(now_text()),
            ],
        )?;
        Ok(())
    }

    /// Все поглощённые записи: (ключ, имя, путь).
    /// Все поглощённые записи: ключ, папка и имя.
    pub fn sessions(&self) -> Result<Vec<(String, String, String)>, String> {
        let rows = self
            .conn
            .query("select key, path, name from sessions order by id", &[])?;
        Ok(rows
            .into_iter()
            .map(|r| (r[0].as_text(), r[1].as_text(), r[2].as_text()))
            .collect())
    }

    /// Удалить все наблюдения и их связи с фактами.
    ///
    /// Нужно при полной пересборке базы: старые наблюдения ссылались бы на
    /// записи, которых больше нет.
    pub fn clear_observations(&self) -> Result<(), String> {
        self.conn.begin()?;
        let r = (|| -> Result<(), String> {
            self.conn.exec("delete from fact_sources")?;
            self.conn.exec("delete from observations")?;
            Ok(())
        })();
        if let Err(e) = r {
            let _ = self.conn.rollback();
            return Err(e);
        }
        self.conn.commit()?;
        Ok(())
    }

    /// Удалить список записей (сами записи на диске остаются).
    pub fn clear_sessions(&self) -> Result<(), String> {
        self.conn.exec("delete from sessions")?;
        Ok(())
    }

    /// Очистить пересобираемые данные, сохранив каталоги и исключённые ID.
    pub fn clear_rebuild_data(&self) -> Result<(), String> {
        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            self.conn.exec(
                "delete from fact_sources;
                 delete from observations;
                 delete from entity_links;
                 delete from character_roster;
                 delete from sessions;
                 delete from facts;
                 delete from guilds;
                 delete from characters;
                 delete from clan",
            )?;
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.conn.rollback();
            return Err(error);
        }
        self.conn.commit()?;
        Ok(())
    }

    /// Добавить содержимое другой совместимой базы, не изменяя исходный файл.
    ///
    /// Записи с одинаковым ключом содержимого импортируются один раз.
    /// Конфликтующие канонические значения сохраняются в отчёте, а наблюдения
    /// и их связи с фактами переносятся вместе с происхождением.
    pub fn merge_database(&self, source_path: &Path) -> Result<DatabaseImportReport, String> {
        let source_path = source_path
            .canonicalize()
            .map_err(|error| format!("не удалось открыть {}: {}", source_path.display(), error))?;
        if self.path.canonicalize().ok().as_deref() == Some(source_path.as_path()) {
            return Err("нельзя объединить базу с самой собой".into());
        }

        let source = Conn::open_read_only(&source_path)
            .map_err(|error| format!("{}: {}", source_path.display(), error))?;
        let version = source
            .scalar("pragma user_version", &[])?
            .as_i64()
            .unwrap_or_default();
        if version > SCHEMA_VERSION {
            return Err(format!(
                "{}: версия схемы {} новее текущей ({})",
                source_path.display(),
                version,
                SCHEMA_VERSION
            ));
        }
        let integrity = source.query("pragma quick_check", &[])?;
        if integrity.len() != 1 || integrity[0].first().map(Value::as_text).as_deref() != Some("ok")
        {
            return Err(format!(
                "{}: проверка целостности SQLite не пройдена",
                source_path.display()
            ));
        }
        let schema = source.query(
            "select name, type, coalesce(sql, '') from sqlite_master
             where name not like 'sqlite_%'",
            &[],
        )?;
        let required = [
            "sessions",
            "characters",
            "excluded_characters",
            "guilds",
            "facts",
            "observations",
            "fact_sources",
            "skills",
            "skill_strings",
            "skill_names",
            "monsters",
        ];
        for name in required {
            let Some(table) = schema
                .iter()
                .find(|row| row.first().map(Value::as_text).as_deref() == Some(name))
            else {
                return Err(format!(
                    "{}: в базе отсутствует таблица {}",
                    source_path.display(),
                    name
                ));
            };
            if table.get(1).map(Value::as_text).as_deref() != Some("table")
                || table
                    .get(2)
                    .map(Value::as_text)
                    .unwrap_or_default()
                    .to_ascii_lowercase()
                    .contains("create virtual table")
            {
                return Err(format!(
                    "{}: неподдерживаемая структура таблицы {}",
                    source_path.display(),
                    name
                ));
            }
        }
        // Таблицы состава и связей появились позже: в старой базе их нет,
        // и тогда переносить просто нечего.
        let has_links = schema
            .iter()
            .any(|row| row.first().map(Value::as_text).as_deref() == Some("entity_links"));
        drop(source);

        self.conn
            .attach_read_only(&source_path, "incoming")
            .map_err(|error| format!("{}: {}", source_path.display(), error))?;
        let transaction = self.conn.begin();
        let result = match transaction {
            Ok(()) => self.merge_attached_database(&source_path, has_links),
            Err(error) => Err(error),
        };
        let result = match result {
            Ok(report) => match self.conn.commit() {
                Ok(()) => Ok(report),
                Err(error) => {
                    let _ = self.conn.rollback();
                    Err(error)
                }
            },
            Err(error) => {
                let _ = self.conn.rollback();
                Err(error)
            }
        };
        let detached = self.conn.query("detach database incoming", &[]);
        match (result, detached) {
            (Ok(report), Ok(_)) => Ok(report),
            (Err(error), Ok(_)) => Err(error),
            (Ok(_), Err(error)) => Err(format!(
                "данные объединены, но базу не удалось отключить: {}",
                error
            )),
            (Err(error), Err(detach_error)) => Err(format!(
                "{}; не удалось отключить исходную базу: {}",
                error, detach_error
            )),
        }
    }

    fn merge_attached_database(
        &self,
        source_path: &Path,
        has_links: bool,
    ) -> Result<DatabaseImportReport, String> {
        let source = source_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| source_path.display().to_string());
        let mut report = DatabaseImportReport::default();

        let orphan_observations = self.conn.scalar(
            "select count(*) from incoming.observations o
             left join incoming.sessions s on s.id = o.session_id
             where s.id is null",
            &[],
        )?;
        if orphan_observations.as_i64().unwrap_or(0) > 0 {
            return Err(format!(
                "{}: найдены наблюдения без связанной записи",
                source_path.display()
            ));
        }
        let orphan_fact_sources = self.conn.scalar(
            "select count(*) from incoming.fact_sources f
             left join incoming.observations o on o.id = f.observation_id
             where o.id is null",
            &[],
        )?;
        if orphan_fact_sources.as_i64().unwrap_or(0) > 0 {
            return Err(format!(
                "{}: найдены связи фактов без исходных наблюдений",
                source_path.display()
            ));
        }

        self.conn.query(
            "create temp table if not exists pwtool_merge_sessions (
                source_id integer primary key,
                key text not null,
                path text not null,
                name text not null,
                absorbed_at text not null
             )",
            &[],
        )?;
        self.conn.exec("delete from temp.pwtool_merge_sessions")?;
        let source_sessions = self
            .conn
            .scalar("select count(*) from incoming.sessions", &[])?;
        self.conn.query(
            "insert into temp.pwtool_merge_sessions(source_id, key, path, name, absorbed_at)
             select s.id,
                    case when trim(s.key) = '' then 'path:' || s.path else s.key end,
                    s.path, s.name, s.absorbed_at
             from incoming.sessions s
             where not exists (
                 select 1 from main.sessions d
                 where d.key = case when trim(s.key) = '' then 'path:' || s.path else s.key end
             )",
            &[],
        )?;
        report.added_sessions = self
            .conn
            .scalar("select count(*) from temp.pwtool_merge_sessions", &[])?
            .as_i64()
            .unwrap_or(0)
            .max(0) as usize;
        report.duplicate_sessions = (source_sessions.as_i64().unwrap_or(0).max(0) as usize)
            .saturating_sub(report.added_sessions);
        self.conn.query(
            "insert into main.sessions(key, path, name, absorbed_at)
             select key, path, name, absorbed_at from temp.pwtool_merge_sessions",
            &[],
        )?;

        let before = self.counts()?;

        let character_conflicts = self.conn.query(
            "select cast(a.id as text), 'Никнейм', a.nickname, b.nickname
             from main.characters a join incoming.characters b on b.id = a.id
             where a.nickname <> '' and b.nickname <> '' and a.nickname <> b.nickname
             union all
             select cast(a.id as text), 'Класс', a.class, b.class
             from main.characters a join incoming.characters b on b.id = a.id
             where a.class <> '' and b.class <> '' and a.class <> b.class
             union all
             select cast(a.id as text), 'Клан', a.guild_name, b.guild_name
             from main.characters a join incoming.characters b on b.id = a.id
             where a.guild_name <> '' and b.guild_name <> '' and a.guild_name <> b.guild_name
             union all
             select cast(a.id as text), 'Уровень', a.level, b.level
             from main.clan a join incoming.clan b on b.id = a.id
             where a.level <> '' and b.level <> '' and a.level <> b.level
             union all
             select cast(a.id as text), 'Должность', a.post, b.post
             from main.clan a join incoming.clan b on b.id = a.id
             where a.post <> '' and b.post <> '' and a.post <> b.post
             union all
             select cast(a.id as text), 'Доблесть', a.merit, b.merit
             from main.clan a join incoming.clan b on b.id = a.id
             where a.merit <> '' and b.merit <> '' and a.merit <> b.merit",
            &[],
        )?;
        record_import_conflicts(&mut report, &source, "персонажи", character_conflicts);
        let guild_conflicts = self.conn.query(
            "select cast(a.id as text), 'Название', a.name, b.name
             from main.guilds a join incoming.guilds b on b.id = a.id
             where a.name <> '' and b.name <> '' and a.name <> b.name
             union all
             select cast(a.id as text), 'Участников', a.members, b.members
             from main.guilds a join incoming.guilds b on b.id = a.id
             where a.members <> '' and b.members <> '' and a.members <> b.members",
            &[],
        )?;
        record_import_conflicts(&mut report, &source, "гильдии", guild_conflicts);

        let skill_conflicts = self.conn.query(
            "select cast(a.id as text), 'Название', a.name_rus, b.name_rus
             from main.skills a join incoming.skills b on b.id = a.id
             where a.name_rus <> '' and b.name_rus <> '' and a.name_rus <> b.name_rus
             union all
             select cast(a.id as text), 'Английское название', a.name_en, b.name_en
             from main.skills a join incoming.skills b on b.id = a.id
             where a.name_en <> '' and b.name_en <> '' and a.name_en <> b.name_en
             union all
             select cast(a.id as text), 'Иконка', a.icon, b.icon
             from main.skills a join incoming.skills b on b.id = a.id
             where a.icon <> '' and b.icon <> '' and a.icon <> b.icon
             union all
             select cast(a.id as text), 'Строковая подпись', a.name_str, b.name_str
             from main.skills a join incoming.skills b on b.id = a.id
             where a.name_str <> '' and b.name_str <> '' and a.name_str <> b.name_str
             union all
             select cast(a.id as text), 'Число ударов', cast(a.hits as text), cast(b.hits as text)
             from main.skills a join incoming.skills b on b.id = a.id
             where a.hits <> b.hits
             union all
             select cast(a.id as text), 'Суммарный урон',
                    cast(a.total_damage as text), cast(b.total_damage as text)
             from main.skills a join incoming.skills b on b.id = a.id
             where a.total_damage <> b.total_damage",
            &[],
        )?;
        record_import_conflicts(&mut report, &source, "умения", skill_conflicts);
        let monster_conflicts = self.conn.query(
            "select cast(a.id as text), 'Название', a.name, b.name
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.name <> '' and b.name <> '' and a.name <> b.name
             union all
             select cast(a.id as text), 'Группа', a.group_name, b.group_name
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.group_name <> '' and b.group_name <> '' and a.group_name <> b.group_name
             union all
             select cast(a.id as text), 'Уровень', cast(a.level as text), cast(b.level as text)
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.level <> 0 and b.level <> 0 and a.level <> b.level
             union all
             select cast(a.id as text), 'Здоровье', cast(a.hp as text), cast(b.hp as text)
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.hp <> 0 and b.hp <> 0 and a.hp <> b.hp
             union all
             select cast(a.id as text), 'Физическая атака', a.phys_attack, b.phys_attack
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.phys_attack <> '' and b.phys_attack <> '' and a.phys_attack <> b.phys_attack
             union all
             select cast(a.id as text), 'Магическая атака', a.magic_attack, b.magic_attack
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.magic_attack <> '' and b.magic_attack <> '' and a.magic_attack <> b.magic_attack
             union all
             select cast(a.id as text), 'Максимальный урон',
                    cast(a.max_damage as text), cast(b.max_damage as text)
             from main.monsters a join incoming.monsters b on b.id = a.id
             where a.max_damage <> 0 and b.max_damage <> 0 and a.max_damage <> b.max_damage",
            &[],
        )?;
        record_import_conflicts(&mut report, &source, "монстры", monster_conflicts);

        self.conn.query(
            "insert or ignore into main.excluded_characters(id, excluded_at)
             select id, excluded_at from incoming.excluded_characters",
            &[],
        )?;
        self.conn.query(
            "insert or ignore into main.characters(
                id, nickname, class, guild_id, guild_name,
                previous_nickname, previous_class, seen)
             select c.id, c.nickname, c.class, c.guild_id, c.guild_name,
                    c.previous_nickname, c.previous_class, c.seen
             from incoming.characters c
             where not exists (
                 select 1 from main.excluded_characters e where e.id = c.id
             )",
            &[],
        )?;
        self.conn.query(
            "update main.characters
             set nickname = case when nickname = '' then (
                     select s.nickname from incoming.characters s where s.id = main.characters.id
                 ) else nickname end,
                 class = case when class = '' then (
                     select s.class from incoming.characters s where s.id = main.characters.id
                 ) else class end,
                 guild_id = case when guild_id is null or guild_id = 0 then (
                     select s.guild_id from incoming.characters s where s.id = main.characters.id
                 ) else guild_id end,
                 guild_name = case when guild_name = '' then (
                     select s.guild_name from incoming.characters s where s.id = main.characters.id
                 ) else guild_name end,
                 previous_nickname = case when previous_nickname = '' then (
                     select s.previous_nickname from incoming.characters s where s.id = main.characters.id
                 ) else previous_nickname end,
                 previous_class = case when previous_class = '' then (
                     select s.previous_class from incoming.characters s where s.id = main.characters.id
                 ) else previous_class end,
                 seen = max(seen, (
                     select s.seen from incoming.characters s where s.id = main.characters.id
                 ))
             where id in (select id from incoming.characters)
               and id not in (select id from main.excluded_characters)",
            &[],
        )?;
        self.conn.query(
            "insert or ignore into main.clan(
                id, nickname, class, guild_id, guild_name, level, post, merit)
             select id, nickname, class, guild_id, guild_name, level, post, merit
             from incoming.clan
             where not exists (
                 select 1 from main.excluded_characters e where e.id = incoming.clan.id
             )",
            &[],
        )?;
        self.conn.query(
            "update main.clan
             set nickname = case when nickname = '' then (
                     select s.nickname from incoming.clan s where s.id = main.clan.id
                 ) else nickname end,
                 class = case when class = '' then (
                     select s.class from incoming.clan s where s.id = main.clan.id
                 ) else class end,
                 guild_id = case when guild_id is null or guild_id = 0 then (
                     select s.guild_id from incoming.clan s where s.id = main.clan.id
                 ) else guild_id end,
                 guild_name = case when guild_name = '' then (
                     select s.guild_name from incoming.clan s where s.id = main.clan.id
                 ) else guild_name end,
                 level = case when level = '' then (
                     select s.level from incoming.clan s where s.id = main.clan.id
                 ) else level end,
                 post = case when post = '' then (
                     select s.post from incoming.clan s where s.id = main.clan.id
                 ) else post end,
                 merit = case when merit = '' then (
                     select s.merit from incoming.clan s where s.id = main.clan.id
                 ) else merit end
             where id in (select id from incoming.clan)
               and id not in (select id from main.excluded_characters)",
            &[],
        )?;
        self.conn.query(
            "insert or ignore into main.guilds(id, name, members, icon)
             select id, name, members, icon from incoming.guilds",
            &[],
        )?;
        self.conn.query(
            "update main.guilds
             set name = case when name = '' then (
                     select s.name from incoming.guilds s where s.id = main.guilds.id
                 ) else name end,
                 members = case when members = '' then (
                     select s.members from incoming.guilds s where s.id = main.guilds.id
                 ) else members end,
                 icon = case when icon = '' then (
                     select s.icon from incoming.guilds s where s.id = main.guilds.id
                 ) else icon end
             where id in (select id from incoming.guilds)",
            &[],
        )?;

        self.conn.query(
            "insert or ignore into main.skills(
                id, id_hex, name_rus, name_en, name_raw, icon, icon_pack, hits,
                total_damage, known_name, known_icon, sources, name_str)
             select id, id_hex, name_rus, name_en, name_raw, icon, icon_pack, hits,
                    total_damage, known_name, known_icon, sources, name_str
             from incoming.skills",
            &[],
        )?;
        self.conn.query(
            "update main.skills
             set id_hex = case when id_hex = '' then (
                     select s.id_hex from incoming.skills s where s.id = main.skills.id
                 ) else id_hex end,
                 name_rus = case when name_rus = '' then (
                     select s.name_rus from incoming.skills s where s.id = main.skills.id
                 ) else name_rus end,
                 name_en = case when name_en = '' then (
                     select s.name_en from incoming.skills s where s.id = main.skills.id
                 ) else name_en end,
                 name_raw = case when name_raw = '' then (
                     select s.name_raw from incoming.skills s where s.id = main.skills.id
                 ) else name_raw end,
                 icon = case when icon = '' then (
                     select s.icon from incoming.skills s where s.id = main.skills.id
                 ) else icon end,
                 icon_pack = case when icon_pack = '' then (
                     select s.icon_pack from incoming.skills s where s.id = main.skills.id
                 ) else icon_pack end,
                 hits = max(hits, (
                     select s.hits from incoming.skills s where s.id = main.skills.id
                 )),
                 total_damage = max(total_damage, (
                     select s.total_damage from incoming.skills s where s.id = main.skills.id
                 )),
                 known_name = max(known_name, (
                     select s.known_name from incoming.skills s where s.id = main.skills.id
                 )),
                 known_icon = max(known_icon, (
                     select s.known_icon from incoming.skills s where s.id = main.skills.id
                 )),
                 sources = case when sources = '' then (
                     select s.sources from incoming.skills s where s.id = main.skills.id
                 ) else sources end,
                 name_str = case when name_str = '' then (
                     select s.name_str from incoming.skills s where s.id = main.skills.id
                 ) else name_str end
             where id in (select id from incoming.skills)",
            &[],
        )?;
        let skill_string_conflicts = self.conn.query(
            "select cast(a.id as text), 'Название', a.name_rus, b.name_rus
             from main.skill_strings a join incoming.skill_strings b on b.id = a.id
             where a.name_rus <> '' and b.name_rus <> '' and a.name_rus <> b.name_rus
             union all
             select cast(a.id as text), 'Описание', a.desc_rus, b.desc_rus
             from main.skill_strings a join incoming.skill_strings b on b.id = a.id
             where a.desc_rus <> '' and b.desc_rus <> '' and a.desc_rus <> b.desc_rus
             union all
             select cast(a.id as text), 'Факты', a.facts, b.facts
             from main.skill_strings a join incoming.skill_strings b on b.id = a.id
             where a.facts <> '' and b.facts <> '' and a.facts <> b.facts",
            &[],
        )?;
        record_import_conflicts(
            &mut report,
            &source,
            "строки локализации умений",
            skill_string_conflicts,
        );
        self.conn.query(
            "insert or ignore into main.skill_strings(id, network_id, name_rus, desc_rus, facts)
             select id, network_id, name_rus, desc_rus, facts from incoming.skill_strings",
            &[],
        )?;
        self.conn.query(
            "update main.skill_strings
             set network_id = coalesce(network_id, (
                     select s.network_id from incoming.skill_strings s
                     where s.id = main.skill_strings.id
                 )),
                 name_rus = case when name_rus = '' then (
                     select s.name_rus from incoming.skill_strings s
                     where s.id = main.skill_strings.id
                 ) else name_rus end,
                 desc_rus = case when desc_rus = '' then (
                     select s.desc_rus from incoming.skill_strings s
                     where s.id = main.skill_strings.id
                 ) else desc_rus end,
                 facts = case when facts = '' then (
                     select s.facts from incoming.skill_strings s
                     where s.id = main.skill_strings.id
                 ) else facts end
             where id in (select id from incoming.skill_strings)",
            &[],
        )?;
        let skill_name_conflicts = self.conn.query(
            "select cast(a.id as text), a.source, a.name, b.name
             from main.skill_names a join incoming.skill_names b
               on b.id = a.id and b.source = a.source
             where a.name <> b.name or a.status <> b.status or a.priority <> b.priority",
            &[],
        )?;
        record_import_conflicts(
            &mut report,
            &source,
            "названия умений",
            skill_name_conflicts,
        );
        self.conn.query(
            "insert or ignore into main.skill_names(id, name, source, status, priority, source_id)
             select id, name, source, status, priority, source_id from incoming.skill_names",
            &[],
        )?;
        self.conn.query(
            "insert or ignore into main.monsters(
                id, name, group_name, level, hp, phys_attack, magic_attack, max_damage)
             select id, name, group_name, level, hp, phys_attack, magic_attack, max_damage
             from incoming.monsters",
            &[],
        )?;
        self.conn.query(
            "update main.monsters
             set name = case when name = '' then (
                     select s.name from incoming.monsters s where s.id = main.monsters.id
                 ) else name end,
                 group_name = case when group_name = '' then (
                     select s.group_name from incoming.monsters s where s.id = main.monsters.id
                 ) else group_name end,
                 level = case when level = 0 then (
                     select s.level from incoming.monsters s where s.id = main.monsters.id
                 ) else level end,
                 hp = case when hp = 0 then (
                     select s.hp from incoming.monsters s where s.id = main.monsters.id
                 ) else hp end,
                 phys_attack = case when phys_attack = '' then (
                     select s.phys_attack from incoming.monsters s where s.id = main.monsters.id
                 ) else phys_attack end,
                 magic_attack = case when magic_attack = '' then (
                     select s.magic_attack from incoming.monsters s where s.id = main.monsters.id
                 ) else magic_attack end,
                 max_damage = case when max_damage = 0 then (
                     select s.max_damage from incoming.monsters s where s.id = main.monsters.id
                 ) else max_damage end
             where id in (select id from incoming.monsters)",
            &[],
        )?;

        let current_observation_id = self
            .conn
            .scalar("select coalesce(max(id), 0) from main.observations", &[])?
            .as_i64()
            .unwrap_or(0);
        let source_observation_id = self
            .conn
            .scalar(
                "select coalesce(max(id), 0) from incoming.observations",
                &[],
            )?
            .as_i64()
            .unwrap_or(0);
        let observation_id_offset = current_observation_id
            .checked_add(1)
            .ok_or("слишком большой ID наблюдения")?;
        observation_id_offset
            .checked_add(source_observation_id)
            .ok_or("ID наблюдений при объединении выходит за пределы SQLite")?;
        self.conn.query(
            "insert into main.observations(
                id, session_id, parser, entity, entity_key, field, value, num, unit,
                stream, packet_id, packet_offset, packet_len, offset, length, time,
                skill, target, direction)
             select ? + o.id, d.id, o.parser, o.entity, o.entity_key, o.field, o.value,
                    o.num, o.unit, o.stream, o.packet_id, o.packet_offset, o.packet_len,
                    o.offset, o.length, o.time, o.skill, o.target, o.direction
             from incoming.observations o
             join temp.pwtool_merge_sessions n on n.source_id = o.session_id
             join main.sessions d on d.key = n.key
             order by o.id",
            &[Value::Int(observation_id_offset)],
        )?;
        self.conn.query(
            "insert or ignore into main.fact_sources(fact_kind, fact_key, observation_id)
             select f.fact_kind, f.fact_key, ? + f.observation_id
             from incoming.fact_sources f
             join incoming.observations o on o.id = f.observation_id
             join temp.pwtool_merge_sessions n on n.source_id = o.session_id",
            &[Value::Int(observation_id_offset)],
        )?;
        // Состав записи и связи «сущность → персонаж» переносятся вместе с
        // записями: номера сессий в базе-источнике свои, поэтому они
        // пересчитываются через ту же таблицу сопоставления.
        if has_links {
            self.conn.query(
                "insert or ignore into main.character_roster(session_id, character_id, nickname)
                 select d.id, r.character_id, r.nickname
                 from incoming.character_roster r
                 join temp.pwtool_merge_sessions n on n.source_id = r.session_id
                 join main.sessions d on d.key = n.key",
                &[],
            )?;
            self.conn.query(
                "insert or ignore into main.entity_links(
                    session_id, entity_id, nickname, character_id, match_kind)
                 select d.id, l.entity_id, l.nickname, l.character_id, l.match_kind
                 from incoming.entity_links l
                 join temp.pwtool_merge_sessions n on n.source_id = l.session_id
                 join main.sessions d on d.key = n.key",
                &[],
            )?;
        }

        let facts_with_sources = self.conn.query(
            "select f.fact_kind, f.fact_key,
                    case when f.fact_kind = 'ударов' then count(*)
                         else sum(coalesce(o.num, cast(o.value as real))) end,
                    count(distinct o.session_id), coalesce(max(d.unit), '')
             from incoming.fact_sources f
             join incoming.observations o on o.id = f.observation_id
             join temp.pwtool_merge_sessions n on n.source_id = o.session_id
             left join incoming.facts d
               on d.kind = f.fact_kind and d.key = f.fact_key
             group by f.fact_kind, f.fact_key",
            &[],
        )?;
        for row in facts_with_sources {
            let value = row.get(2).and_then(Value::as_f64).unwrap_or(0.0);
            let seen = row.get(3).and_then(Value::as_i64).unwrap_or(0);
            self.conn.query(
                "insert into main.facts(kind, key, value, unit, seen)
                 values(?, ?, ?, ?, ?)
                 on conflict(kind, key) do update set
                    value = facts.value + excluded.value,
                    unit = case when facts.unit = '' then excluded.unit else facts.unit end,
                    seen = facts.seen + excluded.seen",
                &[
                    row.first().cloned().unwrap_or(Value::Null),
                    row.get(1).cloned().unwrap_or(Value::Null),
                    Value::Real(value),
                    row.get(4).cloned().unwrap_or(Value::Text(String::new())),
                    Value::Int(seen),
                ],
            )?;
        }
        let all_source_sessions_new =
            report.added_sessions == source_sessions.as_i64().unwrap_or(0).max(0) as usize;
        let incomplete_source_facts = self.conn.query(
            "select f.kind, f.key, f.value, f.unit, f.seen,
                    case when f.kind = 'ударов' then count(fs.observation_id)
                         else sum(coalesce(o.num, cast(o.value as real))) end,
                    count(distinct o.session_id)
             from incoming.facts f
             join incoming.fact_sources fs
               on fs.fact_kind = f.kind and fs.fact_key = f.key
             join incoming.observations o on o.id = fs.observation_id
             group by f.kind, f.key
             having abs(f.value - case when f.kind = 'ударов' then count(fs.observation_id)
                       else sum(coalesce(o.num, cast(o.value as real))) end) > 0.000001",
            &[],
        )?;
        for row in incomplete_source_facts {
            let kind = row.first().map(Value::as_text).unwrap_or_default();
            let key = row.get(1).map(Value::as_text).unwrap_or_default();
            let total = row.get(2).and_then(Value::as_f64).unwrap_or(0.0);
            let linked = row.get(5).and_then(Value::as_f64).unwrap_or(0.0);
            let remainder = total - linked;
            if all_source_sessions_new && report.added_sessions > 0 && remainder > 0.0 {
                let linked_seen = row.get(6).and_then(Value::as_i64).unwrap_or(0);
                let total_seen = row.get(4).and_then(Value::as_i64).unwrap_or(0);
                self.conn.query(
                    "insert into main.facts(kind, key, value, unit, seen)
                     values(?, ?, ?, ?, ?)
                     on conflict(kind, key) do update set
                        value = facts.value + excluded.value,
                        unit = case when facts.unit = '' then excluded.unit else facts.unit end,
                        seen = facts.seen + excluded.seen",
                    &[
                        Value::Text(kind.clone()),
                        Value::Text(key.clone()),
                        Value::Real(remainder),
                        row.get(3).cloned().unwrap_or(Value::Text(String::new())),
                        Value::Int(total_seen.saturating_sub(linked_seen)),
                    ],
                )?;
            } else {
                report.unmerged_facts += 1;
                record_import_conflicts(
                    &mut report,
                    &source,
                    "неполные факты",
                    vec![vec![
                        Value::Text(format!("{}:{}", kind, key)),
                        Value::Text("агрегат / связанная часть".into()),
                        Value::Real(linked),
                        Value::Text(format!(
                            "{} (остаток {} не объединён: нельзя определить повторы)",
                            total, remainder
                        )),
                    ]],
                );
            }
        }
        let unlinked_facts = self.conn.query(
            "select f.kind, f.key, f.value, f.unit, f.seen
             from incoming.facts f
             where not exists (
                 select 1 from incoming.fact_sources s
                 where s.fact_kind = f.kind and s.fact_key = f.key
             )",
            &[],
        )?;
        for row in unlinked_facts {
            let kind = row.first().map(Value::as_text).unwrap_or_default();
            let key = row.get(1).map(Value::as_text).unwrap_or_default();
            let unit = row.get(3).map(Value::as_text).unwrap_or_default();
            let value = row.get(2).and_then(Value::as_f64).unwrap_or(0.0);
            let seen = row.get(4).and_then(Value::as_i64).unwrap_or(0);
            if all_source_sessions_new && report.added_sessions > 0 {
                self.conn.query(
                    "insert into main.facts(kind, key, value, unit, seen)
                     values(?, ?, ?, ?, ?)
                     on conflict(kind, key) do update set
                        value = facts.value + excluded.value,
                        unit = case when facts.unit = '' then excluded.unit else facts.unit end,
                        seen = facts.seen + excluded.seen",
                    &[
                        Value::Text(kind),
                        Value::Text(key),
                        Value::Real(value),
                        Value::Text(unit),
                        Value::Int(seen),
                    ],
                )?;
            } else if source_sessions.as_i64().unwrap_or(0) == 0 {
                let existing = self.conn.query(
                    "select value, unit, seen from main.facts where kind = ? and key = ?",
                    &[Value::Text(kind.clone()), Value::Text(key.clone())],
                )?;
                if existing.is_empty() {
                    self.conn.query(
                        "insert into main.facts(kind, key, value, unit, seen)
                         values(?, ?, ?, ?, ?)",
                        &[
                            Value::Text(kind),
                            Value::Text(key),
                            Value::Real(value),
                            Value::Text(unit),
                            Value::Int(seen),
                        ],
                    )?;
                } else {
                    report.unmerged_facts += 1;
                    record_import_conflicts(
                        &mut report,
                        &source,
                        "факты без происхождения",
                        vec![vec![
                            Value::Text(format!("{}:{}", kind, key)),
                            Value::Text("агрегат без сессий".into()),
                            existing[0].first().cloned().unwrap_or(Value::Null),
                            Value::Text(format!(
                                "{} (пропущен: невозможно исключить повторы)",
                                value
                            )),
                        ]],
                    );
                }
            } else {
                report.unmerged_facts += 1;
                record_import_conflicts(
                    &mut report,
                    &source,
                    "факты без происхождения",
                    vec![vec![
                        Value::Text(format!("{}:{}", kind, key)),
                        Value::Text("агрегат".into()),
                        Value::Real(value),
                        Value::Text("пропущен: невозможно исключить повторы".into()),
                    ]],
                );
            }
        }

        self.conn.exec(
            "delete from main.fact_sources
             where observation_id in (
                select id from main.observations
                where entity = 'character'
                  and entity_key in (select cast(id as text) from main.excluded_characters)
             );
             delete from main.observations
             where entity = 'character'
               and entity_key in (select cast(id as text) from main.excluded_characters);
             delete from main.characters
             where id in (select id from main.excluded_characters);
             delete from main.clan
             where id in (select id from main.excluded_characters);
             update main.characters
             set seen = max(seen, (
                select count(distinct o.session_id) from main.observations o
                where o.entity = 'character' and o.entity_key = cast(main.characters.id as text)
                  and o.field = 'Никнейм'
             ))",
        )?;

        let after = self.counts()?;
        report.added_characters = after.0.saturating_sub(before.0);
        report.added_guilds = after.1.saturating_sub(before.1);
        report.added_facts = after.2.saturating_sub(before.2);
        report.added_observations = after.3.saturating_sub(before.3);
        Ok(report)
    }

    /// Найти или создать запись по ключу; вернуть её номер.
    ///
    /// Ключ записи — хеш содержимого потоков, и он у разных записей разный.
    /// Если потоков нет (запись без расшифровки), ключа нет тоже — тогда
    /// запись опознаётся по пути: одна и та же папка — одна и та же запись.
    pub fn session_id(&self, key: &str, path: &Path, name: &str) -> Result<i64, String> {
        let key = if key.is_empty() {
            format!("path:{}", path.to_string_lossy())
        } else {
            key.to_string()
        };
        let id = self.conn.scalar(
            "select id from sessions where key = ?",
            &[Value::Text(key.clone())],
        )?;
        if let Some(id) = id.as_i64() {
            return Ok(id);
        }
        self.conn.query(
            "insert into sessions(key, path, name, absorbed_at) values(?, ?, ?, ?)",
            &[
                Value::Text(key),
                Value::Text(path.to_string_lossy().into_owned()),
                Value::Text(name.to_string()),
                Value::Text(now_text()),
            ],
        )?;
        Ok(self.conn.last_insert_id())
    }

    // ─────────────────────────────── персонажи ───────────────────────────

    /// Прочитать всех персонажей.
    pub fn characters(&self) -> Result<BTreeMap<u32, crate::db::Character>, String> {
        let rows = self.conn.query(
            "select c.id, c.nickname, c.class, c.guild_id, c.guild_name,
                    c.previous_nickname, c.previous_class, c.seen,
                    coalesce(m.level, ''), coalesce(m.post, ''), coalesce(m.merit, '')
             from characters c
             left join clan m on m.id = c.id
             where c.id not in (select id from excluded_characters)
             order by c.id",
            &[],
        )?;
        let mut out = BTreeMap::new();
        for r in rows {
            let id = r[0].as_i64().unwrap_or(0);
            if id <= 0 {
                continue;
            }
            let id = id as u32;
            out.insert(
                id,
                crate::db::Character {
                    id,
                    nickname: r[1].as_text(),
                    class: r[2].as_text(),
                    clan: r[4].as_text(),
                    guild_id: r[3].as_i64().filter(|v| *v > 0).map(|v| v as u32),
                    level: r[8].as_text(),
                    post: r[9].as_text(),
                    merit: r[10].as_text(),
                    seen: r[7].as_i64().unwrap_or(0).max(0) as usize,
                    previous_nickname: r[5].as_text(),
                    previous_class: r[6].as_text(),
                },
            );
        }
        Ok(out)
    }

    /// Прочитать участников клана (таблица `clan`).
    pub fn clan_members(&self) -> Result<BTreeMap<u32, crate::db::Character>, String> {
        let rows = self.conn.query(
            "select id, nickname, class, guild_id, guild_name, level, post, merit
             from clan
             where id not in (select id from excluded_characters)
             order by id",
            &[],
        )?;
        let mut out = BTreeMap::new();
        for r in rows {
            let id = r[0].as_i64().unwrap_or(0);
            if id <= 0 {
                continue;
            }
            let id = id as u32;
            out.insert(
                id,
                crate::db::Character {
                    id,
                    nickname: r[1].as_text(),
                    class: r[2].as_text(),
                    clan: r[4].as_text(),
                    guild_id: r[3].as_i64().filter(|v| *v > 0).map(|v| v as u32),
                    level: r[5].as_text(),
                    post: r[6].as_text(),
                    merit: r[7].as_text(),
                    seen: 0,
                    previous_nickname: String::new(),
                    previous_class: String::new(),
                },
            );
        }
        Ok(out)
    }

    /// ID, которые пользователь исключил из накопительной базы.
    pub fn excluded_character_ids(&self) -> Result<BTreeSet<u32>, String> {
        let rows = self.conn.query("select id from excluded_characters", &[])?;
        Ok(rows
            .into_iter()
            .filter_map(|row| row[0].as_i64())
            .filter(|id| *id > 0 && *id <= u32::MAX as i64)
            .map(|id| id as u32)
            .collect())
    }

    /// Уникальные ники персонажей по источникам, в порядке записей.
    pub fn character_nickname_history(&self) -> Result<BTreeMap<u32, Vec<String>>, String> {
        let rows = self.conn.query(
            "select o.entity_key, o.value
             from observations o
             join sessions s on s.id = o.session_id
             where o.entity = 'character' and o.field = 'Никнейм'
             order by s.name, o.id",
            &[],
        )?;
        let mut history: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for row in rows {
            let Some(id) = row[0].as_text().parse::<u32>().ok() else {
                continue;
            };
            let nickname = row[1].as_text();
            if nickname.is_empty() {
                continue;
            }
            let names = history.entry(id).or_default();
            if !names.iter().any(|name| name == &nickname) {
                names.push(nickname);
            }
        }
        Ok(history)
    }

    /// История профиля и текущие показатели, упорядоченные по времени записи.
    ///
    /// Поля координат и технические ID объекта не являются характеристиками
    /// персонажа и исключены из результата.
    pub fn character_field_values(&self) -> Result<Vec<CharacterFieldValue>, String> {
        let rows = self.conn.query(
            "select o.entity_key, o.field, o.value
             from observations o
             join sessions s on s.id = o.session_id
             where o.entity = 'character'
               and o.entity_key not in (
                   select cast(id as text) from excluded_characters
               )
               and o.field not in (
                   'ID сущности в пакете', 'Пакет', 'Время', 'Цель',
                   'ID объекта', 'Координата X', 'Координата Y', 'Координата Z',
                   'Дистанция', 'Количество баффов'
               )
               and trim(o.value) <> ''
             order by s.name, o.id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let character_id = row[0].as_text().parse::<u32>().ok()?;
                (character_id > 0).then(|| CharacterFieldValue {
                    character_id,
                    field: row[1].as_text(),
                    value: row[2].as_text(),
                })
            })
            .collect())
    }

    /// История полей гильдий: ID, поле и значения по времени записи.
    ///
    /// Нужна, чтобы в базе было видно не только текущее название гильдии,
    /// но и прежние: гильдии переименовываются.
    pub fn guild_field_values(&self) -> Result<Vec<(u32, String, String)>, String> {
        let rows = self.conn.query(
            "select o.entity_key, o.field, o.value
             from observations o
             join sessions s on s.id = o.session_id
             where o.entity = 'guild'
               and trim(o.value) <> ''
             order by s.name, o.id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let guild_id = row[0].as_text().parse::<u32>().ok()?;
                (guild_id > 0).then(|| (guild_id, row[1].as_text(), row[2].as_text()))
            })
            .collect())
    }

    /// Сохранённые значения доблести с именем записи для недельной агрегации.
    pub fn merit_observations(&self) -> Result<Vec<MeritObservation>, String> {
        let rows = self.conn.query(
            "select o.entity_key, o.value, s.name
             from observations o
             join sessions s on s.id = o.session_id
             where o.entity = 'character'
               and o.field = 'Доблесть'
               and o.entity_key not in (
                   select cast(id as text) from excluded_characters
               )
             order by s.name, o.id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let character_id = row[0].as_text().parse::<u32>().ok()?;
                (character_id > 0).then(|| MeritObservation {
                    character_id,
                    value: row[1].as_text(),
                    session: row[2].as_text(),
                })
            })
            .collect())
    }

    /// Сохранённые рейтинги единства с именем записи для недельной агрегации.
    /// Заголовок «Фонд» читается для совместимости со старыми таблицами.
    pub fn guild_unity_observations(&self) -> Result<Vec<GuildUnityObservation>, String> {
        let rows = self.conn.query(
            "select o.entity_key, o.value, s.name
             from observations o
             join sessions s on s.id = o.session_id
             where o.entity = 'guild'
               and o.field in ('Рейтинг единства', 'Фонд')
             order by s.name, o.id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .filter_map(|row| {
                let guild_id = row[0].as_text().parse::<u32>().ok()?;
                (guild_id > 0).then(|| GuildUnityObservation {
                    guild_id,
                    value: row[1].as_text(),
                    session: row[2].as_text(),
                })
            })
            .collect())
    }

    /// Уникальные имена из чата/поля зрения, которые пока нельзя связать с ID.
    pub fn character_candidates(&self) -> Result<Vec<(String, String, usize)>, String> {
        let rows = self.conn.query(
            "select entity_key, group_concat(distinct parser), count(distinct session_id)
             from observations
             where entity = 'character_candidate'
             group by entity_key
             order by lower(entity_key)",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row[0].as_text(),
                    row[1].as_text(),
                    row[2].as_i64().unwrap_or(0).max(0) as usize,
                )
            })
            .collect())
    }

    /// Связать имена-кандидаты с персонажем, только если имя однозначно.
    ///
    /// Имена, для которых в своей записи признаки противоречили друг другу
    /// (ID указывал на одного персонажа, а ник — на другого), не связываются
    /// даже если ник уникален во всей базе: спорная связь хуже, чем её
    /// отсутствие.
    pub fn link_character_candidates(&self) -> Result<usize, String> {
        let mut ids_by_name: BTreeMap<String, BTreeSet<u32>> = BTreeMap::new();
        for (id, character) in self.characters()? {
            if !character.nickname.is_empty() {
                ids_by_name
                    .entry(character.nickname)
                    .or_default()
                    .insert(id);
            }
        }
        for (id, names) in self.character_nickname_history()? {
            for name in names {
                ids_by_name.entry(name).or_default().insert(id);
            }
        }
        let candidates = self.conn.query(
            "select distinct entity_key from observations
             where entity = 'character_candidate'",
            &[],
        )?;
        let mut linked = 0;
        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            for row in candidates {
                let name = row[0].as_text();
                let Some(ids) = ids_by_name.get(&name) else {
                    continue;
                };
                if ids.len() != 1 {
                    continue;
                }
                let id = ids.iter().next().copied().unwrap_or_default();
                self.conn.query(
                    "update observations set entity = 'character', entity_key = ?
                     where entity = 'character_candidate' and entity_key = ?
                       and session_id not in (
                           select session_id from entity_links
                           where match_kind = 'conflict' and nickname = ?
                       )",
                    &[
                        Value::Text(id.to_string()),
                        Value::Text(name.clone()),
                        Value::Text(name),
                    ],
                )?;
                linked += 1;
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.conn.rollback();
            return Err(error);
        }
        self.conn.commit()?;
        Ok(linked)
    }

    /// Сохранить состав клана записи: ID персонажей и их ники.
    ///
    /// Состав — источник истины для сопоставления сущностей с персонажами:
    /// он сохраняется рядом с наблюдениями, чтобы было видно, чем
    /// подтверждена каждая связь.
    pub fn save_roster(&self, session_id: i64, entries: &[(u32, String)]) -> Result<(), String> {
        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            for (character_id, nickname) in entries {
                self.conn.query(
                    "insert or ignore into character_roster(session_id, character_id, nickname)
                     values(?, ?, ?)",
                    &[
                        Value::Int(session_id),
                        Value::Int(*character_id as i64),
                        Value::Text(nickname.clone()),
                    ],
                )?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.conn.rollback();
            return Err(error);
        }
        self.conn.commit()?;
        Ok(())
    }

    /// Сохранить связи «сущность из таблицы → персонаж» с признаком.
    pub fn save_entity_links(
        &self,
        session_id: i64,
        links: &[crate::db::EntityLink],
    ) -> Result<(), String> {
        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            for link in links {
                self.conn.query(
                    "insert or ignore into entity_links(
                        session_id, entity_id, nickname, character_id, match_kind)
                     values(?, ?, ?, ?, ?)",
                    &[
                        Value::Int(session_id),
                        Value::Int(link.entity_id.unwrap_or(0) as i64),
                        Value::Text(link.nickname.clone()),
                        Value::Int(link.character_id as i64),
                        Value::Text(link.kind.as_str().to_string()),
                    ],
                )?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.conn.rollback();
            return Err(error);
        }
        self.conn.commit()?;
        Ok(())
    }

    /// Как персонажи сопоставлены с сущностями из таблиц записей.
    pub fn character_links(&self) -> Result<BTreeMap<u32, CharacterLink>, String> {
        let rows = self.conn.query(
            "select character_id, match_kind, count(*)
             from entity_links
             where character_id > 0 or match_kind = 'conflict'
             group by character_id, match_kind",
            &[],
        )?;
        let mut links: BTreeMap<u32, CharacterLink> = BTreeMap::new();
        for row in rows {
            let character_id = row[0].as_i64().unwrap_or(0).max(0) as u32;
            let kind = row[1].as_text();
            let count = row[2].as_i64().unwrap_or(0).max(0) as usize;
            let entry = links.entry(character_id).or_insert(CharacterLink {
                character_id,
                ..Default::default()
            });
            match kind.as_str() {
                "id" => entry.by_id += count,
                "nickname" => entry.by_nickname += count,
                _ => entry.conflicts += count,
            }
        }
        Ok(links)
    }

    /// Состав клана записи: ID персонажей и их ники.
    pub fn roster_of_session(&self, session_id: i64) -> Result<Vec<(u32, String)>, String> {
        let rows = self.conn.query(
            "select character_id, nickname from character_roster
             where session_id = ? order by character_id",
            &[Value::Int(session_id)],
        )?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row[0].as_i64().unwrap_or(0).max(0) as u32,
                    row[1].as_text(),
                )
            })
            .collect())
    }

    /// Записать персонажей (заменяет содержимое таблиц `characters` и `clan`).
    pub fn save_characters(&self, map: &BTreeMap<u32, crate::db::Character>) -> Result<(), String> {
        let excluded = self.excluded_character_ids()?;
        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            self.conn.exec("delete from characters; delete from clan")?;
            for c in map.values() {
                if excluded.contains(&c.id) {
                    continue;
                }
                self.conn.query(
                    "insert into characters(
                        id, nickname, class, guild_id, guild_name,
                        previous_nickname, previous_class, seen)
                     values(?, ?, ?, ?, ?, ?, ?, ?)",
                    &[
                        Value::Int(c.id as i64),
                        Value::Text(c.nickname.clone()),
                        Value::Text(c.class.clone()),
                        c.guild_id
                            .map(|id| Value::Int(id as i64))
                            .unwrap_or(Value::Null),
                        Value::Text(c.clan.clone()),
                        Value::Text(c.previous_nickname.clone()),
                        Value::Text(c.previous_class.clone()),
                        Value::Int(c.seen as i64),
                    ],
                )?;
                // Участник клана — тот, у кого есть клановые поля из 4503.
                let member =
                    !c.post.is_empty() || !c.level.is_empty() || !c.merit.is_empty();
                if member {
                    self.conn.query(
                        "insert into clan(
                            id, nickname, class, guild_id, guild_name, level, post, merit)
                         values(?, ?, ?, ?, ?, ?, ?, ?)",
                        &[
                            Value::Int(c.id as i64),
                            Value::Text(c.nickname.clone()),
                            Value::Text(c.class.clone()),
                            c.guild_id
                                .map(|id| Value::Int(id as i64))
                                .unwrap_or(Value::Null),
                            Value::Text(c.clan.clone()),
                            Value::Text(c.level.clone()),
                            Value::Text(c.post.clone()),
                            Value::Text(c.merit.clone()),
                        ],
                    )?;
                }
            }
            Ok(())
        })();
        match result {
            Ok(()) => self.conn.commit(),
            Err(e) => {
                let _ = self.conn.rollback();
                Err(e)
            }
        }
    }

    /// Записать события гильдии этой записи (заменяет прежние строки сессии).
    pub fn replace_guild_events(
        &self,
        session_id: i64,
        rows: &[GuildEventRow],
    ) -> Result<(), String> {
        self.conn.query(
            "delete from guild_events where session_id = ?",
            &[Value::Int(session_id)],
        )?;
        for r in rows {
            self.conn.query(
                "insert into guild_events(
                    session_id, character_id, second_id, guild_id, event, kind, nickname)
                 values(?, ?, ?, ?, ?, ?, ?)",
                &[
                    Value::Int(session_id),
                    Value::Int(r.character_id as i64),
                    Value::Int(r.second_id as i64),
                    Value::Int(r.guild_id as i64),
                    Value::Int(r.event as i64),
                    Value::Int(r.kind as i64),
                    Value::Text(r.nickname.clone()),
                ],
            )?;
        }
        Ok(())
    }

    /// Записать дипломатию/атрибуты гильдий этой записи.
    pub fn replace_diplomacy(
        &self,
        session_id: i64,
        rows: &[DiplomacyRow],
    ) -> Result<(), String> {
        self.conn.query(
            "delete from diplomacy where session_id = ?",
            &[Value::Int(session_id)],
        )?;
        for r in rows {
            self.conn.query(
                "insert into diplomacy(session_id, number, kind, value, guild_name)
                 values(?, ?, ?, ?, ?)",
                &[
                    Value::Int(session_id),
                    Value::Int(r.number as i64),
                    Value::Int(r.kind as i64),
                    Value::Int(r.value as i64),
                    Value::Text(r.guild_name.clone()),
                ],
            )?;
        }
        Ok(())
    }

    /// Все события гильдий из базы.
    pub fn guild_events(&self) -> Result<Vec<GuildEventRow>, String> {
        let rows = self.conn.query(
            "select coalesce(s.name, ''), e.character_id, e.second_id, e.guild_id,
                    e.event, e.kind, e.nickname
             from guild_events e left join sessions s on s.id = e.session_id
             order by e.id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .map(|r| GuildEventRow {
                session: r[0].as_text(),
                character_id: r[1].as_i64().unwrap_or(0).max(0) as u32,
                second_id: r[2].as_i64().unwrap_or(0).max(0) as u32,
                guild_id: r[3].as_i64().unwrap_or(0).max(0) as u32,
                event: r[4].as_i64().unwrap_or(0).max(0) as u32,
                kind: r[5].as_i64().unwrap_or(0).max(0) as u32,
                nickname: r[6].as_text(),
            })
            .collect())
    }

    /// Все записи дипломатии из базы.
    pub fn diplomacy(&self) -> Result<Vec<DiplomacyRow>, String> {
        let rows = self.conn.query(
            "select coalesce(s.name, ''), d.number, d.kind, d.value, d.guild_name
             from diplomacy d left join sessions s on s.id = d.session_id
             order by d.id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .map(|r| DiplomacyRow {
                session: r[0].as_text(),
                number: r[1].as_i64().unwrap_or(0).max(0) as u32,
                kind: r[2].as_i64().unwrap_or(0).max(0) as u32,
                value: r[3].as_i64().unwrap_or(0).max(0) as u32,
                guild_name: r[4].as_text(),
            })
            .collect())
    }

    /// Удалить персонажа и его поля, полученные парсером.
    pub fn delete_character(&self, id: u32) -> Result<(), String> {
        if id == 0 {
            return Err("нельзя исключить персонажа с ID 0".into());
        }
        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            self.conn.query(
                "insert into excluded_characters(id, excluded_at) values(?, ?)
                 on conflict(id) do nothing",
                &[Value::Int(id as i64), Value::Text(now_text())],
            )?;
            let key = Value::Text(id.to_string());
            self.conn.query(
                "delete from fact_sources
                 where observation_id in (
                    select id from observations
                    where entity = 'character' and entity_key = ?
                 )",
                std::slice::from_ref(&key),
            )?;
            self.conn.query(
                "delete from observations where entity = 'character' and entity_key = ?",
                std::slice::from_ref(&key),
            )?;
            self.conn.query(
                "delete from characters where id = ?",
                &[Value::Int(id as i64)],
            )?;
            self.conn.query(
                "delete from clan where id = ?",
                &[Value::Int(id as i64)],
            )?;
            Ok(())
        })();
        if let Err(e) = result {
            let _ = self.conn.rollback();
            return Err(e);
        }
        self.conn.commit()?;
        Ok(())
    }

    // ─────────────────────────────── гильдии ───────────────────────────────

    /// Прочитать все гильдии.
    pub fn guilds(&self) -> Result<BTreeMap<u32, crate::db::Guild>, String> {
        let rows = self.conn.query(
            "select id, name, members, icon from guilds order by id",
            &[],
        )?;
        let mut out = BTreeMap::new();
        for r in rows {
            let id = r[0].as_i64().unwrap_or(0);
            if id <= 0 {
                continue;
            }
            let id = id as u32;
            out.insert(
                id,
                crate::db::Guild {
                    id,
                    name: r[1].as_text(),
                    members: r[2].as_text(),
                    icon: r[3].as_text(),
                },
            );
        }
        Ok(out)
    }

    /// Записать гильдии (заменяет содержимое таблицы).
    pub fn save_guilds(&self, map: &BTreeMap<u32, crate::db::Guild>) -> Result<(), String> {
        self.conn.exec("delete from guilds")?;
        for g in map.values() {
            let icon = if g.icon.is_empty() {
                crate::iconlists::guild_frames(g.id)
            } else {
                g.icon.clone()
            };
            self.conn.query(
                "insert into guilds(id, name, members, icon) values(?, ?, ?, ?)",
                &[
                    Value::Int(g.id as i64),
                    Value::Text(g.name.clone()),
                    Value::Text(g.members.clone()),
                    Value::Text(icon),
                ],
            )?;
        }
        Ok(())
    }

    /// Прочитать ресурсы графики навыков для поиска только предварительных
    /// совпадений с именами плиток `iconlist_skill`.
    pub fn skill_icon_refs(&self) -> Result<Vec<SkillIconRef>, String> {
        let rows = self.conn.query(
            "select id, name_rus, icon, icon_pack from skills
             where trim(icon) <> '' order by id",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let id = r[0].as_i64()?.try_into().ok()?;
                Some(SkillIconRef {
                    id,
                    name: r[1].as_text(),
                    icon: r[2].as_text(),
                    pack: r[3].as_text(),
                })
            })
            .collect())
    }

    /// Прочитать названия навыков с отметками источника и достоверности.
    pub fn skill_names(&self) -> Result<Vec<SkillNameRow>, String> {
        let rows = self.conn.query(
            "select id, name, source, status, priority, source_id
             from skill_names order by id, priority desc, source_id, name",
            &[],
        )?;
        Ok(rows
            .into_iter()
            .filter_map(|r| {
                let id = r[0].as_i64()?.try_into().ok()?;
                let source_id = r[5].as_i64()?.try_into().ok()?;
                Some(SkillNameRow {
                    id,
                    name: r[1].as_text(),
                    source: r[2].as_text(),
                    status: r[3].as_text(),
                    priority: r[4].as_i64().unwrap_or(0),
                    source_id,
                })
            })
            .collect())
    }

    /// Заменить индекс имён навыков, например при импорте CSV-источников.
    pub fn replace_skill_names(&self, rows: &[SkillNameRow]) -> Result<(), String> {
        self.conn.exec("delete from skill_names")?;
        self.add_skill_names(rows)
    }

    /// Добавить подписи к каталогу, не заменяя уже импортированные источники.
    pub fn add_skill_names(&self, rows: &[SkillNameRow]) -> Result<(), String> {
        for row in rows {
            self.conn.query(
                "insert or ignore into skill_names(id, name, source, status, priority, source_id)
                 values(?, ?, ?, ?, ?, ?)",
                &[
                    Value::Int(row.id as i64),
                    Value::Text(row.name.clone()),
                    Value::Text(row.source.clone()),
                    Value::Text(row.status.clone()),
                    Value::Int(row.priority),
                    Value::Int(row.source_id as i64),
                ],
            )?;
        }
        Ok(())
    }

    /// Импортировать полный исходный каталог `skills.db`.
    pub fn import_skill_database(&self, path: &Path) -> Result<(), String> {
        let source = Conn::open(path)?;
        let skills = source.query(
            "select skill_id, skill_id_hex, name_rus, name_en, name_raw, icon, icon_pack,
                    hits, total_damage, known_name, known_icon, sources, name_str
             from skills order by skill_id",
            &[],
        )?;
        let strings = source.query(
            "select skill_id, name_rus, desc_rus, facts from skillstr order by skill_id",
            &[],
        )?;

        self.conn.begin()?;
        let result = (|| -> Result<(), String> {
            self.conn
                .exec("delete from skill_names; delete from skill_strings; delete from skills")?;
            for row in &skills {
                self.conn.query(
                    "insert into skills(
                        id, id_hex, name_rus, name_en, name_raw, icon, icon_pack, hits,
                        total_damage, known_name, known_icon, sources, name_str)
                     values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    &[
                        Value::Int(row[0].as_i64().unwrap_or(0)),
                        Value::Text(row[1].as_text()),
                        Value::Text(row[2].as_text()),
                        Value::Text(row[3].as_text()),
                        Value::Text(row[4].as_text()),
                        Value::Text(row[5].as_text()),
                        Value::Text(row[6].as_text()),
                        Value::Int(row[7].as_i64().unwrap_or(0)),
                        Value::Int(row[8].as_i64().unwrap_or(0)),
                        Value::Int(row[9].as_i64().unwrap_or(0)),
                        Value::Int(row[10].as_i64().unwrap_or(0)),
                        Value::Text(row[11].as_text()),
                        Value::Text(row[12].as_text()),
                    ],
                )?;
                let name = row[2].as_text();
                if !name.trim().is_empty() {
                    let id = row[0].as_i64().unwrap_or(0);
                    let known = row[9].as_i64().unwrap_or(0) != 0;
                    self.conn.query(
                        "insert or ignore into skill_names(
                            id, name, source, status, priority, source_id)
                         values(?, ?, 'skills.db:skills', ?, 3, ?)",
                        &[
                            Value::Int(id),
                            Value::Text(name),
                            Value::Text(if known {
                                "точно".to_string()
                            } else {
                                "из skills.db, не подтверждено".to_string()
                            }),
                            Value::Int(id),
                        ],
                    )?;
                }
            }
            for row in &strings {
                let id = row[0].as_i64().unwrap_or(0);
                let network_id = (id > 0 && id % 10 == 0).then_some(id / 10);
                self.conn.query(
                    "insert into skill_strings(id, network_id, name_rus, desc_rus, facts)
                     values(?, ?, ?, ?, ?)",
                    &[
                        Value::Int(id),
                        network_id.map(Value::Int).unwrap_or(Value::Null),
                        Value::Text(row[1].as_text()),
                        Value::Text(row[2].as_text()),
                        Value::Text(row[3].as_text()),
                    ],
                )?;
                if let Some(network_id) = network_id {
                    let name = row[1].as_text();
                    if !name.trim().is_empty() {
                        self.conn.query(
                            "insert or ignore into skill_names(
                                id, name, source, status, priority, source_id)
                             values(?, ?, 'skills.db:skillstr', '×10, не подтверждено', 2, ?)",
                            &[Value::Int(network_id), Value::Text(name), Value::Int(id)],
                        )?;
                    }
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            let _ = self.conn.rollback();
            return Err(e);
        }
        self.conn.commit()?;
        Ok(())
    }

    /// Прочитать справочник монстров.
    pub fn monsters(&self) -> Result<BTreeMap<u32, crate::monsters::Monster>, String> {
        let rows = self.conn.query(
            "select id, name, group_name, level, hp, phys_attack, magic_attack, max_damage
             from monsters order by id",
            &[],
        )?;
        let mut out = BTreeMap::new();
        for row in rows {
            let Some(id) = row[0].as_i64().and_then(|n| u32::try_from(n).ok()) else {
                continue;
            };
            out.insert(
                id,
                crate::monsters::Monster {
                    id,
                    name: row[1].as_text(),
                    group: row[2].as_text(),
                    level: row[3].as_i64().unwrap_or(0).max(0) as u32,
                    hp: row[4].as_i64().unwrap_or(0).max(0) as u64,
                    phys_attack: row[5].as_text(),
                    magic_attack: row[6].as_text(),
                    max_damage: row[7].as_i64().unwrap_or(0).max(0) as u64,
                },
            );
        }
        Ok(out)
    }

    /// Заменить справочник монстров.
    pub fn replace_monsters(
        &self,
        monsters: &BTreeMap<u32, crate::monsters::Monster>,
    ) -> Result<(), String> {
        self.conn.exec("delete from monsters")?;
        for monster in monsters.values() {
            self.conn.query(
                "insert into monsters(
                    id, name, group_name, level, hp, phys_attack, magic_attack, max_damage)
                 values(?, ?, ?, ?, ?, ?, ?, ?)",
                &[
                    Value::Int(monster.id as i64),
                    Value::Text(monster.name.clone()),
                    Value::Text(monster.group.clone()),
                    Value::Int(monster.level as i64),
                    Value::Int(monster.hp as i64),
                    Value::Text(monster.phys_attack.clone()),
                    Value::Text(monster.magic_attack.clone()),
                    Value::Int(monster.max_damage as i64),
                ],
            )?;
        }
        Ok(())
    }

    /// Число записей в каталогах навыков и монстров.
    pub fn catalog_counts(&self) -> Result<(usize, usize, usize, usize), String> {
        let one = |sql: &str| -> Result<usize, String> {
            Ok(self.conn.scalar(sql, &[])?.as_i64().unwrap_or(0).max(0) as usize)
        };
        Ok((
            one("select count(*) from skills")?,
            one("select count(*) from skill_strings")?,
            one("select count(*) from skill_names")?,
            one("select count(*) from monsters")?,
        ))
    }

    // ─────────────────────────────── факты ───────────────────────────────

    /// Прочитать все факты.
    pub fn facts(&self) -> Result<BTreeMap<(String, String), crate::db::Fact>, String> {
        let rows = self.conn.query(
            "select kind, key, value, unit, seen from facts order by kind, key",
            &[],
        )?;
        let mut out = BTreeMap::new();
        for r in rows {
            let kind = r[0].as_text();
            let key = r[1].as_text();
            if kind.is_empty() || key.is_empty() {
                continue;
            }
            out.insert(
                (kind.clone(), key.clone()),
                crate::db::Fact {
                    kind,
                    key,
                    value: r[2].as_f64().unwrap_or(0.0),
                    unit: r[3].as_text(),
                    seen: r[4].as_i64().unwrap_or(0).max(0) as usize,
                },
            );
        }
        Ok(out)
    }

    /// Записать факты (заменяет содержимое таблицы).
    pub fn save_facts(
        &self,
        map: &BTreeMap<(String, String), crate::db::Fact>,
    ) -> Result<(), String> {
        self.conn.exec("delete from facts")?;
        for f in map.values() {
            self.conn.query(
                "insert into facts(kind, key, value, unit, seen) values(?, ?, ?, ?, ?)",
                &[
                    Value::Text(f.kind.clone()),
                    Value::Text(f.key.clone()),
                    Value::Real(f.value),
                    Value::Text(f.unit.clone()),
                    Value::Int(f.seen as i64),
                ],
            )?;
        }
        Ok(())
    }

    // ─────────────────────────────── наблюдения ───────────────────────────

    /// Добавить наблюдение; вернуть его номер.
    pub fn add_observation(&self, session_id: i64, o: &Observation) -> Result<i64, String> {
        self.conn.query(
            "insert into observations(
                session_id, parser, entity, entity_key, field, value, num, unit,
                stream, packet_id, packet_offset, packet_len, offset, length, time,
                skill, target, direction)
             values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            &[
                Value::Int(session_id),
                Value::Text(o.parser.clone()),
                Value::Text(o.entity.clone()),
                Value::Text(o.entity_key.clone()),
                Value::Text(o.field.clone()),
                Value::Text(o.value.clone()),
                o.num.map(Value::Real).unwrap_or(Value::Null),
                Value::Text(o.unit.clone()),
                Value::Text(o.stream.clone()),
                o.packet_id.map(Value::Int).unwrap_or(Value::Null),
                o.packet_offset.map(Value::Int).unwrap_or(Value::Null),
                o.packet_len.map(Value::Int).unwrap_or(Value::Null),
                o.offset.map(Value::Int).unwrap_or(Value::Null),
                o.length.map(Value::Int).unwrap_or(Value::Null),
                o.time.map(Value::Real).unwrap_or(Value::Null),
                o.skill.map(Value::Int).unwrap_or(Value::Null),
                o.target.map(Value::Int).unwrap_or(Value::Null),
                o.direction.map(Value::Int).unwrap_or(Value::Null),
            ],
        )?;
        Ok(self.conn.last_insert_id())
    }

    /// Добавить несколько наблюдений; вернуть их номера.
    ///
    /// Номера нужны, чтобы потом связать наблюдения с фактами
    /// (см. `link_fact_sources`).
    pub fn add_observations(
        &self,
        session_id: i64,
        list: &[Observation],
    ) -> Result<Vec<i64>, String> {
        let mut ids = Vec::with_capacity(list.len());
        for o in list {
            ids.push(self.add_observation(session_id, o)?);
        }
        Ok(ids)
    }

    /// Указать, какие наблюдения подтверждают факт.
    pub fn link_fact_sources(&self, kind: &str, key: &str, ids: &[i64]) -> Result<(), String> {
        for id in ids {
            self.conn.query(
                "insert or ignore into fact_sources(fact_kind, fact_key, observation_id)
                 values(?, ?, ?)",
                &[
                    Value::Text(kind.to_string()),
                    Value::Text(key.to_string()),
                    Value::Int(*id),
                ],
            )?;
        }
        Ok(())
    }

    /// Наблюдения по объекту: `character`/`guild`/`hit` + ключ.
    pub fn observations_of(
        &self,
        entity: &str,
        entity_key: &str,
    ) -> Result<Vec<ObservationRow>, String> {
        let rows = self.conn.query(
            "select o.parser, o.entity, o.entity_key, o.field, o.value, o.num, o.unit,
                    o.stream, o.packet_id, o.packet_offset, o.packet_len,
                    o.offset, o.length, o.time, o.skill, o.target, o.direction,
                    s.name, s.path, s.key
             from observations o join sessions s on s.id = o.session_id
             where o.entity = ? and o.entity_key = ?
             order by o.id",
            &[
                Value::Text(entity.to_string()),
                Value::Text(entity_key.to_string()),
            ],
        )?;
        Ok(rows.into_iter().map(observation_row).collect())
    }

    /// Наблюдения, подтверждающие факт.
    pub fn observations_of_fact(
        &self,
        kind: &str,
        key: &str,
    ) -> Result<Vec<ObservationRow>, String> {
        let rows = self.conn.query(
            "select o.parser, o.entity, o.entity_key, o.field, o.value, o.num, o.unit,
                    o.stream, o.packet_id, o.packet_offset, o.packet_len,
                    o.offset, o.length, o.time, o.skill, o.target, o.direction,
                    s.name, s.path, s.key
             from fact_sources f
             join observations o on o.id = f.observation_id
             join sessions s on s.id = o.session_id
             where f.fact_kind = ? and f.fact_key = ?
             order by o.id",
            &[Value::Text(kind.to_string()), Value::Text(key.to_string())],
        )?;
        Ok(rows.into_iter().map(observation_row).collect())
    }

    /// Все наблюдения (для общего просмотра в программе).
    pub fn observations_all(&self, limit: usize) -> Result<Vec<ObservationRow>, String> {
        let rows = self.conn.query(
            "select o.parser, o.entity, o.entity_key, o.field, o.value, o.num, o.unit,
                    o.stream, o.packet_id, o.packet_offset, o.packet_len,
                    o.offset, o.length, o.time, o.skill, o.target, o.direction,
                    s.name, s.path, s.key
             from observations o join sessions s on s.id = o.session_id
             order by o.id desc limit ?",
            &[Value::Int(limit as i64)],
        )?;
        Ok(rows.into_iter().map(observation_row).collect())
    }

    /// Найти наблюдения по значению — «откуда взялось вот это».
    ///
    /// Ищет и точное совпадение, и вхождение подстроки: искомое может быть
    /// и именем персонажа, и числом урона.
    pub fn search_value(&self, needle: &str, limit: usize) -> Result<Vec<ObservationRow>, String> {
        let rows = self.conn.query(
            "select o.parser, o.entity, o.entity_key, o.field, o.value, o.num, o.unit,
                    o.stream, o.packet_id, o.packet_offset, o.packet_len,
                    o.offset, o.length, o.time, o.skill, o.target, o.direction,
                    s.name, s.path, s.key
             from observations o join sessions s on s.id = o.session_id
             where o.value = ? or o.value like ?
             order by o.id desc limit ?",
            &[
                Value::Text(needle.to_string()),
                Value::Text(format!("%{}%", needle)),
                Value::Int(limit as i64),
            ],
        )?;
        Ok(rows.into_iter().map(observation_row).collect())
    }

    /// Сколько всего чего в базе — для сводки.
    pub fn counts(&self) -> Result<(usize, usize, usize, usize, usize), String> {
        let one = |sql: &str| -> Result<usize, String> {
            Ok(self
                .conn
                .scalar(sql, &[])
                .ok()
                .and_then(|v| v.as_i64())
                .unwrap_or(0)
                .max(0) as usize)
        };
        Ok((
            one("select count(*) from characters")?,
            one("select count(*) from guilds")?,
            one("select count(*) from facts")?,
            one("select count(*) from observations")?,
            one("select count(*) from sessions")?,
        ))
    }

    // ─────────────────────────────── перенос старого ───────────────────────

    /// Перенести старую базу из CSV-файлов в SQLite — один раз.
    ///
    /// Старые файлы не удаляются: если перенос что-то испортит, исходники
    /// останутся на месте.
    fn migrate_legacy(&self, dir: &Path) -> Result<(), String> {
        let chars = crate::db::Characters::load(&dir.join(crate::db::CHARACTERS));
        let guilds = crate::db::Guilds::load(&dir.join(crate::db::GUILDS));
        let facts = crate::db::Facts::load(&dir.join(crate::db::FACTS));
        if chars.len() == 0 && guilds.len() == 0 && facts.len() == 0 {
            return Ok(());
        }
        self.conn.begin()?;
        let r = (|| -> Result<(), String> {
            self.save_characters(&chars.by_id)?;
            self.save_guilds(&guilds.by_id)?;
            self.save_facts(&facts.by_id)?;
            Ok(())
        })();
        if let Err(e) = r {
            let _ = self.conn.rollback();
            return Err(e);
        }
        self.conn.commit()?;

        // Список уже поглощённых записей — тоже часть старой базы.
        if let Ok(text) = fs::read_to_string(dir.join(crate::db::ABSORBED)) {
            for line in text.lines() {
                let k = line.trim();
                if k.is_empty() {
                    continue;
                }
                self.mark_absorbed(k, dir, "старая база")?;
            }
        }
        self.set_meta("перенесено_из_csv", &now_text())?;
        Ok(())
    }
}

/// Собрать наблюдение из строки результата запроса.
fn observation_row(r: Vec<Value>) -> ObservationRow {
    let num = r[5].as_f64();
    let session = r[17].as_text();
    let path = r[18].as_text();
    let session_key = r[19].as_text();
    ObservationRow {
        observation: Observation {
            parser: r[0].as_text(),
            entity: r[1].as_text(),
            entity_key: r[2].as_text(),
            field: r[3].as_text(),
            value: r[4].as_text(),
            num,
            unit: r[6].as_text(),
            stream: r[7].as_text(),
            packet_id: r[8].as_i64(),
            packet_offset: r[9].as_i64(),
            packet_len: r[10].as_i64(),
            offset: r[11].as_i64(),
            length: r[12].as_i64(),
            time: r[13].as_f64(),
            skill: r[14].as_i64(),
            target: r[15].as_i64(),
            direction: r[16].as_i64(),
        },
        session,
        path,
        session_key,
    }
}

/// Текущее время строкой — для отметок «когда поглощено».
fn now_text() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    secs.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "pwtool_base_{}_{}_{}",
            tag,
            std::process::id(),
            now_text()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn создание_и_чтение() {
        let dir = temp_dir("base");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let (c, g, f, o, s) = base.counts().expect("счётчики");
        assert_eq!((c, g, f, o, s), (0, 0, 0, 0, 0));
        assert!(base.path().ends_with(DB_FILE));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_and_merit_queries_use_stable_character_observations() {
        let dir = temp_dir("character_profile");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let session = base
            .session_id("profile-session", &dir, "2026-11-23_08-00-00")
            .expect("запись");
        base.add_observations(
            session,
            &[
                Observation {
                    entity: "character".into(),
                    entity_key: "7".into(),
                    field: "Класс".into(),
                    value: "Воин".into(),
                    ..Default::default()
                },
                Observation {
                    entity: "character".into(),
                    entity_key: "7".into(),
                    field: "HP".into(),
                    value: "100".into(),
                    ..Default::default()
                },
                Observation {
                    entity: "character".into(),
                    entity_key: "7".into(),
                    field: "Координата X".into(),
                    value: "12".into(),
                    ..Default::default()
                },
                Observation {
                    entity: "character".into(),
                    entity_key: "7".into(),
                    field: "Доблесть".into(),
                    value: "4".into(),
                    ..Default::default()
                },
                Observation {
                    entity: "character_candidate".into(),
                    entity_key: "Без ID".into(),
                    field: "Никнейм".into(),
                    value: "Без ID".into(),
                    ..Default::default()
                },
            ],
        )
        .expect("наблюдения");

        let profile = base.character_field_values().expect("профиль");
        assert!(profile
            .iter()
            .any(|value| value.character_id == 7 && value.field == "HP" && value.value == "100"));
        assert!(!profile.iter().any(|value| value.field == "Координата X"));
        assert!(!profile.iter().any(|value| value.character_id != 7));
        let merit = base.merit_observations().expect("доблесть");
        assert_eq!(merit.len(), 1);
        assert_eq!(merit[0].character_id, 7);
        assert_eq!(merit[0].session, "2026-11-23_08-00-00");
        drop(base);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guild_unity_query_reads_normalized_and_legacy_fields() {
        let dir = temp_dir("guild_unity");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        for (name, field, value) in [
            ("2026-11-23_08-00-00", "Фонд", "17"),
            ("2026-11-24_08-00-00", "Рейтинг единства", "23"),
        ] {
            let session = base.session_id(name, &dir, name).expect("создать запись");
            base.add_observation(
                session,
                &Observation {
                    entity: "guild".into(),
                    entity_key: "41".into(),
                    field: field.into(),
                    value: value.into(),
                    ..Default::default()
                },
            )
            .expect("наблюдение");
        }

        let observations = base.guild_unity_observations().expect("история рейтинга");
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[0].value, "17");
        assert_eq!(observations[1].value, "23");
        assert_eq!(observations[1].session, "2026-11-24_08-00-00");
        drop(base);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn объединение_баз_сохраняет_происхождение_и_не_дублирует_записи() {
        let target_dir = temp_dir("merge_target");
        let source_dir = temp_dir("merge_source с пробелом");
        if !crate::sqlite::available() {
            return;
        }
        let target = Base::open(&target_dir).expect("целевая база");
        let source = Base::open(&source_dir).expect("исходная база");

        let mut target_characters = BTreeMap::new();
        target_characters.insert(
            7,
            crate::db::Character {
                id: 7,
                nickname: "Старый".into(),
                ..Default::default()
            },
        );
        target
            .save_characters(&target_characters)
            .expect("персонаж назначения");
        target
            .conn
            .exec("insert into skills(id, name_rus) values(1, '')")
            .expect("пустая строка каталога");
        let target_session = target
            .session_id("shared-session", &target_dir, "общая")
            .expect("общая сессия");
        target
            .add_observation(
                target_session,
                &Observation {
                    entity: "character".into(),
                    entity_key: "7".into(),
                    field: "Никнейм".into(),
                    value: "Старый".into(),
                    ..Default::default()
                },
            )
            .expect("наблюдение назначения");

        let mut source_characters = BTreeMap::new();
        source_characters.insert(
            7,
            crate::db::Character {
                id: 7,
                nickname: "Новый".into(),
                ..Default::default()
            },
        );
        source_characters.insert(
            8,
            crate::db::Character {
                id: 8,
                nickname: "Добавленный".into(),
                ..Default::default()
            },
        );
        source
            .save_characters(&source_characters)
            .expect("персонажи источника");
        source
            .conn
            .exec(
                "insert into skills(id, name_rus) values(1, 'Название'), (2, 'Новое умение');
                 insert into skill_strings(id, name_rus, desc_rus)
                    values(1, 'Название из строки', 'Описание');
                 insert into monsters(id, name, level) values(1, 'Монстр', 10)",
            )
            .expect("каталоги источника");
        let shared_session = source
            .session_id("shared-session", &source_dir, "общая")
            .expect("общая сессия источника");
        source
            .add_observation(
                shared_session,
                &Observation {
                    entity: "character".into(),
                    entity_key: "7".into(),
                    field: "Никнейм".into(),
                    value: "Новый".into(),
                    ..Default::default()
                },
            )
            .expect("дублируемое наблюдение");
        let unique_session = source
            .session_id("unique-session", &source_dir, "новая")
            .expect("новая сессия");
        source
            .add_observation(
                unique_session,
                &Observation {
                    entity: "character".into(),
                    entity_key: "8".into(),
                    field: "Никнейм".into(),
                    value: "Добавленный".into(),
                    ..Default::default()
                },
            )
            .expect("наблюдение персонажа");
        let hit_id = source
            .add_observation(
                unique_session,
                &Observation {
                    entity: "hit".into(),
                    entity_key: "1".into(),
                    field: "урон".into(),
                    value: "125".into(),
                    num: Some(125.0),
                    ..Default::default()
                },
            )
            .expect("наблюдение удара");
        source
            .link_fact_sources("урон_навыка", "11", &[hit_id])
            .expect("происхождение факта");
        let mut source_facts = BTreeMap::new();
        source_facts.insert(
            ("урон_навыка".into(), "11".into()),
            crate::db::Fact {
                kind: "урон_навыка".into(),
                key: "11".into(),
                value: 150.0,
                unit: "урон".into(),
                seen: 1,
            },
        );
        source.save_facts(&source_facts).expect("факт источника");

        let source_counts = source.counts().expect("счётчики источника");
        let report = target.merge_database(source.path()).expect("объединение");

        assert_eq!(report.added_sessions, 1);
        assert_eq!(report.duplicate_sessions, 1);
        assert_eq!(report.added_observations, 2);
        assert_eq!(report.conflict_count, 2);
        assert_eq!(report.unmerged_facts, 1);
        assert!(report
            .conflicts
            .iter()
            .any(|conflict| conflict.contains("неполные факты")));
        assert_eq!(report.added_characters, 1);
        assert_eq!(target.counts().unwrap().3, 3);
        assert_eq!(source.counts().unwrap(), source_counts);
        assert_eq!(
            target.characters().unwrap().get(&7).unwrap().nickname,
            "Старый"
        );
        assert_eq!(
            target.characters().unwrap().get(&8).unwrap().nickname,
            "Добавленный"
        );
        assert_eq!(
            target
                .conn
                .scalar("select name_rus from skills where id = 1", &[])
                .unwrap()
                .as_text(),
            "Название"
        );
        assert_eq!(
            target
                .conn
                .scalar("select count(*) from skills", &[])
                .unwrap()
                .as_i64(),
            Some(2)
        );
        assert_eq!(
            target
                .conn
                .scalar("select desc_rus from skill_strings where id = 1", &[])
                .unwrap()
                .as_text(),
            "Описание"
        );
        assert_eq!(
            target
                .conn
                .scalar("select name from monsters where id = 1", &[])
                .unwrap()
                .as_text(),
            "Монстр"
        );
        let facts = target.facts().unwrap();
        assert_eq!(
            facts
                .get(&("урон_навыка".into(), "11".into()))
                .unwrap()
                .value,
            125.0
        );
        let fact_observations = target.observations_of_fact("урон_навыка", "11").unwrap();
        assert_eq!(fact_observations.len(), 1);
        assert_eq!(fact_observations[0].session_key, "unique-session");

        drop(source);
        drop(target);
        let _ = fs::remove_dir_all(&target_dir);
        let _ = fs::remove_dir_all(&source_dir);
    }

    #[test]
    fn состав_и_связи_сохраняются_рядом_с_наблюдениями() {
        let dir = temp_dir("roster_links");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let session = base
            .session_id("roster-session", &dir, "2026-12-04_14-13-26")
            .expect("запись");
        base.save_roster(session, &[(7, "Воин".into()), (8, "Лучник".into())])
            .expect("состав");
        base.save_entity_links(
            session,
            &[
                crate::db::EntityLink {
                    entity_id: Some(7),
                    nickname: "Воин".into(),
                    character_id: 7,
                    kind: crate::db::MatchKind::Id,
                },
                crate::db::EntityLink {
                    entity_id: Some(9),
                    nickname: "Новое имя".into(),
                    character_id: 8,
                    kind: crate::db::MatchKind::Nickname,
                },
            ],
        )
        .expect("связи");

        let roster = base.roster_of_session(session).expect("состав записи");
        assert_eq!(roster.len(), 2);
        assert!(roster.contains(&(7, "Воин".to_string())));

        let links = base.character_links().expect("связи");
        assert_eq!(links.get(&7).unwrap().by_id, 1);
        assert_eq!(links.get(&8).unwrap().by_nickname, 1);

        // Пересборка базы чистит и состав, и связи.
        base.clear_rebuild_data().expect("очистка");
        assert!(base.character_links().unwrap().is_empty());
        assert!(base.roster_of_session(session).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn спорная_связь_не_связывается_даже_при_уникальном_нике() {
        let dir = temp_dir("conflict_link");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let mut characters = BTreeMap::new();
        characters.insert(
            7,
            crate::db::Character {
                id: 7,
                nickname: "Спорный".into(),
                ..Default::default()
            },
        );
        base.save_characters(&characters).expect("персонаж");
        let session = base
            .session_id("conflict-session", &dir, "2026-12-04_14-13-26")
            .expect("запись");
        base.add_observation(
            session,
            &Observation {
                entity: "character_candidate".into(),
                entity_key: "Спорный".into(),
                field: "Никнейм".into(),
                value: "Спорный".into(),
                ..Default::default()
            },
        )
        .expect("наблюдение-кандидат");
        base.save_entity_links(
            session,
            &[crate::db::EntityLink {
                entity_id: Some(5),
                nickname: "Спорный".into(),
                character_id: 0,
                kind: crate::db::MatchKind::Conflict,
            }],
        )
        .expect("спорная связь");

        base.link_character_candidates().expect("связывание кандидатов");
        let rows = base
            .conn
            .query(
                "select entity, entity_key from observations where entity_key = 'Спорный'",
                &[],
            )
            .expect("проверка кандидата");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_text(), "character_candidate");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn объединение_переносит_состав_и_связи_с_пересчётом_сессий() {
        let target_dir = temp_dir("merge_links_target");
        let source_dir = temp_dir("merge_links_source");
        if !crate::sqlite::available() {
            return;
        }
        let target = Base::open(&target_dir).expect("целевая база");
        let source = Base::open(&source_dir).expect("исходная база");
        let session = source
            .session_id("links-session", &source_dir, "2026-12-04_14-13-26")
            .expect("сессия источника");
        source
            .save_roster(session, &[(7, "Воин".into())])
            .expect("состав источника");
        source
            .save_entity_links(
                session,
                &[crate::db::EntityLink {
                    entity_id: Some(7),
                    nickname: "Воин".into(),
                    character_id: 7,
                    kind: crate::db::MatchKind::Id,
                }],
            )
            .expect("связи источника");
        source.add_observation(
            session,
            &Observation {
                entity: "character".into(),
                entity_key: "7".into(),
                field: "Никнейм".into(),
                value: "Воин".into(),
                ..Default::default()
            },
        )
        .expect("наблюдение источника");

        target.merge_database(source.path()).expect("объединение");
        let sessions = target.sessions().expect("записи целевой базы");
        let (_, _, name) = sessions
            .iter()
            .find(|(key, _, _)| key == "links-session")
            .expect("перенесённая запись");
        assert_eq!(name, "2026-12-04_14-13-26");
        let session_id = target
            .conn
            .scalar("select id from sessions where key = 'links-session'", &[])
            .expect("номер записи")
            .as_i64()
            .unwrap_or_default();
        let roster = target
            .roster_of_session(session_id)
            .expect("состав после объединения");
        assert!(roster.contains(&(7, "Воин".to_string())));
        let links = target.character_links().expect("связи после объединения");
        assert_eq!(links.get(&7).unwrap().by_id, 1);
        drop(source);
        drop(target);
        let _ = fs::remove_dir_all(&target_dir);
        let _ = fs::remove_dir_all(&source_dir);
    }

    #[test]
    fn персонажи_пишутся_и_читаются() {
        let dir = temp_dir("chars");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let mut map = BTreeMap::new();
        map.insert(
            7u32,
            crate::db::Character {
                id: 7,
                nickname: "Вася".into(),
                class: "Воин".into(),
                clan: "Клан".into(),
                guild_id: Some(1),
                level: "50".into(),
                post: "Мастер".into(),
                merit: "10".into(),
                seen: 3,
                previous_nickname: String::new(),
                previous_class: String::new(),
            },
        );
        base.save_characters(&map).expect("запись");
        let back = base.characters().expect("чтение");
        let c = back.get(&7).expect("персонаж");
        assert_eq!(c.nickname, "Вася");
        assert_eq!(c.clan, "Клан");
        assert_eq!(c.seen, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn удаление_персонажа_удаляет_его_наблюдения_и_связи() {
        let dir = temp_dir("delete_character");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let mut characters = BTreeMap::new();
        characters.insert(
            123,
            crate::db::Character {
                id: 123,
                nickname: "повреждённая запись".into(),
                ..Default::default()
            },
        );
        base.save_characters(&characters).expect("персонаж");
        let sid = base.session_id("key", &dir, "запись").expect("сессия");
        let observation = Observation {
            parser: "tables.clan".into(),
            entity: "character".into(),
            entity_key: "123".into(),
            field: "Никнейм".into(),
            value: "повреждённая запись".into(),
            ..Default::default()
        };
        let observation_id = base.add_observation(sid, &observation).expect("наблюдение");
        base.link_fact_sources("test", "123", &[observation_id])
            .expect("связь");

        base.delete_character(123).expect("удаление");

        assert!(!base.characters().expect("персонажи").contains_key(&123));
        assert!(base
            .observations_of("character", "123")
            .expect("наблюдения")
            .is_empty());
        assert!(base
            .observations_of_fact("test", "123")
            .expect("связи")
            .is_empty());
        assert!(base
            .excluded_character_ids()
            .expect("исключённые")
            .contains(&123));
        base.save_characters(&characters)
            .expect("исключение сохраняется при повторной записи");
        assert!(!base.characters().expect("персонажи").contains_key(&123));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn история_никнеймов_связывает_однозначные_кандидаты() {
        let dir = temp_dir("nickname_history");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let mut characters = BTreeMap::new();
        characters.insert(
            7,
            crate::db::Character {
                id: 7,
                nickname: "Новый".into(),
                ..Default::default()
            },
        );
        base.save_characters(&characters).expect("персонаж");
        let sid = base.session_id("key", &dir, "запись").expect("сессия");
        base.add_observation(
            sid,
            &Observation {
                parser: "tables.clan".into(),
                entity: "character".into(),
                entity_key: "7".into(),
                field: "Никнейм".into(),
                value: "Старый".into(),
                ..Default::default()
            },
        )
        .expect("старый ник");
        base.add_observation(
            sid,
            &Observation {
                parser: "chat".into(),
                entity: "character_candidate".into(),
                entity_key: "Старый".into(),
                field: "Никнейм".into(),
                value: "Старый".into(),
                ..Default::default()
            },
        )
        .expect("кандидат из чата");

        assert_eq!(
            base.character_nickname_history()
                .expect("история")
                .get(&7)
                .unwrap(),
            &vec!["Старый".to_string()]
        );
        assert_eq!(base.link_character_candidates().expect("связать"), 1);
        assert!(base
            .observations_of("character_candidate", "Старый")
            .expect("кандидаты")
            .is_empty());
        assert_eq!(
            base.observations_of("character", "7")
                .expect("персонаж")
                .len(),
            2
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn импорт_каталога_умений_сохраняет_точное_имя_и_кандидат() {
        let dir = temp_dir("skills");
        if !crate::sqlite::available() {
            return;
        }
        let source_path = dir.join("skills.db");
        let source = Conn::open(&source_path).expect("исходная база");
        source
            .exec(
                "create table skills(
                    skill_id integer primary key, skill_id_hex text, name_rus text,
                    name_en text, name_raw text, icon text, icon_pack text, hits integer,
                    total_damage integer, known_name integer, known_icon integer,
                    sources text, name_str text
                 );
                 create table skillstr(
                    skill_id integer primary key, name_rus text, desc_rus text, facts text
                 );
                 insert into skills values(42, '0x002A', 'Точное имя', '', '', '', '', 1, 2, 1, 0, 'test', '');
                 insert into skillstr values(420, 'Кандидат', 'Описание', '{}');",
            )
            .expect("данные источника");
        drop(source);

        let base = Base::open(&dir).expect("открытие базы");
        base.import_skill_database(&source_path)
            .expect("импорт умений");
        assert_eq!(base.catalog_counts().expect("счётчики"), (1, 1, 2, 0));
        let rows = base.skill_names().expect("имена");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].name, "Точное имя");
        assert_eq!(rows[0].priority, 3);
        assert_eq!(rows[1].name, "Кандидат");
        assert_eq!(rows[1].priority, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn наблюдения_сохраняют_происхождение() {
        let dir = temp_dir("obs");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let sid = base
            .session_id("abc", &dir, "запись 1")
            .expect("запись сессии");
        let o = Observation {
            parser: "damage".into(),
            entity: "hit".into(),
            entity_key: "0".into(),
            field: "урон".into(),
            value: "120".into(),
            num: Some(120.0),
            stream: "s2c".into(),
            packet_id: Some(34),
            packet_offset: Some(4096),
            offset: Some(4104),
            length: Some(4),
            ..Default::default()
        };
        let id = base.add_observation(sid, &o).expect("наблюдение");
        base.link_fact_sources("урон_навыка", "12", &[id])
            .expect("связь");
        let rows = base.observations_of("hit", "0").expect("чтение");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].observation.packet_offset, Some(4096));
        assert_eq!(rows[0].observation.offset, Some(4104));
        assert_eq!(rows[0].session, "запись 1");
        let fact_rows = base
            .observations_of_fact("урон_навыка", "12")
            .expect("факт");
        assert_eq!(fact_rows.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn повторное_поглощение_видно() {
        let dir = temp_dir("absorbed");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        assert!(!base.is_absorbed("k1").expect("проверка"));
        base.mark_absorbed("k1", &dir, "запись").expect("отметка");
        assert!(base.is_absorbed("k1").expect("проверка"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn запись_без_потоков_опознаётся_по_пути() {
        let dir = temp_dir("nokey");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let a = base.session_id("", &dir, "запись").expect("сессия");
        let b = base.session_id("", &dir, "запись").expect("сессия");
        assert_eq!(a, b, "один и тот же путь — одна и та же запись");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn поиск_по_значению_находит_источник() {
        let dir = temp_dir("search");
        if !crate::sqlite::available() {
            return;
        }
        let base = Base::open(&dir).expect("открытие");
        let sid = base
            .session_id("k1", &dir, "запись 1")
            .expect("запись сессии");
        let o = Observation {
            parser: "tables.clan".into(),
            entity: "character".into(),
            entity_key: "42".into(),
            field: "Никнейм".into(),
            value: "Страж".into(),
            stream: "s2c".into(),
            packet_id: Some(7),
            offset: Some(100),
            ..Default::default()
        };
        base.add_observation(sid, &o).expect("наблюдение");
        let found = base.search_value("Страж", 10).expect("поиск");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].observation.field, "Никнейм");
        assert_eq!(found[0].observation.packet_id, Some(7));
        assert!(base
            .search_value("Несуществующее", 10)
            .expect("поиск")
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
