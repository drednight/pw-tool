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
//
// Происхождение — главное отличие от прежней базы: по любому значению можно
// сказать, откуда оно взялось, и открыть нужное место в потоке.
//
// Схема помечена версией в `PRAGMA user_version`: при изменении структуры
// версия поднимается, и миграция выполняется по шагам.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::sqlite::{Conn, Value};

/// Имя файла базы в папке базы.
pub const DB_FILE: &str = "pwtool.db";
/// Текущая версия схемы.
pub const SCHEMA_VERSION: i64 = 1;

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

// ─────────────────────────────── сама база ───────────────────────────────

/// Открытая база.
pub struct Base {
    conn: Conn,
    path: PathBuf,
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
        if !existed {
            base.migrate_legacy(dir)?;
        }
        Ok(base)
    }

    /// Путь к файлу базы.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Создать таблицы, если их ещё нет, и обновить версию схемы.
    fn ensure_schema(&self) -> Result<(), String> {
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
             create table if not exists characters (
                id integer primary key,
                nickname text not null default '',
                class text not null default '',
                clan text not null default '',
                level text not null default '',
                post text not null default '',
                merit text not null default '',
                seen integer not null default 0
             );
             create table if not exists guilds (
                id integer primary key,
                name text not null default '',
                members text not null default '',
                seen integer not null default 0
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
             create index if not exists obs_session on observations(session_id);
             create index if not exists obs_entity on observations(entity, entity_key);
             create index if not exists obs_fact on fact_sources(fact_kind, fact_key);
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
            &[
                Value::Text(key.to_string()),
                Value::Text(value.to_string()),
            ],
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
        let rows = self.conn.query(
            "select key, path, name from sessions order by id",
            &[],
        )?;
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
            "select id, nickname, class, clan, level, post, merit, seen
             from characters order by id",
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
                    clan: r[3].as_text(),
                    level: r[4].as_text(),
                    post: r[5].as_text(),
                    merit: r[6].as_text(),
                    seen: r[7].as_i64().unwrap_or(0).max(0) as usize,
                },
            );
        }
        Ok(out)
    }

    /// Записать персонажей (заменяет содержимое таблицы).
    pub fn save_characters(
        &self,
        map: &BTreeMap<u32, crate::db::Character>,
    ) -> Result<(), String> {
        self.conn.exec("delete from characters")?;
        for c in map.values() {
            self.conn.query(
                "insert into characters(id, nickname, class, clan, level, post, merit, seen)
                 values(?, ?, ?, ?, ?, ?, ?, ?)",
                &[
                    Value::Int(c.id as i64),
                    Value::Text(c.nickname.clone()),
                    Value::Text(c.class.clone()),
                    Value::Text(c.clan.clone()),
                    Value::Text(c.level.clone()),
                    Value::Text(c.post.clone()),
                    Value::Text(c.merit.clone()),
                    Value::Int(c.seen as i64),
                ],
            )?;
        }
        Ok(())
    }

    // ─────────────────────────────── гильдии ───────────────────────────────

    /// Прочитать все гильдии.
    pub fn guilds(&self) -> Result<BTreeMap<u32, crate::db::Guild>, String> {
        let rows = self.conn.query(
            "select id, name, members, seen from guilds order by id",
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
                    seen: r[3].as_i64().unwrap_or(0).max(0) as usize,
                },
            );
        }
        Ok(out)
    }

    /// Записать гильдии (заменяет содержимое таблицы).
    pub fn save_guilds(&self, map: &BTreeMap<u32, crate::db::Guild>) -> Result<(), String> {
        self.conn.exec("delete from guilds")?;
        for g in map.values() {
            self.conn.query(
                "insert into guilds(id, name, members, seen) values(?, ?, ?, ?)",
                &[
                    Value::Int(g.id as i64),
                    Value::Text(g.name.clone()),
                    Value::Text(g.members.clone()),
                    Value::Int(g.seen as i64),
                ],
            )?;
        }
        Ok(())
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
    pub fn add_observation(
        &self,
        session_id: i64,
        o: &Observation,
    ) -> Result<i64, String> {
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
    pub fn link_fact_sources(
        &self,
        kind: &str,
        key: &str,
        ids: &[i64],
    ) -> Result<(), String> {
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
            &[
                Value::Text(kind.to_string()),
                Value::Text(key.to_string()),
            ],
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
                level: "50".into(),
                post: "Мастер".into(),
                merit: "10".into(),
                seen: 3,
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
        let fact_rows = base.observations_of_fact("урон_навыка", "12").expect("факт");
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
        assert!(base.search_value("Несуществующее", 10).expect("поиск").is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
