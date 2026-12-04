// Справочник монстров из таблицы игры и привязка WID → существо.
//
// Источник монстров: Google Sheets (таблица монстров), сохранённая как
// `PWtool\monsters.csv` (разделитель «;», BOM). Загружается лениво: если файла
// нет, модуль просто возвращает пустой справочник и ничего не ломает.
//
// WID → ID/имя берётся из последнего снимка клиента
// `PWtool\Снимки\<время>_client\entities.csv` (probe, только чтение). Без
// снимка имена целей неизвестны — программа не выдумывает их.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use crate::actions::read_csv;
use crate::characters;
use crate::workspace;

#[derive(Clone, Debug)]
pub struct Monster {
    pub id: u32,
    pub name: String,
    pub group: String,
    pub level: u32,
    pub hp: u64,
    pub phys_attack: String,
    pub magic_attack: String,
    pub max_damage: u64,
}

#[derive(Default)]
pub struct Book {
    pub by_id: BTreeMap<u32, Monster>,
}

fn parse_num(s: &str) -> u64 {
    s.trim()
        .trim_matches('"')
        .chars()
        .filter(|c| !matches!(c, ' ' | '\u{00a0}' | '\u{202f}'))
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

impl Book {
    pub fn path() -> PathBuf {
        workspace::data_file(
            &workspace::tables_dir(),
            "monsters.csv",
            &[workspace::root().join("monsters.csv")],
        )
    }

    pub fn load_csv() -> Self {
        let mut book = Self::default();
        let path = Self::path();
        let Ok((header, rows)) = read_csv(&path) else {
            return book;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(c_id), Some(c_name)) = (col("ID"), col("ИМЯ")) else {
            return book;
        };
        let c_group = col("ГРУППА");
        let c_level = col("УРОВЕНЬ");
        let c_hp = col("ХП");
        let c_phys = col("ФИЗ. АТАКА");
        let c_magic = col("МАГ. АТАКА");
        let c_max = col("МАКС. УРОН");
        let get = |row: &[String], i: Option<usize>| -> String {
            i.and_then(|i| row.get(i)).cloned().unwrap_or_default()
        };
        for row in rows {
            let Ok(id) = get(&row, Some(c_id)).trim().parse::<u32>() else {
                continue;
            };
            let name = get(&row, Some(c_name)).trim().to_string();
            if name.is_empty() {
                continue;
            }
            book.by_id.insert(
                id,
                Monster {
                    id,
                    name,
                    group: get(&row, c_group),
                    level: parse_num(&get(&row, c_level)) as u32,
                    hp: parse_num(&get(&row, c_hp)),
                    phys_attack: get(&row, c_phys),
                    magic_attack: get(&row, c_magic),
                    max_damage: parse_num(&get(&row, c_max)),
                },
            );
        }
        book
    }

    pub fn load_from_base() -> Self {
        let dir = workspace::root().join(crate::db::DIR);
        match crate::base::Base::open(&dir) {
            Ok(store) => {
                if let Err(e) = crate::db::Database::sync_catalogs(&store) {
                    eprintln!("не удалось обновить справочник монстров: {}", e);
                    return Self::load_csv();
                }
                match store.monsters() {
                    Ok(by_id) if !by_id.is_empty() => Self { by_id },
                    Ok(_) => Self::load_csv(),
                    Err(e) => {
                        eprintln!("не удалось прочитать справочник монстров: {}", e);
                        Self::load_csv()
                    }
                }
            }
            Err(e) => {
                eprintln!("не удалось открыть базу для справочника монстров: {}", e);
                Self::load_csv()
            }
        }
    }

    pub fn load() -> Self {
        Self::load_csv()
    }

    pub fn name(&self, id: u32) -> Option<&str> {
        self.by_id.get(&id).map(|m| m.name.as_str())
    }

    /// Поиск по ID или подстроке имени/группы (без учёта регистра).
    pub fn search(&self, query: &str) -> Vec<&Monster> {
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        if let Ok(id) = q.parse::<u32>() {
            if let Some(m) = self.by_id.get(&id) {
                return vec![m];
            }
        }
        self.by_id
            .values()
            .filter(|m| m.name.to_lowercase().contains(&q) || m.group.to_lowercase().contains(&q))
            .collect()
    }
}

/// Существо из снимка клиента: WID → игровой ID и имя.
#[derive(Clone, Debug)]
pub struct WidEntity {
    pub wid: u32,
    pub id: u32,
    pub name: String,
    pub kind: String,
    pub level: u32,
    pub hp: u32,
    pub max_hp: u32,
    pub distance: f32,
}

#[derive(Default)]
pub struct WidMap {
    pub by_wid: BTreeMap<u32, WidEntity>,
    pub path: Option<PathBuf>,
    pub chars: characters::Book,
}

fn latest_entities() -> Option<PathBuf> {
    let base = workspace::snapshots();
    let rd = fs::read_dir(&base).ok()?;
    let mut best: Option<(String, PathBuf)> = None;
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_dir() {
            continue;
        }
        let csv = p.join("entities.csv");
        if !csv.exists() {
            continue;
        }
        let name = p.file_name()?.to_string_lossy().into_owned();
        if best.as_ref().map_or(true, |(n, _)| name > *n) {
            best = Some((name, csv));
        }
    }
    best.map(|(_, p)| p)
}

impl WidMap {
    pub fn load_latest() -> Self {
        let mut map = Self {
            chars: characters::Book::load(),
            ..Default::default()
        };
        let Some(path) = latest_entities() else {
            return map;
        };
        map.path = Some(path.clone());
        let Ok((header, rows)) = read_csv(&path) else {
            return map;
        };
        let col = |name: &str| header.iter().position(|h| h.trim() == name);
        let (Some(c_wid), Some(c_id), Some(c_name)) = (col("wid"), col("id"), col("имя")) else {
            return map;
        };
        let c_kind = col("вид");
        let c_level = col("уровень");
        let c_hp = col("hp");
        let c_max = col("max_hp");
        let c_dist = col("дистанция");
        let get = |row: &[String], i: Option<usize>| -> String {
            i.and_then(|i| row.get(i)).cloned().unwrap_or_default()
        };
        for row in rows {
            let Ok(wid) = get(&row, Some(c_wid)).trim().parse::<u32>() else {
                continue;
            };
            let id = get(&row, Some(c_id)).trim().parse::<u32>().unwrap_or(0);
            let name = get(&row, Some(c_name)).trim().to_string();
            if wid == 0 || (id == 0 && name.is_empty()) {
                continue;
            }
            map.by_wid.insert(
                wid,
                WidEntity {
                    wid,
                    id,
                    name,
                    kind: get(&row, c_kind),
                    level: parse_num(&get(&row, c_level)) as u32,
                    hp: parse_num(&get(&row, c_hp)) as u32,
                    max_hp: parse_num(&get(&row, c_max)) as u32,
                    distance: get(&row, c_dist)
                        .trim()
                        .replace(',', ".")
                        .parse()
                        .unwrap_or(f32::MAX),
                },
            );
        }
        map
    }

    pub fn get(&self, wid: u32) -> Option<&WidEntity> {
        self.by_wid.get(&wid)
    }

    /// Локальный игрок: ближайший «игрок» в снимке (дистанция 0).
    ///
    /// Показывается в сводке по бою: без него непонятно, чей это урон.
    pub fn local_player(&self) -> Option<&WidEntity> {
        self.by_wid
            .values()
            .filter(|e| e.kind.contains("игрок"))
            .min_by(|a, b| a.distance.total_cmp(&b.distance))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_monsters_csv_if_present() {
        let book = Book::load();
        if !book.by_id.is_empty() {
            assert!(book.by_id.len() > 1000);
            assert!(book.search("дракон").len() > 1);
        }
    }

    #[test]
    fn parse_num_handles_spaces() {
        assert_eq!(parse_num("819 073 569"), 819_073_569);
        assert_eq!(parse_num("1\u{00a0}234"), 1234);
    }
}
