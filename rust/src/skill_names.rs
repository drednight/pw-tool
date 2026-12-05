// Подписи навыков для разбора боя.
//
// Источники (все — пользовательские файлы в `PWtool\skills\`, без сетевых
// запросов и без новых зависимостей):
//
//   skill_names.csv       — подтверждённые названия из `skills.db` (таблицы
//                           `skills` и проверенные по бою вхождения `skillstr`);
//   skill_names_l10n.csv  — кандидаты из `skillstr`: сетевой ID = строка / 10.
//                           Для каждого навыка это правдоподобно, но не
//                           доказано, поэтому помечается как неподтверждённое;
//   skill_names_forum.csv — список ID из форума zhyk.org (тема 302730).
//                           Относится к другой версии/серверу — только резерв.
//
// Порядок поиска: точное подтверждённое совпадение → кандидат ×10 →
// неподтверждённое совпадение из форума. К каждой подписи указан источник,
// чтобы нельзя было принять догадку за факт.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct SkillName {
    pub name: String,
    pub source: String,
    pub status: String,
}

#[derive(Default, Clone)]
pub struct Book {
    /// ID из сетевого пакета совпадает с ID в справочнике.
    exact: BTreeMap<u32, SkillName>,
    /// Справочник хранит ID × 10 (проверено для 7936 и 8603; остальное — гипотеза).
    scaled: BTreeMap<u32, SkillName>,
    /// Резервные имена с другого сервера.
    forum: BTreeMap<u32, SkillName>,
}

fn read(path: &Path) -> Vec<(u32, SkillName)> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(_) => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut rows = Vec::new();
    for line in text.lines().skip(1) {
        let line = line.trim_start_matches('\u{feff}');
        let f: Vec<&str> = line.split(';').collect();
        if f.len() < 4 {
            continue;
        }
        let id = match f[0].trim().parse::<u32>() {
            Ok(v) => v,
            Err(_) => continue,
        };
        let name = f[1].trim().trim_matches('"');
        if name.is_empty() {
            continue;
        }
        rows.push((
            id,
            SkillName {
                name: name.to_string(),
                source: f[2].trim().to_string(),
                status: f[3].trim().to_string(),
            },
        ));
    }
    rows
}

impl Book {
    /// Загрузить справочники CSV из рабочей папки.
    pub fn load_files() -> Self {
        let dir = crate::workspace::root().join("skills");
        let mut book = Self::default();
        for (id, name) in read(&dir.join("skill_names.csv")) {
            book.exact.insert(id, name);
        }
        for (id, name) in read(&dir.join("skill_names_l10n.csv")) {
            book.scaled.entry(id).or_insert(name);
        }
        for (id, name) in read(&dir.join("skill_names_forum.csv")) {
            book.forum.entry(id).or_insert(name);
        }
        book
    }

    /// Загрузить из pwtool.db, предварительно импортировав доступные источники.
    pub fn load_from_base() -> Self {
        let dir = crate::workspace::root().join(crate::db::DIR);
        match crate::base::Base::open(&dir) {
            Ok(store) => {
                if let Err(e) = crate::db::Database::sync_catalogs(&store) {
                    eprintln!("не удалось обновить справочник навыков: {}", e);
                    return Self::load_files();
                }
                match store.skill_names() {
                    Ok(rows) if !rows.is_empty() => {
                        let mut book = Self::default();
                        for row in rows {
                            let name = SkillName {
                                name: row.name,
                                source: row.source,
                                status: row.status,
                            };
                            match row.priority {
                                2 => {
                                    book.scaled.entry(row.id).or_insert(name);
                                }
                                1 => {
                                    book.forum.entry(row.id).or_insert(name);
                                }
                                _ => {
                                    book.exact.entry(row.id).or_insert(name);
                                }
                            }
                        }
                        book
                    }
                    Ok(_) => Self::load_files(),
                    Err(e) => {
                        eprintln!("не удалось прочитать справочник навыков: {}", e);
                        Self::load_files()
                    }
                }
            }
            Err(e) => {
                eprintln!("не удалось открыть базу для справочника навыков: {}", e);
                Self::load_files()
            }
        }
    }

    /// Загрузить все три справочника из рабочей папки.
    pub fn load() -> Self {
        Self::load_files()
    }

    /// Подготовить CSV-названия для хранения в SQLite.
    pub fn catalog_rows() -> Vec<crate::base::SkillNameRow> {
        let dir = crate::workspace::root().join("skills");
        let mut rows = Vec::new();
        for (priority, file) in [
            (3, "skill_names.csv"),
            (2, "skill_names_l10n.csv"),
            (1, "skill_names_forum.csv"),
        ] {
            for (id, name) in read(&dir.join(file)) {
                rows.push(crate::base::SkillNameRow {
                    id,
                    name: name.name,
                    source: name.source,
                    status: name.status,
                    priority,
                    source_id: id,
                });
            }
        }
        rows
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.scaled.is_empty() && self.forum.is_empty()
    }

    pub fn lookup(&self, id: u32) -> Option<&SkillName> {
        self.exact
            .get(&id)
            .or_else(|| self.scaled.get(&id))
            .or_else(|| self.forum.get(&id))
    }

    /// Две ячейки для таблицы: название и откуда оно взято.
    pub fn fields(&self, id: u32) -> (String, String) {
        match self.lookup(id) {
            Some(n) => (n.name.clone(), format!("{} ({})", n.source, n.status)),
            None => ("—".to_string(), "не найдено".to_string()),
        }
    }

    /// Короткая подпись для полосок урона и CLI.
    pub fn label(&self, id: u32) -> String {
        match self.lookup(id) {
            Some(n) if n.status.contains("не подтверждено") => {
                format!("{} [?]", n.name)
            }
            Some(n) => n.name.clone(),
            None => format!("0x{:04X}", id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rows() {
        let dir = crate::workspace::root().join("skills");
        let book = Book::load_files();
        // Файлы пользовательские и могут отсутствовать — тест не требует их.
        if dir.join("skill_names.csv").exists() {
            if let Some(n) = book.lookup(7936) {
                assert_eq!(n.name, "Пань Гу·Беглый огонь");
                assert!(n.status.contains("проверено"));
            }
            if let Some(n) = book.lookup(8603) {
                assert_eq!(n.name, "Пань Гу·Стрелы мороза");
            }
        }
        let has_csv = [
            "skill_names.csv",
            "skill_names_l10n.csv",
            "skill_names_forum.csv",
        ]
        .iter()
        .any(|name| dir.join(name).exists());
        assert!(!book.is_empty() || !has_csv);
    }
}
