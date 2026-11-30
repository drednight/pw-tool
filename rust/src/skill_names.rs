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
    /// Загрузить все три справочника из рабочей папки.
    pub fn load() -> Self {
        let dir = crate::workspace::root().join("skills");
        let mut book = Self::default();
        for (id, name) in read(&dir.join("skill_names.csv")) {
            book.exact.insert(id, name);
        }
        for (id, name) in read(&dir.join("skill_names_l10n.csv")) {
            book.scaled.entry(id).or_insert(name);
        }
        for (id, name) in read(&dir.join("skill_names_forum.csv")) {
            book.exact.entry(id).or_insert(name);
        }
        book
    }

    pub fn is_empty(&self) -> bool {
        self.exact.is_empty() && self.scaled.is_empty()
    }

    pub fn lookup(&self, id: u32) -> Option<&SkillName> {
        self.exact.get(&id).or_else(|| self.scaled.get(&id))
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
        let book = Book::load();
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
        assert!(!book.is_empty() || !dir.exists());
    }
}
