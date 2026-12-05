// Насколько словари подходят к записи.
//
// Словари навыков и монстров приходят из пользовательских файлов
// (`PWtool\skills\*.csv`, `PWtool\Таблицы\monsters.csv`). Если клиент
// обновился, часть ID в трафике будет новой — и подписи пропадут. Но
// «пропали подписи» заметят не все: пустых названий в таблице много,
// и это выглядит как обычная таблица.
//
// Поэтому считаем покрытие: сколько разных ID встретилось в разборе и
// сколько из них словарь назвал. Если половина или больше имён
// отсутствует — словарь устарел, и об этом лучше сказать прямо.
//
// Модуль чистый: ни egui, ни файлов — только числа, поэтому проверяется
// обычными тестами.

/// Сколько примеров нехватки показывать в подсказке.
pub const MAX_MISSING: usize = 12;

/// Покрытие словаря по одной записи.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fit {
    /// Сколько разных ID встретилось в разборе.
    pub seen: usize,
    /// Сколько из них словарь назвал.
    pub known: usize,
    /// ID без названия (первые `MAX_MISSING`).
    pub missing: Vec<u32>,
}

/// Доля названных ID в процентах.
impl Fit {
    pub fn percent(&self) -> f64 {
        if self.seen == 0 {
            return 100.0;
        }
        self.known as f64 * 100.0 / self.seen as f64
    }

    /// Словарь явно устарел: встретилось много ID, а назван меньше
    /// половины. Мало встреченных ID не считаем проблемой — это просто
    /// короткий бой.
    pub fn is_stale(&self) -> bool {
        self.seen >= 5 && self.known * 2 < self.seen
    }

    /// Подсказка для интерфейса; `None`, если всё в порядке.
    pub fn hint(&self, what: &str) -> Option<String> {
        if !self.is_stale() {
            return None;
        }
        let mut s = format!(
            "Словарь {} устарел: из {} ID в разборе названо {} ({}%).",
            what,
            self.seen,
            self.known,
            self.percent().round() as i64
        );
        if !self.missing.is_empty() {
            let list: Vec<String> = self
                .missing
                .iter()
                .map(|id| format!("0x{:04X}", id))
                .collect();
            s.push_str(" Без названия: ");
            s.push_str(&list.join(", "));
            s.push('.');
        }
        Some(s)
    }
}

/// Посчитать покрытие: `ids` — разные ID из разбора, `known` — какие из
/// них словарь назвал.
pub fn fit<'a, I, F>(ids: I, mut named: F) -> Fit
where
    I: IntoIterator<Item = u32>,
    F: FnMut(u32) -> bool,
{
    let mut all: Vec<u32> = Vec::new();
    for id in ids {
        if !all.contains(&id) {
            all.push(id);
        }
    }
    all.sort_unstable();
    let mut out = Fit {
        seen: all.len(),
        ..Fit::default()
    };
    for id in &all {
        if named(*id) {
            out.known += 1;
        } else if out.missing.len() < MAX_MISSING {
            out.missing.push(*id);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn пустой_разбор_не_считается_проблемой() {
        let f = fit(Vec::<u32>::new(), |_| true);
        assert_eq!(f.seen, 0);
        assert_eq!(f.percent(), 100.0);
        assert!(!f.is_stale());
        assert!(f.hint("навыков").is_none());
    }

    #[test]
    fn все_названы() {
        let f = fit(vec![1, 2, 3], |_| true);
        assert_eq!(f.seen, 3);
        assert_eq!(f.known, 3);
        assert_eq!(f.percent(), 100.0);
        assert!(!f.is_stale());
        assert!(f.hint("навыков").is_none());
    }

    #[test]
    fn половина_без_имён_считается_устареванием() {
        // 6 разных ID, названы 2 — меньше половины.
        let f = fit(vec![1, 2, 3, 4, 5, 6], |id| id <= 2);
        assert_eq!(f.seen, 6);
        assert_eq!(f.known, 2);
        assert!(f.is_stale());
        let h = f.hint("навыков").expect("подсказка");
        assert!(h.contains("устарел"));
        assert!(h.contains("0x0003"), "в подсказке есть примеры: {}", h);
    }

    #[test]
    fn ровно_половина_не_считается_устареванием() {
        // 4 ID, названы 2 — ровно половина, это ещё не «устарело».
        let f = fit(vec![1, 2, 3, 4], |id| id <= 2);
        assert_eq!(f.known, 2);
        assert!(!f.is_stale());
    }

    #[test]
    fn мало_идентов_не_считается_устареванием() {
        // Всего 3 ID и ни одного названия: короткий бой, а не старый словарь.
        let f = fit(vec![1, 2, 3], |_| false);
        assert_eq!(f.seen, 3);
        assert!(!f.is_stale());
    }

    #[test]
    fn повторы_считаются_один_раз() {
        let f = fit(vec![7, 7, 7, 9], |id| id == 7);
        assert_eq!(f.seen, 2);
        assert_eq!(f.known, 1);
        assert_eq!(f.missing, vec![9]);
    }

    #[test]
    fn примеров_без_имени_не_больше_лимита() {
        let ids: Vec<u32> = (1..=100).collect();
        let f = fit(ids, |_| false);
        assert_eq!(f.seen, 100);
        assert_eq!(f.known, 0);
        assert_eq!(f.missing.len(), MAX_MISSING);
    }
}
