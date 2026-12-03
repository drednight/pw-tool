// Две записи рядом: сравнение строк таблиц построчно.
//
// Вкладка «Сравнение» показывает сводку (покрытие, типы пакетов, число
// строк), но не сами строки. А самое интересное в сравнении двух записей —
// это разница в конкретных строках: кто вступил в гильд, у кого изменился
// урон, какая запись исчезла.
//
// Здесь — чистая логика: две таблицы сопоставляются по ключу и получается
// список различий. Модуль без egui и без файлов, поэтому проверяется
// обычными тестами.

/// Что случилось со строкой.
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    /// Есть в обеих таблицах.
    Same,
    /// Есть только в первой таблице.
    OnlyFirst,
    /// Есть только во второй.
    OnlySecond,
    /// Есть в обеих, но значения отличаются.
    Changed,
}

/// Строка с пометкой, что с ней случилось.
#[derive(Clone, Debug, PartialEq)]
pub struct RowChange {
    /// Ключ строки (например, ник или ID).
    pub key: String,
    /// Что изменилось.
    pub change: Change,
    /// Какие поля отличаются (для `Changed`).
    pub fields: Vec<String>,
}

/// Сопоставить две таблицы по ключу.
///
/// `rows` — строки таблицы; первая ячейка считается ключом. Ячейки
/// сопоставляются по индексу, поэтому в обеих таблицах должен быть один и
/// тот же порядок столбцов.
pub fn compare(a: &[Vec<String>], b: &[Vec<String>]) -> Vec<RowChange> {
    let key_of = |r: &Vec<String>| r.first().cloned().unwrap_or_default();
    let mut out: Vec<RowChange> = Vec::new();

    let mut idx_b: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for (i, r) in b.iter().enumerate() {
        idx_b.entry(key_of(r)).or_insert(i);
    }
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();

    for ra in a {
        let key = key_of(ra);
        seen.insert(key.clone());
        match idx_b.get(&key) {
            None => out.push(RowChange {
                key,
                change: Change::OnlyFirst,
                fields: Vec::new(),
            }),
            Some(&i) => {
                let rb = &b[i];
                let mut fields = Vec::new();
                let n = ra.len().max(rb.len());
                for c in 1..n {
                    let va = ra.get(c).map(|s| s.as_str()).unwrap_or("");
                    let vb = rb.get(c).map(|s| s.as_str()).unwrap_or("");
                    if va != vb {
                        fields.push(c.to_string());
                    }
                }
                let change = if fields.is_empty() {
                    Change::Same
                } else {
                    Change::Changed
                };
                out.push(RowChange {
                    key,
                    change,
                    fields,
                });
            }
        }
    }
    for rb in b {
        let key = key_of(rb);
        if !seen.contains(&key) {
            out.push(RowChange {
                key,
                change: Change::OnlySecond,
                fields: Vec::new(),
            });
        }
    }
    out
}

/// Сколько строк каждого вида.
pub fn counts(rows: &[RowChange]) -> (usize, usize, usize, usize) {
    let mut same = 0;
    let mut changed = 0;
    let mut only_first = 0;
    let mut only_second = 0;
    for r in rows {
        match r.change {
            Change::Same => same += 1,
            Change::Changed => changed += 1,
            Change::OnlyFirst => only_first += 1,
            Change::OnlySecond => only_second += 1,
        }
    }
    (same, changed, only_first, only_second)
}

/// Короткое резюме для интерфейса.
pub fn summary(rows: &[RowChange]) -> String {
    let (same, changed, only_first, only_second) = counts(rows);
    format!(
        "совпало {}, отличается {}, только в первой {}, только во второй {}",
        same, changed, only_first, only_second
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(key: &str, vals: &[&str]) -> Vec<String> {
        let mut v = vec![key.to_string()];
        v.extend(vals.iter().map(|s| s.to_string()));
        v
    }

    #[test]
    fn одинаковые_таблицы_совпадают_целиком() {
        let a = vec![row("Aa", &["1"]), row("Bb", &["2"])];
        let b = vec![row("Aa", &["1"]), row("Bb", &["2"])];
        let out = compare(&a, &b);
        assert_eq!(out.len(), 2);
        assert!(out.iter().all(|r| r.change == Change::Same));
        assert_eq!(counts(&out), (2, 0, 0, 0));
    }

    #[test]
    fn изменённое_значение_отмечается_с_номером_поля() {
        let a = vec![row("Aa", &["1", "10"])];
        let b = vec![row("Aa", &["1", "20"])];
        let out = compare(&a, &b);
        assert_eq!(out[0].change, Change::Changed);
        // Отличается столбец с индексом 2 (нулевой — ключ).
        assert_eq!(out[0].fields, vec!["2".to_string()]);
    }

    #[test]
    fn строки_только_в_одной_из_таблиц() {
        let a = vec![row("Aa", &["1"]), row("Bb", &["2"])];
        let b = vec![row("Aa", &["1"]), row("Cc", &["3"])];
        let out = compare(&a, &b);
        let only_a = out.iter().find(|r| r.key == "Bb").unwrap();
        let only_b = out.iter().find(|r| r.key == "Cc").unwrap();
        assert_eq!(only_a.change, Change::OnlyFirst);
        assert_eq!(only_b.change, Change::OnlySecond);
        assert_eq!(counts(&out), (1, 0, 1, 1));
    }

    #[test]
    fn разные_длины_строк_не_ломают_сравнение() {
        let a = vec![row("Aa", &["1", "2", "3"])];
        let b = vec![row("Aa", &["1"])];
        let out = compare(&a, &b);
        assert_eq!(out[0].change, Change::Changed);
        // Столбцы 2 и 3 отличаются (во второй таблице их нет).
        assert_eq!(out[0].fields.len(), 2);
        assert_eq!(out[0].fields, vec!["2".to_string(), "3".to_string()]);
    }

    #[test]
    fn пустые_таблицы_не_дают_разностей() {
        let out = compare(&[], &[]);
        assert!(out.is_empty());
        assert!(summary(&out).contains("совпало 0"));
    }

    #[test]
    fn резюме_считает_все_виды() {
        let a = vec![row("Aa", &["1"]), row("Bb", &["2"])];
        let b = vec![row("Aa", &["9"]), row("Cc", &["3"])];
        let s = summary(&compare(&a, &b));
        assert!(s.contains("совпало 0"));
        assert!(s.contains("отличается 1"));
        assert!(s.contains("только в первой 1"));
        assert!(s.contains("только во второй 1"));
    }
}
