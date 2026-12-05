// Сравнение двух записей: что изменилось между ними.
//
// Полезно, когда разбираешь один и тот же бой или одну и ту же зону в разные
// дни: видно, какие типы пакетов появились, какие пропали, как изменилось
// покрытие и сколько данных набралось.
//
// Сравниваются вещи, которые можно измерить честно: покрытие разбора,
// число пакетов, распределение типов GNET, таблицы (по числу строк) и
// содержимое отчётов. Ничего не угадывается — только то, что реально есть
// в папках записей.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// Снимок одной записи для сравнения.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub name: String,
    /// Число пакетов GNET.
    pub packets: usize,
    /// Число различных типов.
    pub types: usize,
    /// Распределение типов: тип → число пакетов.
    pub type_counts: BTreeMap<u32, usize>,
    /// Покрытие разбора, проценты.
    pub coverage: Option<f64>,
    /// Оценка качества расшифровки: 0..=100.
    pub score: u32,
    /// Размер расшифрованного s2c.
    pub s2c_bytes: usize,
    /// Число строк в каждой таблице.
    pub tables: BTreeMap<String, usize>,
}

/// Сравнение двух записей.
#[derive(Clone, Debug, Default)]
pub struct Difference {
    /// Типы, появившиеся во второй записи.
    pub new_types: Vec<u32>,
    /// Типы, исчезнувшие во второй записи.
    pub gone_types: Vec<u32>,
    /// Типы, которых стало заметно больше (в процентах).
    pub grew: Vec<(u32, f64)>,
    /// Таблицы, которые появились или исчезли.
    pub table_changes: Vec<(String, i64)>,
    /// Разница покрытия, процентные пункты.
    pub coverage_delta: Option<f64>,
    /// Разница оценки качества.
    pub score_delta: i64,
    /// Разница в числе пакетов.
    pub packet_delta: i64,
    /// Текстовое резюме.
    pub summary: Vec<String>,
}

/// Собрать снимок записи для сравнения.
pub fn snapshot(dir: &Path) -> Option<Snapshot> {
    if !dir.is_dir() {
        return None;
    }
    let name = dir
        .file_name()
        .map(|x| x.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut s = Snapshot {
        name,
        ..Default::default()
    };

    // Поток и его разбор.
    let s2c = dir.join("s2c.bin");
    if s2c.is_file() {
        if let Ok(buf) = fs::read(&s2c) {
            s.s2c_bytes = buf.len();
            let scan = crate::gnet::scan(&buf);
            s.packets = scan.packets.len();
            for p in &scan.packets {
                *s.type_counts.entry(p.kind).or_insert(0) += 1;
            }
            s.types = s.type_counts.len();
            let v = crate::integrity::check(&buf);
            s.score = v.score();
        }
    }

    // Покрытие.
    if let Some(cov) = crate::sessions::coverage_in(dir) {
        s.coverage = Some(cov.parsed_percent());
    }

    // Таблицы: число строк в каждой.
    for sub in [crate::sessions::TABLES_DIR, "Разборы", "разборы"] {
        let tdir = dir.join(sub);
        let Ok(rd) = fs::read_dir(&tdir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension()
                .map(|x| x.eq_ignore_ascii_case("csv"))
                .unwrap_or(false)
            {
                if let Ok(text) = fs::read_to_string(&p) {
                    let rows = text.lines().filter(|l| !l.trim().is_empty()).count();
                    let label = p
                        .file_stem()
                        .map(|x| x.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    s.tables.insert(label, rows);
                }
            }
        }
    }
    Some(s)
}

/// Таблицы записи: имя файла и число строк.
///
/// Нужно, чтобы сравнить две записи поимённо: сводка показывает числа, а
/// сравнение построчно — конкретные строки.
pub fn table_files(dir: &Path) -> Vec<(String, usize)> {
    let tdir = dir.join(crate::sessions::TABLES_DIR);
    let Ok(rd) = fs::read_dir(&tdir) else {
        return Vec::new();
    };
    let mut out: Vec<(String, usize)> = Vec::new();
    for e in rd.flatten() {
        let p = e.path();
        if !p
            .extension()
            .map(|x| x.eq_ignore_ascii_case("csv"))
            .unwrap_or(false)
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let rows = text.lines().filter(|l| !l.trim().is_empty()).count();
        let label = p
            .file_stem()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        out.push((label, rows));
    }
    out.sort();
    out
}

/// Сравнить два снимка.
pub fn diff(a: &Snapshot, b: &Snapshot) -> Difference {
    let mut d = Difference::default();

    // Типы.
    for t in b.type_counts.keys() {
        if !a.type_counts.contains_key(t) {
            d.new_types.push(*t);
        }
    }
    for t in a.type_counts.keys() {
        if !b.type_counts.contains_key(t) {
            d.gone_types.push(*t);
        }
    }
    d.new_types.sort_unstable();
    d.gone_types.sort_unstable();

    // Насколько выросли общие типы.
    for (t, cb) in &b.type_counts {
        if let Some(ca) = a.type_counts.get(t) {
            if *ca > 0 {
                let delta = (*cb as f64 - *ca as f64) / *ca as f64 * 100.0;
                if delta.abs() >= 25.0 {
                    d.grew.push((*t, delta));
                }
            }
        }
    }
    d.grew.sort_by(|x, y| {
        y.1.abs()
            .partial_cmp(&x.1.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    d.grew.truncate(20);

    // Таблицы.
    let mut names: Vec<&String> = a.tables.keys().chain(b.tables.keys()).collect();
    names.sort();
    names.dedup();
    for n in names {
        let ra = a.tables.get(n).copied().unwrap_or(0) as i64;
        let rb = b.tables.get(n).copied().unwrap_or(0) as i64;
        if ra != rb {
            d.table_changes.push((n.clone(), rb - ra));
        }
    }
    d.table_changes.sort();

    d.coverage_delta = match (a.coverage, b.coverage) {
        (Some(x), Some(y)) => Some(y - x),
        _ => None,
    };
    d.score_delta = b.score as i64 - a.score as i64;
    d.packet_delta = b.packets as i64 - a.packets as i64;

    // Резюме.
    d.summary.push(format!("записей: {} → {}", a.name, b.name));
    d.summary.push(format!(
        "пакетов: {} → {} ({:+})",
        a.packets, b.packets, d.packet_delta
    ));
    d.summary.push(format!(
        "типов: {} → {} (новых {}, исчезло {})",
        a.types,
        b.types,
        d.new_types.len(),
        d.gone_types.len()
    ));
    if let Some(delta) = d.coverage_delta {
        d.summary
            .push(format!("покрытие: {:+.2} процентных пункта", delta));
    }
    d.summary.push(format!(
        "оценка расшифровки: {} → {} ({:+})",
        a.score, b.score, d.score_delta
    ));
    if !d.table_changes.is_empty() {
        d.summary
            .push(format!("таблиц изменилось: {}", d.table_changes.len()));
    }
    d
}

/// Сравнение в Markdown — для отчёта.
pub fn markdown(a: &Snapshot, b: &Snapshot, d: &Difference) -> String {
    let mut s = String::from("# Сравнение записей\n\n");
    s.push_str(&format!("**{}** → **{}**\n\n", a.name, b.name));
    s.push_str("| показатель | первая | вторая | разница |\n");
    s.push_str("|---|---|---|---|\n");
    s.push_str(&format!(
        "| пакетов | {} | {} | {:+} |\n",
        a.packets, b.packets, d.packet_delta
    ));
    s.push_str(&format!(
        "| типов | {} | {} | {:+} |\n",
        a.types,
        b.types,
        b.types as i64 - a.types as i64
    ));
    s.push_str(&format!(
        "| оценка | {} | {} | {:+} |\n",
        a.score, b.score, d.score_delta
    ));
    s.push_str(&format!(
        "| s2c, байт | {} | {} | {:+} |\n",
        a.s2c_bytes,
        b.s2c_bytes,
        b.s2c_bytes as i64 - a.s2c_bytes as i64
    ));
    if let (Some(x), Some(y)) = (a.coverage, b.coverage) {
        s.push_str(&format!(
            "| покрытие | {:.2}% | {:.2}% | {:+.2} |\n",
            x,
            y,
            y - x
        ));
    }
    if !d.new_types.is_empty() {
        s.push_str(&format!(
            "\nНовые типы пакетов: {}\n",
            d.new_types
                .iter()
                .map(|t| format!("{}", t))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !d.gone_types.is_empty() {
        s.push_str(&format!(
            "Исчезнувшие типы: {}\n",
            d.gone_types
                .iter()
                .map(|t| format!("{}", t))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if !d.table_changes.is_empty() {
        s.push_str("\nТаблицы:\n\n");
        for (name, delta) in &d.table_changes {
            s.push_str(&format!("- {}: {:+} строк\n", name, delta));
        }
    }
    s
}

/// Статистика типов пакетов по нескольким записям.
///
/// Возвращает по каждому типу число пакетов в каждой записи (в том же
/// порядке). Так видно, как менялся протокол: если после обновления клиента
/// появился новый тип — это видно сразу.
pub fn type_stats(dirs: &[std::path::PathBuf]) -> Vec<(u32, Vec<usize>)> {
    let mut per: BTreeMap<u32, Vec<usize>> = BTreeMap::new();
    for (i, dir) in dirs.iter().enumerate() {
        let Some(s) = snapshot(dir) else {
            continue;
        };
        for (t, c) in &s.type_counts {
            let v = per.entry(*t).or_default();
            v.resize(i + 1, 0);
            v[i] = *c;
        }
    }
    per.into_iter().collect()
}

/// Сравнение типов пакетов между записями: что появилось, что исчезло
/// и какие типы стали встречаться заметно чаще.
///
/// Показывается в разделе «Сравнение» — по этому видно обновление клиента.
#[derive(Clone, Debug, Default)]
pub struct TypeDelta {
    /// Типы, которых не было в первой записи, но есть во второй.
    pub appeared: Vec<u32>,
    /// Типы, которые были в первой, но исчезли во второй.
    pub vanished: Vec<u32>,
    /// Типы, которых стало намного больше (тип и во сколько раз).
    pub grew: Vec<(u32, f64)>,
}

/// Посчитать разницу типов между двумя записями.
///
/// Показывает три вещи: какие типы появились, какие исчезли и какие стали
/// встречаться заметно чаще. Последнее — самый верный признак обновления
/// клиента: новый тип обычно не появляется сам, а вытесняет старый.
pub fn type_delta(a: &Snapshot, b: &Snapshot) -> TypeDelta {
    let mut d = TypeDelta::default();
    for (t, cb) in &b.type_counts {
        match a.type_counts.get(t) {
            None => d.appeared.push(*t),
            Some(ca) if *ca > 0 && *cb * 2 >= *ca * 3 => {
                d.grew.push((*t, *cb as f64 / *ca as f64));
            }
            _ => {}
        }
    }
    for t in a.type_counts.keys() {
        if !b.type_counts.contains_key(t) {
            d.vanished.push(*t);
        }
    }
    d.appeared.sort_unstable();
    d.vanished.sort_unstable();
    d.grew
        .sort_by(|x, y| y.1.partial_cmp(&x.1).unwrap_or(std::cmp::Ordering::Equal));
    d.grew.truncate(20);
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(name: &str, types: &[(u32, usize)], cov: Option<f64>) -> Snapshot {
        let mut s = Snapshot {
            name: name.to_string(),
            coverage: cov,
            ..Default::default()
        };
        for (t, c) in types {
            s.type_counts.insert(*t, *c);
            s.packets += *c;
        }
        s.types = s.type_counts.len();
        s
    }

    #[test]
    fn table_files_list_csv_with_row_counts() {
        let dir = std::env::temp_dir().join("pwtool-compare-tables");
        let _ = std::fs::remove_dir_all(&dir);
        let tdir = dir.join(crate::sessions::TABLES_DIR);
        std::fs::create_dir_all(&tdir).unwrap();
        std::fs::write(tdir.join("clan.csv"), "id;ник\n1;Aa\n2;Bb\n").unwrap();
        std::fs::write(tdir.join("guilds.csv"), "id;гильд\n7;Murr\n").unwrap();
        // Не CSV — в список не попадает.
        std::fs::write(tdir.join("заметка.txt"), "не таблица").unwrap();
        let files = table_files(&dir);
        let names: Vec<&str> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["clan", "guilds"]);
        // Строки считаются вместе с заголовком — как в самой таблице.
        assert_eq!(files[0].1, 3);
        assert_eq!(files[1].1, 2);
        // Папки без таблиц — пустой список, а не ошибка.
        let empty = std::env::temp_dir().join("pwtool-compare-empty");
        let _ = std::fs::remove_dir_all(&empty);
        std::fs::create_dir_all(&empty).unwrap();
        assert!(table_files(&empty).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_finds_new_and_gone_types() {
        let a = snap("a", &[(1, 10), (2, 5)], None);
        let b = snap("b", &[(1, 10), (3, 7)], None);
        let d = diff(&a, &b);
        assert_eq!(d.new_types, vec![3]);
        assert_eq!(d.gone_types, vec![2]);
        assert_eq!(d.packet_delta, 2);
    }

    #[test]
    fn diff_reports_coverage_change() {
        let a = snap("a", &[(1, 10)], Some(90.0));
        let b = snap("b", &[(1, 10)], Some(99.5));
        let d = diff(&a, &b);
        assert_eq!(d.coverage_delta, Some(9.5));
    }

    #[test]
    fn diff_lists_growing_types() {
        let a = snap("a", &[(1, 10)], None);
        let b = snap("b", &[(1, 30)], None);
        let d = diff(&a, &b);
        assert_eq!(d.grew.len(), 1);
        assert_eq!(d.grew[0].0, 1);
        assert!((d.grew[0].1 - 200.0).abs() < 0.01);
    }

    #[test]
    fn markdown_contains_both_names() {
        let a = snap("первая", &[(1, 10)], Some(50.0));
        let b = snap("вторая", &[(1, 12)], Some(60.0));
        let d = diff(&a, &b);
        let md = markdown(&a, &b, &d);
        assert!(md.contains("первая"));
        assert!(md.contains("вторая"));
        assert!(md.contains("| показатель |"));
    }

    #[test]
    fn snapshot_of_missing_dir_is_none() {
        assert!(snapshot(Path::new("/нет/такой/папки")).is_none());
    }

    #[test]
    fn type_delta_finds_appeared_and_vanished() {
        let a = snap("a", &[(1, 10), (2, 5)], None);
        let b = snap("b", &[(1, 10), (3, 7)], None);
        let d = type_delta(&a, &b);
        assert_eq!(d.appeared, vec![3]);
        assert_eq!(d.vanished, vec![2]);
        assert!(d.grew.is_empty());
    }

    #[test]
    fn type_delta_reports_growth() {
        let a = snap("a", &[(1, 10)], None);
        let b = snap("b", &[(1, 40)], None);
        let d = type_delta(&a, &b);
        assert_eq!(d.grew.len(), 1);
        assert_eq!(d.grew[0].0, 1);
        assert!((d.grew[0].1 - 4.0).abs() < 0.01);
    }

    #[test]
    fn type_stats_of_empty_list_is_empty() {
        assert!(type_stats(&[]).is_empty());
    }
}
