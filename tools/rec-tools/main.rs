// Рабочие инструменты над готовой записью.
//
// Отдельный маленький бинарник: полная сборка PWtool требует crates.io
// (egui, rfd, ctrlc), а эти операции — только модули без графики.
// Собирается офлайн-проектом из tools/rec-tools.sh.
//
// Использование:
//   rec_tools chat     <папка_записи> [out.csv]
//   rec_tools coverage <папка_записи>

use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "chat" => chat(&args),
        "coverage" => coverage(&args),
        "dump" => dump(&args),
        _ => {
            eprintln!("использование: rec_tools chat|coverage|dump <папка_записи> [out.csv]");
            std::process::exit(1);
        }
    }
}

/// Извлечь чат из `s2c.bin` и записать CSV.
fn chat(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let s2c = dir.join("s2c.bin");
    let bytes = match fs::read(&s2c) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}: {}", s2c.display(), e);
            std::process::exit(1);
        }
    };
    let lines = pwtool_offline::chatextract::lines_of(&bytes);
    if lines.is_empty() {
        println!("чат не найден: в потоке нет распознанных реплик");
        return;
    }
    let time_map = pwtool_offline::chatextract::load_time_map(&dir.join("s2c_time.csv"));
    let csv = pwtool_offline::chatextract::to_csv(&lines, &time_map);
    let out = match args.get(2) {
        Some(p) => PathBuf::from(p),
        None => dir.join(pwtool_offline::chatextract::FILE_NAME),
    };
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Err(e) = fs::write(&out, csv) {
        eprintln!("{}: {}", out.display(), e);
        std::process::exit(1);
    }
    let mut by_kind = std::collections::BTreeMap::new();
    for l in &lines {
        *by_kind.entry(l.kind).or_insert(0usize) += 1;
    }
    println!("реплик: {}", lines.len());
    for (k, v) in by_kind {
        println!("  тип {}: {}", k, v);
    }
    let authors: std::collections::BTreeSet<&str> = lines
        .iter()
        .map(|l| l.author.as_str())
        .filter(|a| !a.is_empty())
        .collect();
    println!("авторов: {}", authors.len());
    println!("{}", out.display());
}

/// Пересчитать покрытие разбора и сохранить `покрытие.md` + `покрытие.csv`.
fn coverage(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let Some(cov) = pwtool_offline::sessions::coverage_in(&dir) else {
        eprintln!("в папке {} нет s2c.bin", dir.display());
        std::process::exit(1);
    };
    match pwtool_offline::sessions::save_coverage(&dir, &cov) {
        Ok((md, csv)) => {
            println!(
                "разобрано {:.1}% байт: известные {:.1}%, неизвестные {:.1}%, потеряно {:.1}%",
                cov.parsed_percent(),
                cov.known_percent(),
                cov.unknown_percent(),
                cov.lost_percent()
            );
            println!("{}", md.display());
            println!("{}", csv.display());
        }
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    }
}

/// Полный разбор записи без потерь: `dump\`.
fn dump(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let (s2c, c2s) = match pwtool_offline::damage::find_streams(&dir) {
        Some(v) => v,
        None => {
            eprintln!("в папке {} нет s2c.bin", dir.display());
            std::process::exit(1);
        }
    };
    match pwtool_offline::dump::dump(&dir, &s2c, &c2s) {
        Ok(out) => println!("полный разбор без потерь: {}", out.display()),
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    }
}
