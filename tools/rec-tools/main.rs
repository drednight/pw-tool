// Рабочие инструменты над готовой записью.
//
// Отдельный маленький бинарник: полная сборка PWtool требует crates.io
// (egui, rfd, ctrlc), а эти операции — только модули без графики.
// Собирается офлайн-проектом из tools/rec-tools.sh.
//
// Использование:
//   rec_tools chat     <папка_записи> [out.csv]
//   rec_tools coverage <папка_записи>
//   rec_tools ticks    <папка_записи>
//   rec_tools table    <папка_записи> [tables.ini]
//   rec_tools report   <папка_записи>
//   rec_tools dump     <папка_записи>
//   rec_tools decode   <файл.pcap> <папка_вывода>

use std::fs;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("");
    match cmd {
        "chat" => chat(&args),
        "coverage" => coverage(&args),
        "dump" => dump(&args),
        "ticks" => ticks(&args),
        "table" => table(&args),
        "report" => report(&args),
        "decode" => decode(&args),
        _ => {
            eprintln!("использование: rec_tools chat|coverage|ticks|table|report|dump|decode <папка_записи> [файл]");
            std::process::exit(1);
        }
    }
}

/// Расшифровать запись `.pcap` в папку: `s2c.bin`, `c2s.bin`, `session.txt`,
/// `connections\`, `dump\`.
///
/// Тот же путь, что и у программы при разборе записи, — поэтому расшифровка
/// синтезированного файла должна дать ровно те же потоки, что и исходного.
fn decode(args: &[String]) {
    if args.len() < 3 {
        eprintln!("использование: rec_tools decode <файл.pcap> <папка_вывода>");
        std::process::exit(1);
    }
    let pcap = PathBuf::from(&args[1]);
    let dir = PathBuf::from(&args[2]);
    match pwtool_offline::actions::decode_file(&pcap, &dir) {
        Ok((dec, seen, count)) => {
            println!(
                "расшифровано: s2c {} Б, c2s {} Б, пакетов GNET {}, соединений {}",
                dec.s2c.len(),
                dec.c2s.len(),
                seen,
                count
            );
            println!("{}", dir.display());
        }
        Err(e) => {
            eprintln!("{}: {}", pcap.display(), e);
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

/// Счётчик времени сервера (тип 3118): скорость и корреляция со временем.
fn ticks(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let s2c = dir.join("s2c.bin");
    let bytes = match fs::read(&s2c) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{}: {}", s2c.display(), e);
            std::process::exit(1);
        }
    };
    let map = pwtool_offline::chatextract::load_time_map(&dir.join("s2c_time.csv"));
    let s = pwtool_offline::tick::summarize(&bytes, &map);
    if s.count == 0 {
        println!("тиков не найдено");
        return;
    }
    println!("тиков: {}", s.count);
    println!("  коротких форм: {}, расширенных: {}", s.short, s.extended);
    println!(
        "  приращений ровно на 1280 (5 с): {} из {}",
        s.step_1280,
        s.count.saturating_sub(1)
    );
    if let Some(r) = s.rate {
        println!("  скорость: {:.3} ед/сек", r);
    }
    match s.correlation {
        Some(r) => println!("  корреляция со временем записи: {:.9}", r),
        None => println!("  корреляция: нет карты времени (s2c_time.csv)"),
    }
}

/// Пересобрать таблицы записи (`clan.csv`, `entities.csv`, `guilds.csv`).
fn table(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let (s2c, c2s) = match pwtool_offline::damage::find_streams(&dir) {
        Some(v) => v,
        None => {
            eprintln!("в папке {} нет s2c.bin", dir.display());
            std::process::exit(1);
        }
    };
    let cfg = match args.get(2) {
        Some(p) => PathBuf::from(p),
        None => match pwtool_offline::tables::write_default_config(
            &std::env::temp_dir().join("pwtool-tables.ini"),
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{}", e);
                std::process::exit(1);
            }
        },
    };
    let dec = pwtool_offline::gnet::Decoded {
        c2s: c2s.clone(),
        s2c: s2c.clone(),
        info: String::new(),
        blocks: 0,
        bad: 0,
        pending: 0,
        time_map: Vec::new(),
        proto: pwtool_offline::gnet::verify(&s2c),
    };
    match pwtool_offline::actions::make_tables(&dir, &cfg, &dec) {
        Ok(lines) => {
            for l in lines {
                println!("{}", l);
            }
        }
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    }
}

/// Пересобрать сводку по записи: `разборы/разбор_записи.md`.
fn report(args: &[String]) {
    let dir = PathBuf::from(&args[1]);
    let (s2c, c2s) = match pwtool_offline::damage::find_streams(&dir) {
        Some(v) => v,
        None => {
            eprintln!("в папке {} нет s2c.bin", dir.display());
            std::process::exit(1);
        }
    };
    // Числа сессии (соединения, пакеты GNET) берём из session.txt:
    // пересчитывать pcap ради сводки не нужно.
    let (count, seen) = match pwtool_offline::actions::session_stats(&dir) {
        Some(v) => v,
        None => {
            eprintln!("в папке {} нет session.txt с числами сессии", dir.display());
            std::process::exit(1);
        }
    };
    let dec = pwtool_offline::gnet::Decoded {
        c2s,
        s2c,
        info: String::new(),
        blocks: 0,
        bad: 0,
        pending: 0,
        time_map: Vec::new(),
        proto: pwtool_offline::gnet::Protocol::default(),
    };
    pwtool_offline::actions::write_session_report(&dir, &dec, seen, count);
    println!("сводка: {}/разборы/разбор_записи.md", dir.display());
}
