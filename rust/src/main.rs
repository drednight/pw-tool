#![cfg_attr(windows, windows_subsystem = "windows")]
// Часть разборщиков вызывается только из CLI или тестов, поэтому бинарник
// видит их как неиспользуемые. Это не ошибка сборки, но предупреждения
// мешают читать вывод — держим его чистым.
#![allow(dead_code)]

mod actions;
mod arena;
mod base;
mod batch;
mod characters;
mod chat;
mod chatextract;
mod chatwire;
mod clientlogs;
mod compare;
mod crypto;
mod csv;
mod damage;
mod datagrid;
mod db;
mod dbmerge;
mod dictfit;
mod dump;
mod events;
mod export;
mod faction;
mod fileview;
mod fixed;
mod fmt;
mod gnet;
mod gridlogic;
mod gui;
mod history;
mod inspect;
mod iconlists;
mod integrity;
mod smileys;
mod keys;
mod monitor;
mod monsters;
mod mppc;
mod namespace;
mod net;
mod objtab;
mod opcodes;
mod probe;
mod recover;
mod reports;
mod recorder;
#[cfg(test)]
mod selftest;
mod sessions;
mod setup;
mod sidebyside;
mod skill_names;
mod sqlite;
mod tables;
mod theme;
mod tick;
mod time;
mod timeline;
mod tray;
mod workspace;

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Не превращать прерванный вывод в панику.
///
/// `pwtool base rows | head` закрывает трубу раньше, чем программа дописала
/// всё. Это не поломка: программа просто тихо заканчивает работу.
fn quiet_broken_pipe() {
    std::panic::set_hook(Box::new(|info| {
        let text = info.to_string();
        if text.contains("Broken pipe") || text.contains("os error 32") {
            std::process::exit(0);
        }
        eprintln!("{}", text);
    }));
}

fn main() {
    quiet_broken_pipe();
    // На Windows печатаем русский текст в UTF-8: иначе консоль показывает
    // его в своей OEM-кодовой странице и получаются кракозябры.
    #[cfg(windows)]
    let console_cp = attach_console();

    let args: Vec<String> = env::args().skip(1).collect();
    let recorder_exe = env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().to_lowercase()))
        .is_some_and(|name| name == "pwtool-сборщик" || name == "pwtool-recorder");
    let recorder_mode = recorder_exe
        || (args.len() == 1 && args[0].eq_ignore_ascii_case("recorder"));
    let gui_mode = args.is_empty() && !recorder_mode;
    let result = if recorder_mode {
        recorder::run()
    } else if gui_mode {
        gui::run()
    } else {
        console(&args)
    };
    if let Err(e) = result {
        eprintln!("ошибка: {}", e);
        // Пауза нужна только графическому окну: в консольном режиме она
        // просто мешает — команда должна вернуть управление сразу.
        if gui_mode {
            println!("\nНажмите Enter, чтобы закрыть окно...");
            let mut line = String::new();
            let _ = io::stdin().read_line(&mut line);
        }
        #[cfg(windows)]
        restore_console_cp(console_cp);
        std::process::exit(1);
    }
    #[cfg(windows)]
    restore_console_cp(console_cp);
}

// GUI-подсистема не наследует консоль, но при запуске из командной строки она нужна.
//
// Заодно переводим вывод консоли в UTF-8: программа печатает русский текст
// в UTF-8, а консоль по умолчанию ждёт OEM-кодовую страницу (866 или 1251)
// и показывает вместо букв иероглифы. Возвращаем прежнюю кодовую страницу,
// чтобы не менять её у того, кто запустил программу.
#[cfg(windows)]
fn attach_console() -> u32 {
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetConsoleOutputCP, GetStdHandle, SetConsoleOutputCP, ATTACH_PARENT_PROCESS,
        STD_OUTPUT_HANDLE,
    };
    const UTF8: u32 = 65001;
    unsafe {
        if GetStdHandle(STD_OUTPUT_HANDLE).is_null() {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
        let old = GetConsoleOutputCP();
        if old != 0 && old != UTF8 {
            SetConsoleOutputCP(UTF8);
        }
        old
    }
}

/// Вернуть кодовую страницу вывода, которую сменили в начале.
#[cfg(windows)]
fn restore_console_cp(old: u32) {
    use windows_sys::Win32::System::Console::SetConsoleOutputCP;
    const UTF8: u32 = 65001;
    unsafe {
        if old != 0 && old != UTF8 {
            SetConsoleOutputCP(old);
        }
    }
}

/// Markdown-таблица из заголовка и строк. Значения экранируются от `|`.
fn md_table(header: &[String], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    out.push_str("| ");
    out.push_str(
        &header
            .iter()
            .map(|h| h.replace('|', "\\|"))
            .collect::<Vec<_>>()
            .join(" | "),
    );
    out.push_str(" |\n|");
    for _ in header {
        out.push_str("---|");
    }
    out.push('\n');
    for row in rows {
        out.push_str("| ");
        out.push_str(
            &row.iter()
                .map(|c| c.replace('|', "\\|").replace('\n', " "))
                .collect::<Vec<_>>()
                .join(" | "),
        );
        out.push_str(" |\n");
    }
    out
}

fn help() {
    print!(
        r#"PWtool — перехват и расшифровка трафика Perfect World (свой pwcap, без Npcap)
Без аргументов открывается графический интерфейс.
  pwtool recorder                    упрощённый сборщик записи для отправки автору
  pwtool keys import <keys.txt>      импортировать переносимые ключи записи

Использование:
  pwtool devices                    список локальных IPv4-адаптеров
  pwtool capture [файл.pcap] [N]    писать трафик порта 29000 (Ctrl+C — стоп)
  pwtool live [индекс_адаптера]     live-захват + параллельная расшифровка + live.log
                                    N — индекс из `pwtool devices`, не длительность!
                                    PWTOOL_LIVE_SECONDS=10 — автостоп через 10 с
  pwtool decode <файл.pcap> [папка] расшифровать в папку (по умолчанию decoded)
  pwtool table <папка> [tables.ini] собрать CSV по настройкам
  pwtool run <файл.pcap> [папка]    decode + table одной командой
  pwtool dump <папка_сессии>        полный разбор без потерь в подпапку dump\
  pwtool faction <папка> [out.csv]  история гильдии -> CSV
  pwtool characters [clan.csv ...] собрать базу персонажей из clan.csv
                                     без аргументов — из всех записей и снимков
  pwtool base                     сводка по общей базе (SQLite) и её путь
  pwtool base rebuild             пересобрать базу по всем записям
  pwtool base catalogs            импортировать справочники навыков и монстров
  pwtool base remove-character ID удалить персонажа и его наблюдения
  pwtool base absorb <запись>     поглотить запись в базу (персонажи, гильдии, факты)
  pwtool base rows [число]        показать наблюдения с происхождением значений
  pwtool base where <значение>    найти, откуда взялось значение в базе
  pwtool base fact <вид> <ключ>    показать, из чего сложился факт
  pwtool traffic <папка> [out.csv]  история гильдии прямо в s2c.bin -> CSV
  pwtool damage <папка> [out.csv]   разбор боя по s2c.bin -> CSV
  pwtool chat <папка> [out.csv]     извлечь чат из s2c.bin -> CSV (чат_весь.csv)
  pwtool coverage <папка>           пересчитать покрытие разбора записи
  pwtool ticks <папка>              счётчик времени сервера (тип 3118): скорость
                                    и корреляция со временем записи
  pwtool opcodes <папка>            типы GNET-пакетов и привязка маркеров урона
                                    к конкретным пакетам -> dump\opcodes.*, events.csv
  pwtool reports                   все разборы в PWtool\ одним списком
  pwtool batch [папка]             разобрать все записи папки сразу (по умолчанию
                                   PWtool\Записи) и собрать сводку
  pwtool search <строка> [папка]   найти во всех записях сразу (таблицы, отчёты, текст)
  pwtool compare <записьA> <записьB> что изменилось между двумя записями
  pwtool events [папка]            единая лента событий: удары, чат, по времени
  pwtool anomalies [папка]         что стоит посмотреть: повторы, всплески, потери
  pwtool quality [папка]           оценка расшифровки: 0..100 (честная, не «хорошо»)
  pwtool recover <запись>          восстановить ключ для записи без рукопожатия
                                   (перебор ключей из кэша и сдвига потока)
  pwtool probe [процесс] [N]       снимок памяти клиента ТОЛЬКО ЧТЕНИЕ: ID, имена,
                                   тип, уровень, HP; N — сколько снимков подряд
  pwtool check                     проверка окружения (pwcap, права, адаптеры, брандмауэр)

Первый раз запись нужно начать ДО входа в игру: ключ берётся из рукопожатия
и сохраняется в keys.txt. Дальше сеанс расшифровывается без рукопожатия.
Захват слушает все локальные IPv4 (включая TUN), дубли кадров убираются.
Нужны права администратора; при первом захвате PWtool сам добавит входящее
правило Windows Firewall (иначе входящие пакеты не видны).

Файлы складываются в корень проекта, а не в rust\target\debug:
  <корень>\PWtool\Записи\...   записи + расшифровка (s2c.bin, c2s.bin, session.txt, *.csv)
  <корень>\PWtool\База\...     постоянная база (персонажи, гильдии, факты)
  <корень>\PWtool\Ключи\      один кэш ключей (без ограничения числа строк)
  <корень>\PWtool\...          Настройки, Таблицы, Отчёты, История гильдии,
                                Разбор боя, Снимки, dump, skills
Корень проекта ищется вверх по папкам; переопределить: PWTOOL_HOME.

Расшифровывается КАЖДОЕ соединение порта 29000; ключи новых серверов копятся
и переиспользуются. Основная сессия дублируется в s2c.bin/c2s.bin, остальные —
в подпапке connections\. Неизвестные форматы не выдумываются, сырьё сохраняется.
"#
    );
}

fn console(a: &[String]) -> Result<(), String> {
    match a.first().map(|s| s.as_str()) {
        Some("keys") => match (a.get(1).map(String::as_str), a.get(2)) {
            (Some("import"), Some(path)) => {
                let count = keys::import_file(Path::new(path))?;
                println!("импортировано ключей: {}", count);
            }
            _ => return Err("использование: pwtool keys import <keys.txt>".into()),
        },
        Some("devices") => {
            for d in actions::device_list()? {
                println!("{}", d);
            }
        }
        Some("capture") => {
            let out = match a.get(1) {
                Some(name) => PathBuf::from(name),
                None => workspace::planned_capture_path(),
            };
            if let Some(dir) = out.parent() {
                workspace::ensure_dir(dir);
            }
            let idx = a.get(2).and_then(|s| s.parse::<usize>().ok());
            let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let f2 = flag.clone();
            ctrlc::set_handler(move || f2.store(false, Ordering::SeqCst))
                .map_err(|e| e.to_string())?;
            println!("запись в {} ... Ctrl+C чтобы остановить", out.display());
            let s = actions::capture(&out, idx, flag)?;
            println!(
                "готово: {} ({} пакетов, GNET {}, SYN {}, {} КБ)",
                out.display(),
                s.packets,
                s.gnet,
                s.syn,
                s.bytes / 1024
            );
            if s.syn > 0 {
                println!("рукопожатие поймано — можно расшифровывать");
            } else {
                println!("SYN нет: без ключа из keys.txt расшифровка не сработает");
            }
            if let Some(dir) = out.parent() {
                workspace::describe(
                    dir,
                    &format!("запись трафика ({})", out.display()),
                    &format!("пакетов: {}, GNET: {}", s.packets, s.gnet),
                );
                println!("описание: {}", dir.join("описание.txt").display());
            }
        }
        Some("decode") => {
            let pcap = a.get(1).ok_or("нужен путь к .pcap/.pcapng")?;
            let dir = match a.get(2) {
                Some(d) => PathBuf::from(d),
                None => workspace::new_session(),
            };
            let (dec, seen, count) = actions::decode_file(Path::new(pcap), &dir)?;
            println!("пакетов GNET: {} в {} соединениях", seen, count);
            println!("расшифровано: {}", dir.display());
            println!("{}", dec.info);
        }
        Some("table") => {
            let dir = PathBuf::from(a.get(1).ok_or("нужна папка с s2c.bin/c2s.bin")?);
            let cfg = a
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(actions::config_path);
            let dec = gnet::Decoded {
                c2s: fs::read(dir.join("c2s.bin")).map_err(|e| e.to_string())?,
                s2c: fs::read(dir.join("s2c.bin")).map_err(|e| e.to_string())?,
                info: String::new(),
                blocks: 0,
                bad: 0,
                pending: 0,
                time_map: Vec::new(),
                proto: gnet::verify(&fs::read(dir.join("s2c.bin")).unwrap_or_default()),
            };
            for line in actions::make_tables(&dir, &cfg, &dec)? {
                println!("{}", line);
            }
            if let Some(s) = history::save_dir(&dir.join("s2c.bin"), &dir)? {
                println!("сохранено: {} ({})", s.dir.display(), s.saved);
            }
        }
        Some("run") => {
            let pcap = a.get(1).ok_or("нужен путь к .pcap/.pcapng")?;
            let dir = match a.get(2) {
                Some(d) => PathBuf::from(d),
                None => workspace::new_session(),
            };
            let cfg = a
                .get(3)
                .map(PathBuf::from)
                .unwrap_or_else(actions::config_path);
            let (dec, seen, count) = actions::decode_file(Path::new(pcap), &dir)?;
            println!("пакетов GNET: {} в {} соединениях", seen, count);
            println!("расшифровано: {}", dir.display());
            println!("{}", dec.info);
            for line in actions::make_tables(&dir, &cfg, &dec)? {
                println!("{}", line);
            }
            if let Some(s) = history::save_dir(Path::new(pcap), &dir)? {
                println!("сохранено: {} ({})", s.dir.display(), s.saved);
            }
        }
        Some("reports") => {
            let list = reports::discover();
            if list.is_empty() {
                println!("в PWtool\\ пока нет готовых разборов");
            } else {
                println!("разборов: {}", list.len());
                for r in &list {
                    println!(
                        "{} | {} | {} | {}",
                        time::format_datetime(r.modified),
                        r.kind.label(),
                        r.source,
                        r.path.display()
                    );
                }
            }
        }
        Some("coverage") => {
            let dir = PathBuf::from(a.get(1).map(|s| s.as_str()).unwrap_or("."));
            let cov = sessions::coverage_in(&dir)
                .ok_or_else(|| format!("в папке {} нет s2c.bin", dir.display()))?;
            let (md, csv) = sessions::save_coverage(&dir, &cov)?;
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
        Some("opcodes") => {
            let dir = PathBuf::from(a.get(1).map(|s| s.as_str()).unwrap_or("."));
            let out = opcodes::run(&dir)?;
            for line in &out.summary {
                println!("{}", line);
            }
            if !out.top.is_empty() {
                println!("топ типов:");
                for (conn, stream, kind, count) in out.top.iter().take(8) {
                    println!("  {:>6}  {}  {}  {}", kind, stream, conn, count);
                }
            }
            println!("таблица: {}", out.report_csv.display());
            println!("сводка:  {}", out.report_md.display());
            println!("dump:    {}", out.dump_dir.display());
        }
        Some("probe") => {
            let process = a.get(1).map(|s| s.as_str()).unwrap_or("elementclient.exe");
            let count = a.get(2).and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
            probe::run(process, count)?;
        }
        Some("batch") => {
            // Пакетный разбор: прогнать все записи папки.
            let base = a
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(workspace::recordings);
            let rep = batch::batch_in(&base);
            for line in rep.summary() {
                println!("{}", line);
            }
            let md = rep.markdown();
            // Папки может не быть — создаём, иначе отчёт некуда записать.
            let dir = workspace::ensure_dir(&workspace::reports_dir());
            let out = dir.join("пакетная_обработка.md");
            if let Err(e) = fs::write(&out, md) {
                println!("отчёт не сохранён: {}", e);
            } else {
                println!("отчёт: {}", out.display());
            }
        }
        Some("search") => {
            // Поиск по всем записям сразу.
            let q = a.get(1).map(|s| s.as_str()).unwrap_or("");
            if q.trim().is_empty() {
                return Err("нужен поисковый запрос".into());
            }
            let base = a
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(workspace::recordings);
            let found = batch::search_all(&base, q);
            if found.is_empty() {
                println!("ничего не найдено: {}", q);
            } else {
                let by = batch::group_by_session(&found);
                println!("найдено: {} совпадений в {} записях", found.len(), by.len());
                for (name, n) in &by {
                    println!("  {}: {}", name, n);
                }
                for m in found.iter().take(50) {
                    println!(
                        "  [{}] {}:{} — {}",
                        m.session,
                        m.file,
                        m.line,
                        m.text.trim()
                    );
                }
                if found.len() > 50 {
                    println!("  ... и ещё {}", found.len() - 50);
                }
            }
        }
        Some("compare") => {
            // Сравнение двух записей.
            let a_dir = a.get(1).ok_or("нужна первая папка записи")?;
            let b_dir = a.get(2).ok_or("нужна вторая папка записи")?;
            let da = PathBuf::from(a_dir);
            let db = PathBuf::from(b_dir);
            let sa = compare::snapshot(&da).ok_or("первая папка не найдена")?;
            let sb = compare::snapshot(&db).ok_or("вторая папка не найдена")?;
            let d = compare::diff(&sa, &sb);
            for line in &d.summary {
                println!("{}", line);
            }
            if !d.new_types.is_empty() {
                println!(
                    "новые типы: {}",
                    d.new_types
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !d.gone_types.is_empty() {
                println!(
                    "исчезнувшие типы: {}",
                    d.gone_types
                        .iter()
                        .map(|t| t.to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            for (name, delta) in &d.table_changes {
                println!("таблица {}: {:+} строк", name, delta);
            }
            let md = compare::markdown(&sa, &sb, &d);
            let out = workspace::ensure_dir(&workspace::reports_dir()).join("сравнение_записей.md");
            let _ = fs::write(&out, md);
            println!("отчёт: {}", out.display());
        }
        Some("events") => {
            // Лента событий записи.
            let dir = a.get(1).map(PathBuf::from).unwrap_or_else(|| {
                sessions::list()
                    .first()
                    .map(|s| s.dir.clone())
                    .unwrap_or_default()
            });
            if dir.as_os_str().is_empty() {
                return Err("нет ни одной записи".into());
            }
            let list = events::build(&dir);
            println!("событий: {}", list.len());
            for e in list.iter().take(200) {
                let t = e
                    .time
                    .map(|x| format!("{:8.2}с", x))
                    .unwrap_or_else(|| "       —".to_string());
                println!("{}  {:8}  {}", t, e.kind.title(), e.text);
            }
            if list.len() > 200 {
                println!("... и ещё {}", list.len() - 200);
            }
        }
        Some("anomalies") => {
            // Что стоит посмотреть в записи.
            let dir = a.get(1).map(PathBuf::from).unwrap_or_else(|| {
                sessions::list()
                    .first()
                    .map(|s| s.dir.clone())
                    .unwrap_or_default()
            });
            let s2c = dir.join("s2c.bin");
            let buf = fs::read(&s2c).map_err(|e| format!("{}: {}", s2c.display(), e))?;
            let list = events::anomalies(&buf);
            for x in &list {
                println!("{} @{} — {}", x.kind.title(), x.offset, x.detail);
            }
            if list.is_empty() {
                println!("подозрительных мест не найдено");
            }
            let md = events::markdown(&list);
            let out =
                workspace::ensure_dir(&workspace::reports_dir()).join("что_стоит_посмотреть.md");
            let _ = fs::write(&out, md);
            println!("отчёт: {}", out.display());
        }
        Some("recover") => {
            // Восстановление ключа для записи без рукопожатия.
            let raw = a.get(1).ok_or("нужна запись: папка или файл .pcap")?;
            let path = PathBuf::from(raw);
            let (pcap, dir) = if path.is_dir() {
                // Запись может лежать под другим именем — ищем любую .pcap.
                let p = sessions::find_pcap(&path)
                    .ok_or_else(|| format!("в папке {} нет исходной записи", path.display()))?;
                (p, path)
            } else {
                let d = path.parent().map(|x| x.to_path_buf()).unwrap_or_default();
                (path, d)
            };
            let out = actions::recover_key(&pcap, &dir)?;
            for line in &out.lines {
                println!("{}", line);
            }
            if !out.found {
                println!("ключ восстановить не удалось");
            }
        }
        Some("quality") => {
            // Оценка качества расшифровки записи.
            let dir = a.get(1).map(PathBuf::from).unwrap_or_else(|| {
                sessions::list()
                    .first()
                    .map(|s| s.dir.clone())
                    .unwrap_or_default()
            });
            let s2c = dir.join("s2c.bin");
            let buf = fs::read(&s2c).map_err(|e| format!("{}: {}", s2c.display(), e))?;
            let v = integrity::check(&buf);
            println!("{}", v.report());
        }
        Some("check") => {
            println!("Проверка окружения PWtool");
            println!(
                "  захват: свой pwcap (raw-socket + SIO_RCVALL + свой pcap/pcapng), Npcap НЕ нужен"
            );
            println!(
                "  права администратора: {}",
                if pwcap::capture::is_admin() {
                    "есть"
                } else {
                    "НЕТ — запустите от имени администратора"
                }
            );
            // Брандмауэр — понятие Windows. На других системах про него
            // и говорить нечего.
            #[cfg(windows)]
            {
                let fw = pwcap::capture::refresh_firewall_rule();
                println!("  правило брандмауэра для входящих кадров: {}", fw.hint());
                if !fw.ready() {
                    let exe = std::env::current_exe()
                        .map(|p| p.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| "C:\\path\\to\\pwtool.exe".to_string());
                    // Имя правила — то же, что и у программы.
                    let name = pwcap::capture::FIREWALL_RULE_NAME;
                    println!("    создать вручную (PowerShell от имени администратора):");
                    println!(
                        "      New-NetFirewallRule -DisplayName \"{}\" -Direction Inbound -Action Allow -Program \"{}\" -Enabled True -Profile Any",
                        name, exe
                    );
                    println!("    или в командной строке от администратора:");
                    println!(
                        "      netsh advfirewall firewall add rule name=\"{}\" dir=in action=allow program=\"{}\" enable=yes",
                        name, exe
                    );
                }
            }
            match actions::device_list() {
                Ok(d) => {
                    println!("  адаптеров: {}", d.len());
                    for x in d {
                        println!("    {}", x);
                    }
                }
                Err(e) => println!("  адаптеры: {}", e),
            }
            println!(
                "  база SQL: {} (SQLite {}, {})",
                if sqlite::available() {
                    "доступна"
                } else {
                    "НЕТ — база будет работать в режиме CSV"
                },
                sqlite::version(),
                sqlite::library()
            );
            println!("  папка программы: {}", actions::app_dir().display());
            println!("  папка PWtool:    {}", workspace::root_text());
            // Пойман ли вход на игровой сервер (токен 0x451). Он открывается
            // при переходах между картами, поэтому запись без переходов его
            // не содержит — и это не поломка.
            let rec = workspace::recordings();
            let caught = setup::token_caught(&rec);
            println!(
                "  токен 0x451 (вход на игровой сервер): {}",
                if caught {
                    "пойман"
                } else {
                    "не пойман — сделайте запись с переходом между картами"
                }
            );
            let p = probe::self_check();
            println!(
                "  probe: пресет {} · цепочки игроков {} / мобов {} · счётчик {}",
                p["base"], p["players_chain"], p["mobs_chain"], p["count"]
            );
            println!(
                "  probe: настройки {} (только чтение; адреса — под конкретную сборку клиента)",
                probe::Offsets::path().display()
            );
        }
        Some("faction") => {
            let dir = PathBuf::from(a.get(1).map(|s| s.as_str()).unwrap_or("."));
            let (files, errors) = faction::read_dir(&dir);
            for e in &errors {
                println!("  ошибка: {}", e);
            }
            if files.is_empty() {
                println!("в папке {} нет файлов истории", dir.display());
                return Ok(());
            }
            let merged = faction::merge(&files);
            let st = faction::stats(&merged.events);
            println!(
                "файлов: {}, событий: {}, дубликатов: {}, участников: {}",
                files.len(),
                merged.events.len(),
                merged.duplicates,
                st.players
            );
            for f in &files {
                println!(
                    "  {} — {} записей ({})",
                    f.name(),
                    f.records.len(),
                    f.kind.title()
                );
            }
            let header = faction::merged_header();
            let rows: Vec<Vec<String>> = merged.events.iter().map(faction::merged_row).collect();
            match a.get(2) {
                Some(out) => {
                    // Пишем набор файлов, как у конвертера pwtracker.
                    let dir = PathBuf::from(out);
                    let files = faction::write_split(&dir, &merged.events)?;
                    for f in &files {
                        println!("сохранено: {}", f.display());
                    }
                }
                None => {
                    println!("{}", header.join(" | "));
                    for r in rows.iter().take(30) {
                        println!("{}", r.join(" | "));
                    }
                    if rows.len() > 30 {
                        println!("... ещё {} строк", rows.len() - 30);
                    }
                }
            }
        }
        Some("traffic") => {
            // Поиск истории гильдии прямо в расшифрованном трафике.
            let dir = PathBuf::from(a.get(1).map(|s| s.as_str()).unwrap_or("result"));
            let (s2c, _c2s) = damage::find_streams(&dir)
                .ok_or_else(|| format!("в папке {} нет s2c.bin", dir.display()))?;
            let blocks = faction::find_blocks(&s2c, time::now_unix() as u32);
            if blocks.is_empty() {
                println!("в трафике записей истории не найдено");
                println!("подсказка: снимите запись, пока в игре открыто окно истории клана");
                return Ok(());
            }
            println!("найдено блоков: {}", blocks.len());
            for b in &blocks {
                println!(
                    "  смещение {} — записей {} ({} — угадано по кодам действий)",
                    b.offset,
                    b.count,
                    b.kind.title()
                );
            }
            println!(
                "подсказка: вид истории по одним и тем же кодам определить нельзя; \
                 в программе его можно сменить в колонке «как читать»"
            );
            if let Some(out) = a.get(2) {
                let file = faction::HistoryFile::from_block(&blocks[0]);
                let merged = faction::merge(&[file]);
                let files = faction::write_split(&PathBuf::from(out), &merged.events)?;
                for f in &files {
                    println!("сохранено: {}", f.display());
                }
            }
        }
        Some("chat") => {
            let dir = PathBuf::from(a.get(1).map(|s| s.as_str()).unwrap_or("result"));
            let s2c = dir.join("s2c.bin");
            let bytes = fs::read(&s2c).map_err(|e| format!("{}: {}", s2c.display(), e))?;
            let lines = chatextract::lines_of(&bytes);
            if lines.is_empty() {
                println!("чат не найден: в потоке нет распознанных реплик");
                return Ok(());
            }
            let time_map = chatextract::load_time_map(&dir.join("s2c_time.csv"));
            let names = chatextract::load_author_names(&dir);
            let csv = chatextract::to_csv_named(&lines, &time_map, &names);
            let out = match a.get(2) {
                Some(p) => PathBuf::from(p),
                None => dir.join(chatextract::FILE_NAME),
            };
            if let Some(parent) = out.parent() {
                if !parent.as_os_str().is_empty() {
                    let _ = fs::create_dir_all(parent);
                }
            }
            fs::write(&out, csv).map_err(|e| format!("{}: {}", out.display(), e))?;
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
        Some("damage") => {
            let dir = PathBuf::from(a.get(1).map(|s| s.as_str()).unwrap_or("result"));
            let an = damage::analyze_dir(&dir)?;
            println!(
                "ударов: {} (исходящих {}, входящих {}, не определено {})",
                an.hits.len(),
                an.outgoing_hits(),
                an.incoming_hits(),
                an.unknown_hits()
            );
            println!(
                "урон: всего {}, исходящий {}, входящий {}",
                an.total, an.outgoing_total, an.incoming_total
            );
            let names = skill_names::Book::load_from_base();
            let wids = monsters::WidMap::load_latest();
            let book = monsters::Book::load_from_base();
            for (stream, wid) in &an.player_wids {
                println!(
                    "локальный игрок: {} — 0x{:08X} {}",
                    stream,
                    wid,
                    damage::target_name(*wid, &wids, &book)
                );
            }
            if let (Some(a0), Some(a1)) = (an.time_start, an.time_end) {
                println!(
                    "время: {} — {} ({})",
                    fmt::time_short(a0),
                    fmt::time_short(a1),
                    an.time_source
                );
            } else {
                println!("время: нет привязки к pcap ({})", an.time_source);
            }
            println!(
                "покрытие s2c: {:.2}% ({} из {} байт, пакетов {}, потерь {} — {} байт, потоков {})",
                an.coverage(),
                an.s2c_covered,
                an.s2c_len,
                an.s2c_packets,
                an.s2c_gaps,
                an.s2c_lost,
                an.streams
            );
            // Свежесть справочников: если подписей нет почти нигде, словарь
            // от старой версии клиента — об этом стоит сказать сразу.
            let skill_fit = dictfit::fit(
                an.skills
                    .iter()
                    .map(|s| s.skill)
                    .chain(an.incoming_skills.iter().map(|s| s.skill)),
                |id| names.lookup(id).is_some(),
            );
            if let Some(h) = skill_fit.hint("навыков") {
                println!("{}", h);
            }
            let monster_fit = dictfit::fit(
                an.targets
                    .iter()
                    .map(|t| t.target)
                    .chain(an.incoming_sources.iter().map(|s| s.wid))
                    .filter_map(|wid| wids.get(wid))
                    .map(|e| e.id)
                    .filter(|id| *id != 0),
                |id| book.name(id).is_some(),
            );
            if let Some(h) = monster_fit.hint("монстров") {
                println!("{}", h);
            }
            if an.skills.is_empty() {
                println!("исходящий урон: нет событий");
            } else {
                println!("исходящий урон по навыкам:");
                for s in &an.skills {
                    println!(
                        "  навык {} (0x{:04X}), {} — ударов {}, от {} до {}, сумма {}",
                        s.skill,
                        s.skill,
                        names.label(s.skill),
                        s.hits,
                        s.min,
                        s.max,
                        s.total
                    );
                }
            }
            if an.incoming_sources.is_empty() {
                println!("входящий урон: не найден (нет ударов с целью — локальным игроком)");
            } else {
                println!("входящий урон по источникам:");
                for s in &an.incoming_sources {
                    println!(
                        "  0x{:08X} {} — ударов {}, сумма {}, навыки: {}",
                        s.wid,
                        damage::target_name(s.wid, &wids, &book),
                        s.hits,
                        s.total,
                        s.skills
                            .iter()
                            .map(|id| names.label(*id))
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
            }

            let out_header = damage::skills_header();
            let out_rows: Vec<Vec<String>> = an
                .skills
                .iter()
                .map(|s| damage::skills_row(s, an.outgoing_total, &names))
                .collect();
            if let Some(out) = a.get(2) {
                csv::write(Path::new(out), &out_header, &out_rows)?;
                println!("сохранено: {}", out);
            }
            let p = reports::save_table("навыки_боя", &out_header, &out_rows)?;
            println!("добавлено в общий список разборов: {}", p.display());

            let target_header = damage::targets_header();
            let target_rows: Vec<Vec<String>> = an
                .targets
                .iter()
                .map(|t| damage::targets_row(t, an.outgoing_total, &names, &wids, &book))
                .collect();
            let p = reports::save_table("цели_боя", &target_header, &target_rows)?;
            println!("цели: {}", p.display());

            let in_skill_header = damage::skills_header();
            let in_skill_rows: Vec<Vec<String>> = an
                .incoming_skills
                .iter()
                .map(|s| damage::skills_row(s, an.incoming_total, &names))
                .collect();
            let p =
                reports::save_table("входящий_урон_по_навыкам", &in_skill_header, &in_skill_rows)?;
            println!("входящий урон по навыкам: {}", p.display());

            let src_header = damage::sources_header();
            let src_rows: Vec<Vec<String>> = an
                .incoming_sources
                .iter()
                .map(|s| damage::sources_row(s, an.incoming_total, &names, &wids, &book))
                .collect();
            let p = reports::save_table("входящий_урон_по_источникам", &src_header, &src_rows)?;
            println!("входящий урон по источникам: {}", p.display());

            let hit_header = damage::hits_header();
            let hit_rows: Vec<Vec<String>> = an
                .hits
                .iter()
                .map(|h| damage::hits_row(h, &names, &wids, &book))
                .collect();
            let p = reports::save_table("удары_боя", &hit_header, &hit_rows)?;
            println!("все удары: {}", p.display());

            let buckets = an.buckets(damage::BUCKET_SECS);
            let bucket_header = damage::buckets_header();
            let bucket_rows: Vec<Vec<String>> = buckets
                .iter()
                .map(|b| damage::bucket_row(b, &names))
                .collect();
            let p = reports::save_table("динамика_боя", &bucket_header, &bucket_rows)?;
            println!("динамика урона: {}", p.display());
            if let Some(d) = an.duration() {
                println!(
                    "DPS за {}: исходящий {}/с, входящий {}/с",
                    fmt::time_short(d),
                    fmt::num(an.outgoing_dps().round() as u64),
                    fmt::num(an.incoming_dps().round() as u64)
                );
            }

            let time_line = match (an.time_start, an.time_end) {
                (Some(t0), Some(t1)) => format!(
                    "{} — {} ({})",
                    fmt::time_short(t0),
                    fmt::time_short(t1),
                    an.time_source
                ),
                _ => format!("нет привязки к pcap ({})", an.time_source),
            };
            let dps_line = match an.duration() {
                Some(d) => format!(
                    "{}/с / {}/с за {}",
                    fmt::num(an.outgoing_dps().round() as u64),
                    fmt::num(an.incoming_dps().round() as u64),
                    fmt::time_short(d)
                ),
                None => "—".into(),
            };
            let body = format!(
                "Источник: `{}`\n\n## Сводка\n\n| Показатель | Значение |\n|---|---:|\n| Ударов | {} (исходящих {}, входящих {}) |\n| Исходящий урон | {} |\n| Входящий урон | {} |\n| DPS (исх. / вх.) | {} |\n| Навыков | {} |\n| Целей | {} |\n| Применений навыков | {} |\n| Время боя | {} |\n| Диапазон смещений | {} — {} |\n| Покрытие s2c | {:.2}% ({} из {} байт) |\n| Пакетов / потерь | {} / {} |\n\n## Исходящий урон по навыкам\n\n{}\n\n## Исходящий урон по целям\n\n{}\n\n## Входящий урон по навыкам\n\n{}\n\n## Входящий урон по источникам\n\n{}\n\n## Динамика урона по времени ({} с)\n\n{}\n",
                dir.display(),
                an.hits.len(),
                an.outgoing_hits(),
                an.incoming_hits(),
                an.outgoing_total,
                an.incoming_total,
                dps_line,
                an.skills.len(),
                an.targets.len(),
                an.skill_uses,
                time_line,
                an.first_offset,
                an.last_offset,
                an.coverage(),
                an.s2c_covered,
                an.s2c_len,
                an.s2c_packets,
                an.s2c_lost,
                md_table(&out_header, &out_rows),
                md_table(&target_header, &target_rows),
                md_table(&in_skill_header, &in_skill_rows),
                md_table(&src_header, &src_rows),
                damage::BUCKET_SECS,
                md_table(&bucket_header, &bucket_rows),
            );
            let p = reports::save_text("разбор_боя", &body)?;
            println!("сводка боя: {}", p.display());
            match reports::export_pdf(&p) {
                Ok(pdf) => println!("PDF: {}", pdf.display()),
                Err(e) => eprintln!("PDF не сделан: {}", e),
            }
        }
        Some("monsters") => {
            let book = monsters::Book::load_from_base();
            if book.by_id.is_empty() {
                return Err(format!(
                    "не найден справочник {} — положите monsters.csv (разделитель «;»)",
                    monsters::Book::path().display()
                ));
            }
            let query = a.get(1).map(|s| s.as_str()).unwrap_or("");
            let found: Vec<&monsters::Monster> = if query.is_empty() {
                book.by_id.values().take(20).collect()
            } else {
                book.search(query)
            };
            if found.is_empty() {
                println!("не найдено: {}", query);
                return Ok(());
            }
            println!(
                "монстров в справочнике: {}{}",
                book.by_id.len(),
                if query.is_empty() {
                    ", показаны первые 20 (укажите ID или часть имени)"
                } else {
                    ""
                }
            );
            for m in found.iter().take(50) {
                println!(
                    "{:>6}  {:<32} ур. {:<4} ХП {:<12} физ. {:<14} маг. {:<14} макс. {}",
                    m.id, m.name, m.level, m.hp, m.phys_attack, m.magic_attack, m.max_damage
                );
                if !m.group.is_empty() {
                    println!("        группа: {}", m.group);
                }
            }
            if found.len() > 50 {
                println!("... ещё {} совпадений", found.len() - 50);
            }
        }
        Some("characters") => {
            let paths: Vec<PathBuf> = a[1..].iter().map(PathBuf::from).collect();
            let (merge, files) = if paths.is_empty() {
                characters::refresh()?
            } else {
                (characters::merge_files(&paths)?, paths.len())
            };
            println!(
                "база персонажей: {} файлов, добавлено {}, дублей {}, всего {}",
                files, merge.added, merge.duplicates, merge.total
            );
        }
        Some("base") => {
            base_console(&a[1..])?;
        }
        Some("dump") => {
            let dir = PathBuf::from(a.get(1).ok_or("нужна папка сессии с s2c.bin/c2s.bin")?);
            let (s2c, c2s) = damage::find_streams(&dir)
                .ok_or_else(|| format!("в папке {} нет s2c.bin", dir.display()))?;
            let out = dump::dump(&dir, &s2c, &c2s)?;
            println!("полный разбор без потерь: {}", out.display());
        }
        Some("ticks") => {
            // Счётчик времени сервера (тип 3118): сколько тиков, с какой
            // скоростью и как он соотносится с реальным временем записи.
            let dir = PathBuf::from(a.get(1).ok_or("нужна папка сессии с s2c.bin")?);
            let s2c = dir.join("s2c.bin");
            let bytes = fs::read(&s2c).map_err(|e| format!("{}: {}", s2c.display(), e))?;
            let map = chatextract::load_time_map(&dir.join("s2c_time.csv"));
            let s = tick::summarize(&bytes, &map);
            if s.count == 0 {
                println!(
                    "тиков не найдено: в потоке нет пакетов типа {}",
                    tick::T_TICK
                );
                return Ok(());
            }
            println!("тиков: {}", s.count);
            println!("  коротких форм: {}, расширенных: {}", s.short, s.extended);
            println!(
                "  приращений ровно на 1280 (5 с): {} из {}",
                s.step_1280,
                s.count.saturating_sub(1)
            );
            if let Some(r) = s.rate {
                println!("  скорость: {:.3} ед/сек (эталон: {} Гц)", r, tick::TICK_HZ);
            }
            match s.correlation {
                Some(r) => println!("  корреляция со временем записи: {:.9}", r),
                None => println!("  корреляция: нет карты времени (s2c_time.csv)"),
            }
        }
        Some("live") => {
            let session = workspace::new_session();
            let pcap = session.join("запись.pcap");
            let idx = a.get(1).and_then(|s| s.parse::<usize>().ok());
            let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let f2 = flag.clone();
            ctrlc::set_handler(move || f2.store(false, Ordering::SeqCst))
                .map_err(|e| e.to_string())?;
            // Для headless-проверок: PWTOOL_LIVE_SECONDS=10 pwtool live
            if let Ok(sec) = std::env::var("PWTOOL_LIVE_SECONDS") {
                if let Ok(sec) = sec.parse::<u64>() {
                    let f3 = flag.clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(sec));
                        f3.store(false, Ordering::SeqCst);
                    });
                }
            }
            let (tx, rx) = std::sync::mpsc::channel();
            println!(
                "live-захват + параллельная расшифровка -> {} (Ctrl+C — стоп)",
                session.display()
            );
            let worker =
                std::thread::spawn(move || actions::capture_live(&pcap, &session, idx, flag, tx));
            while let Ok(ev) = rx.recv() {
                match ev {
                    actions::LiveEvent::LiveLog(s) => println!("  {}", s),
                    actions::LiveEvent::NewConn { conn } => println!("[conn] {}", conn),
                    actions::LiveEvent::KeyLearned { conn, source } => {
                        println!("[key] {} <- {}", conn, source)
                    }
                    actions::LiveEvent::Decoded {
                        conn,
                        s2c,
                        c2s,
                        blocks,
                        bad,
                        pending,
                        matched_known,
                    } => println!(
                        "[decoded] {} s2c={} c2s={} blk={} bad={} tail={} known={}",
                        conn, s2c, c2s, blocks, bad, pending, matched_known
                    ),
                    actions::LiveEvent::Done(s) => {
                        println!(
                            "готово: conns={} handshakes={} keys={} decoded={} raw={} live.log={}",
                            s.connections,
                            s.handshakes,
                            s.keys_known,
                            s.decoded,
                            s.raw_pcap,
                            s.live_log
                        );
                    }
                    _ => {}
                }
            }
            match worker.join() {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err("worker".into()),
            }
        }
        _ => help(),
    }
    Ok(())
}

/// Команды общей базы: сводка, пересборка и происхождение значений.
fn base_console(a: &[String]) -> Result<(), String> {
    let dir = db::ensure_dir();
    match a.first().map(|s| s.as_str()) {
        None | Some("info") => {
            let store = base::Base::open(&dir)?;
            let (chars, guilds, facts, obs, sessions) = store.counts()?;
            let (skills, skill_strings, skill_names, monsters) = store.catalog_counts()?;
            println!("база: {}", store.path().display());
            println!(
                "персонажей: {}\nгильдий: {}\nфактов: {}\nнаблюдений: {}\nзаписей: {}\n\
                 навыков: {}\nстрок локализации: {}\nподписей навыков: {}\nмонстров: {}",
                chars, guilds, facts, obs, sessions, skills, skill_strings, skill_names, monsters
            );
            println!("схема: версия {}", base::SCHEMA_VERSION);
            if let Some(v) = store.meta("перенесено_из_csv") {
                println!("перенос из CSV: {}", v);
            }
            for (key, path, name) in store.sessions()? {
                println!("  запись {} — {} ({})", key, name, path);
            }
        }
        Some("catalogs") => {
            let store = base::Base::open(&dir)?;
            db::Database::sync_catalogs(&store)?;
            let (skills, skill_strings, skill_names, monsters) = store.catalog_counts()?;
            println!(
                "справочники: {} навыков, {} строк локализации, {} подписей, {} монстров",
                skills, skill_strings, skill_names, monsters
            );
        }
        Some("remove-character") => {
            let id = a
                .get(1)
                .ok_or("нужен ID персонажа")?
                .parse::<u32>()
                .map_err(|_| "ID персонажа должен быть числом")?;
            let (nickname, observations) = {
                let store = base::Base::open(&dir)?;
                let characters = store.characters()?;
                let character = characters
                    .get(&id)
                    .ok_or_else(|| format!("персонаж {} не найден", id))?;
                let count = store.observations_of("character", &id.to_string())?.len();
                let nickname = character.nickname.clone();
                store.delete_character(id)?;
                (nickname, count)
            };
            db::Database::load_from(&dir).save_to(&dir)?;
            let removed_from_lookup = characters::remove_id(id)?;
            println!(
                "удалён персонаж {} ({}) и {} наблюдений; выгрузки обновлены; справочник персонажей {}",
                id,
                nickname,
                observations,
                if removed_from_lookup {
                    "обновлён"
                } else {
                    "не содержал эту запись"
                }
            );
        }
        Some("rebuild") => {
            let (merge, count) = db::rebuild_from_recordings()?;
            println!("пересобрано по {} записям", count);
            println!("{}", merge.summary());
            // Происхождение после пересборки — снова в базе.
            let store = base::Base::open(&dir)?;
            let (_, _, _, obs, _) = store.counts()?;
            println!("наблюдений с происхождением: {}", obs);
        }
        Some("absorb") => {
            let dir = PathBuf::from(a.get(1).ok_or("нужна папка записи")?);
            let analysis = damage::analyze_dir(&dir).ok();
            let merge = db::absorb(&dir, analysis.as_ref())?;
            println!("{}", merge.summary());
        }
        Some("rows") => {
            let limit = a.get(1).and_then(|s| s.parse::<usize>().ok()).unwrap_or(50);
            let store = base::Base::open(&dir)?;
            let rows = store.observations_all(limit)?;
            // Последние колонки — откуда значение: запись, файл и ключ
            // записи. Без них «происхождение» неполно.
            println!(
                "{:<10} {:<12} {:<16} {:<12} {:<10} {:>8} {:>8}  {:<20} {:<24} {}",
                "парсер",
                "объект",
                "поле",
                "значение",
                "поток",
                "пакет",
                "смещение",
                "запись",
                "файл",
                "ключ"
            );
            for r in &rows {
                let o = &r.observation;
                println!(
                    "{:<10} {:<12} {:<16} {:<12} {:<10} {:>8} {:>8}  {:<20} {:<24} {}",
                    o.parser,
                    format!("{}:{}", o.entity, o.entity_key),
                    o.field,
                    o.value,
                    o.stream,
                    o.packet_id
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".into()),
                    o.offset
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".into()),
                    r.session,
                    std::path::Path::new(&r.path)
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| r.path.clone()),
                    r.session_key,
                );
            }
            println!("показано {} наблюдений", rows.len());
        }
        Some("where") => {
            let needle = a.get(1).ok_or("нужно значение для поиска")?;
            let store = base::Base::open(&dir)?;
            let rows = store.search_value(needle, 200)?;
            if rows.is_empty() {
                println!("в базе нет значения «{}»", needle);
                return Ok(());
            }
            for r in &rows {
                let o = &r.observation;
                println!(
                    "{} {} = {} — запись «{}», парсер {}, поток {}, пакет {}, смещение {}",
                    o.entity,
                    o.entity_key,
                    o.value,
                    r.session,
                    o.parser,
                    o.stream,
                    o.packet_id
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".into()),
                    o.offset
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".into()),
                );
            }
            println!("найдено {} совпадений", rows.len());
        }
        Some("fact") => {
            let kind = a.get(1).ok_or("нужен вид факта")?;
            let key = a.get(2).ok_or("нужен ключ факта")?;
            let store = base::Base::open(&dir)?;
            let rows = store.observations_of_fact(kind, key)?;
            if rows.is_empty() {
                println!("факт {} {} не подтверждён наблюдениями", kind, key);
                return Ok(());
            }
            let mut total = 0.0;
            for r in &rows {
                let o = &r.observation;
                total += o.num.unwrap_or(0.0);
                println!(
                    "{} {} = {} — пакет {}, смещение {} (запись «{}»)",
                    o.entity,
                    o.entity_key,
                    o.value,
                    o.packet_id
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".into()),
                    o.offset
                        .map(|p| p.to_string())
                        .unwrap_or_else(|| "—".into()),
                    r.session,
                );
            }
            println!("сложилось из {} наблюдений, сумма {}", rows.len(), total);
        }
        Some(_) => {
            println!(
                "команды базы: info, rebuild, absorb <запись>, rows [N], where <значение>, \
                 fact <вид> <ключ>"
            );
        }
    }
    Ok(())
}
