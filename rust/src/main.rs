#![cfg_attr(windows, windows_subsystem = "windows")]

mod actions;
mod crypto;
mod gnet;
mod gui;
mod history;
mod keys;
mod monitor;
mod mppc;
mod net;
mod tables;

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

fn main() {
    #[cfg(windows)]
    attach_console();

    let args: Vec<String> = env::args().skip(1).collect();
    let result = if args.is_empty() {
        gui::run()
    } else {
        console(&args)
    };
    if let Err(e) = result {
        eprintln!("ошибка: {}", e);
        println!("\nНажмите Enter, чтобы закрыть окно...");
        let mut line = String::new();
        let _ = io::stdin().read_line(&mut line);
        std::process::exit(1);
    }
}

// GUI-подсистема не наследует консоль, но при запуске из командной строки она нужна.
#[cfg(windows)]
fn attach_console() {
    use windows_sys::Win32::System::Console::{
        AttachConsole, GetStdHandle, ATTACH_PARENT_PROCESS, STD_OUTPUT_HANDLE,
    };
    unsafe {
        if GetStdHandle(STD_OUTPUT_HANDLE).is_null() {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

fn help() {
    println!(
        "PWtool — перехват и расшифровка трафика Perfect World\n\
         Без аргументов открывается графический интерфейс.\n\
         Использование:\n\
           pwtool devices                    список сетевых адаптеров\n\
           pwtool capture [файл.pcap] [N]    писать трафик порта 29000 (Ctrl+C — стоп)\n\
           pwtool decode <файл.pcap> [папка] расшифровать в папку (по умолчанию decoded)\n\
           pwtool table <папка> [tables.ini] собрать CSV по настройкам\n\
           pwtool run <файл.pcap> [папка]    decode + table одной командой\n\n\
         Первый раз capture нужно запустить ДО входа в игру — ключ берётся из\n\
         рукопожатия и сохраняется в keys.txt. Дальше тот же сеанс расшифровывается\n\
         без рукопожатия. Если рукопожатие пропущено, raw .pcap всё равно сохраняется."
    );
}

fn console(a: &[String]) -> Result<(), String> {
    match a.first().map(|s| s.as_str()) {
        Some("devices") => {
            for d in actions::device_list()? {
                println!("{}", d);
            }
        }
        Some("capture") => {
            let out = PathBuf::from(
                a.get(1)
                    .cloned()
                    .unwrap_or_else(actions::default_capture_name),
            );
            let idx = a.get(2).and_then(|s| s.parse::<usize>().ok());
            let flag = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let f2 = flag.clone();
            ctrlc::set_handler(move || f2.store(false, Ordering::SeqCst))
                .map_err(|e| e.to_string())?;
            println!("запись в {} ... Ctrl+C чтобы остановить", out.display());
            let s = actions::capture(&out, idx, flag)?;
            println!("готово: {} ({} пакетов, GNET {}, SYN {}, {} КБ)", out.display(), s.packets, s.gnet, s.syn, s.bytes / 1024);
            if s.syn > 0 { println!("рукопожатие поймано — можно расшифровывать"); }
            else { println!("SYN нет: без ключа из keys.txt расшифровка не сработает"); }
        }
        Some("decode") => {
            let pcap = a.get(1).ok_or("нужен путь к .pcap/.pcapng")?;
            let dir = PathBuf::from(a.get(2).map(|s| s.as_str()).unwrap_or("decoded"));
            let (dec, seen, count) = actions::decode_file(Path::new(pcap), &dir)?;
            println!("пакетов GNET: {} в {} соединениях", seen, count);
            println!("расшифровано: {}", dir.display());
            println!("{}", dec.info);
        }
        Some("table") => {
            let dir = PathBuf::from(a.get(1).ok_or("нужна папка с s2c.bin/c2s.bin")?);
            let cfg = a.get(2).map(PathBuf::from).unwrap_or_else(actions::config_path);
            let dec = gnet::Decoded {
                c2s: fs::read(dir.join("c2s.bin")).map_err(|e| e.to_string())?,
                s2c: fs::read(dir.join("s2c.bin")).map_err(|e| e.to_string())?,
                info: String::new(),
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
            let dir = PathBuf::from(a.get(2).map(|s| s.as_str()).unwrap_or("decoded"));
            let cfg = a.get(3).map(PathBuf::from).unwrap_or_else(actions::config_path);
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
        _ => help(),
    }
    Ok(())
}
