//! pwcap <команда>
//!   interfaces                                         локальный адрес и права
//!   pcap FILE --keys keys.txt --out DIR                разбор готового .pcap
//!   live --keys keys.txt --out DIR [--ip A.B.C.D] [--save-pcap FILE]
//!                                                      живой захват без Npcap (Windows, администратор)
use std::str::FromStr;
use std::sync::atomic::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use pwcap::capture::{self, RawCapture, STOP};
use pwcap::engine::Engine;
use pwcap::keys::KeyStore;
use pwcap::net::{conn_str, parse_frame};
use pwcap::pcapio::{PcapReader, PcapWriter, LINKTYPE_RAW};
use pwcap::sinks::DumpSink;

const USAGE: &str = "pwcap - захват и расшифровка трафика Perfect World без Npcap

  pwcap interfaces
  pwcap pcap FILE --keys keys.txt --out DIR
  pwcap live --keys keys.txt --out DIR [--ip A.B.C.D] [--save-pcap FILE]

общие ключи:
  --keys FILE        keys.txt (перечитывается на лету)
  --out DIR          папка результата (по умолчанию pw_out)
  --port N           порт игрового сервера (29000)
  --no-split         не писать отдельные файлы на каждый пакет
  --c2s-plain N      вручную: число открытых пакетов в начале потока клиента
  --s2c-plain N      вручную: число открытых пакетов в начале потока сервера
  --quiet            меньше сообщений";

struct Opts {
    positional: Vec<String>,
    keys: Option<String>,
    out: String,
    port: u16,
    no_split: bool,
    c2s_plain: Option<usize>,
    s2c_plain: Option<usize>,
    quiet: bool,
    ip: Option<String>,
    save_pcap: Option<String>,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        positional: Vec::new(),
        keys: None,
        out: "pw_out".to_string(),
        port: 29000,
        no_split: false,
        c2s_plain: None,
        s2c_plain: None,
        quiet: false,
        ip: None,
        save_pcap: None,
    };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut value = |name: &str| -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("у {} нет значения", name))
        };
        match a {
            "--keys" => o.keys = Some(value(a)?),
            "--out" => o.out = value(a)?,
            "--port" => {
                o.port = value(a)?
                    .parse()
                    .map_err(|_| "неверный --port".to_string())?
            }
            "--no-split" => o.no_split = true,
            "--c2s-plain" => {
                o.c2s_plain = Some(
                    value(a)?
                        .parse()
                        .map_err(|_| "неверный --c2s-plain".to_string())?,
                )
            }
            "--s2c-plain" => {
                o.s2c_plain = Some(
                    value(a)?
                        .parse()
                        .map_err(|_| "неверный --s2c-plain".to_string())?,
                )
            }
            "--quiet" => o.quiet = true,
            "--ip" => o.ip = Some(value(a)?),
            "--save-pcap" => o.save_pcap = Some(value(a)?),
            _ if a.starts_with("--") => return Err(format!("неизвестный ключ {}", a)),
            _ => o.positional.push(a.to_string()),
        }
        i += 1;
    }
    Ok(o)
}

fn build_engine(o: &Opts) -> Engine {
    let mut eng = Engine::new(Some(KeyStore::new(o.keys.as_deref())), o.port);
    eng.add_sink(Box::new(DumpSink::new(&o.out, !o.no_split)));
    eng.set_plain_override(o.c2s_plain, o.s2c_plain);
    if !o.quiet {
        eng.set_log(Box::new(|s: &str| println!("{}", s)));
    }
    eng
}

fn summary(eng: &Engine) {
    println!("\n=== итог ===");
    for st in &eng.finished {
        println!(
            "{}  c2s {} Б ({}, пакетов {})  s2c {} Б ({}, пакетов {}){}",
            conn_str(&st.conn),
            st.c2s_raw,
            st.c2s_state.as_str(),
            st.c2s_packets,
            st.s2c_raw,
            st.s2c_state.as_str(),
            st.s2c_packets,
            if st.keys {
                ""
            } else {
                "  [нет ключей]"
            }
        );
    }
}

fn cmd_pcap(o: &Opts) -> i32 {
    let file = match o.positional.get(1) {
        Some(f) => f.clone(),
        None => {
            eprintln!("Ошибка: укажите файл .pcap\n\n{}", USAGE);
            return 2;
        }
    };
    let mut rd = match PcapReader::open(&file) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Ошибка: {}", e);
            return 2;
        }
    };
    let lt = rd.linktype;
    let mut eng = build_engine(o);
    loop {
        match rd.next_packet() {
            Ok(Some((ts, data))) => {
                if let Some(seg) = parse_frame(&data, lt, ts) {
                    eng.feed_segment(&seg);
                }
            }
            Ok(None) => break,
            Err(e) => {
                eprintln!("Ошибка чтения pcap: {}", e);
                break;
            }
        }
    }
    eng.close();
    summary(&eng);
    println!("результат -> {}", o.out);
    0
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn cmd_live(o: &Opts) -> i32 {
    let ip: [u8; 4] = match &o.ip {
        Some(s) => match std::net::Ipv4Addr::from_str(s) {
            Ok(a) => a.octets(),
            Err(_) => {
                eprintln!("Ошибка: неверный --ip");
                return 2;
            }
        },
        None => match capture::default_route_ip() {
            Some(a) => a,
            None => {
                eprintln!("Ошибка: не удалось определить локальный адрес, укажите --ip");
                return 2;
            }
        },
    };
    let mut cap = match RawCapture::open(ip) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Ошибка: {}", e);
            return 2;
        }
    };
    let mut writer = match &o.save_pcap {
        Some(p) => match PcapWriter::create(p, LINKTYPE_RAW) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("Ошибка: не удалось создать {}: {}", p, e);
                return 2;
            }
        },
        None => None,
    };
    let mut eng = build_engine(o);
    println!(
        "захват на {}.{}.{}.{}, порт {}. Ctrl+C - остановить.",
        ip[0], ip[1], ip[2], ip[3], o.port
    );
    let mut buf = vec![0u8; 65536];
    let mut last_status = now();
    while !STOP.load(Ordering::SeqCst) {
        match cap.recv(&mut buf) {
            Ok(Some(n)) => {
                let ts = now();
                if let Some(seg) = parse_frame(&buf[..n], LINKTYPE_RAW, ts) {
                    if seg.sport == o.port || seg.dport == o.port {
                        if let Some(w) = writer.as_mut() {
                            let _ = w.write_packet(ts, &buf[..n]);
                        }
                        eng.feed_segment(&seg);
                    }
                }
            }
            Ok(None) => eng.poll(),
            Err(e) => {
                eprintln!("Ошибка захвата: {}", e);
                break;
            }
        }
        if !o.quiet && now() - last_status > 30.0 {
            last_status = now();
            println!(
                "... сегментов: {}, соединений: {}",
                eng.segments,
                eng.session_count()
            );
        }
    }
    drop(cap);
    if let Some(w) = writer.as_mut() {
        let _ = w.flush();
    }
    eng.close();
    summary(&eng);
    println!("результат -> {}", o.out);
    0
}

fn run(args: Vec<String>) -> i32 {
    capture::init_console();
    let opts = match parse_opts(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("Ошибка: {}\n\n{}", e, USAGE);
            return 2;
        }
    };
    match opts.positional.first().map(|s| s.as_str()) {
        Some("interfaces") => {
            match capture::default_route_ip() {
                Some(a) => println!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
                None => println!("(не удалось определить основной адрес)"),
            }
            println!(
                "права администратора: {}",
                if capture::is_admin() {
                    "да"
                } else {
                    "нет"
                }
            );
            0
        }
        Some("pcap") => cmd_pcap(&opts),
        Some("live") => cmd_live(&opts),
        _ => {
            eprintln!("{}", USAGE);
            2
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(run(args));
}
