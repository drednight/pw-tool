//! keys.txt: строки conn=<srv>:<port>-<cli>:<port>|kc=<hex>|ks=<hex>|cs=..|ss=..
//! Файл можно дописывать во время работы (хук клиента) - он перечитывается сам.
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::net::ConnKey;

#[derive(Clone, Debug)]
pub struct KeyEntry {
    pub conn: ConnKey,
    pub kc: Vec<u8>,
    pub ks: Vec<u8>,
    pub cs: Option<u64>,
    pub ss: Option<u64>,
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

fn parse_addr(s: &str) -> Option<([u8; 4], u16)> {
    let (ip, port) = s.rsplit_once(':')?;
    let ip = Ipv4Addr::from_str(ip.trim()).ok()?.octets();
    let port = port.trim().parse::<u16>().ok()?;
    Some((ip, port))
}

pub fn parse_line(line: &str) -> Option<KeyEntry> {
    let line = line.trim().trim_start_matches('\u{feff}');
    if !line.starts_with("conn=") {
        return None;
    }
    let mut conn: Option<&str> = None;
    let mut kc: Option<Vec<u8>> = None;
    let mut ks: Option<Vec<u8>> = None;
    let mut cs: Option<u64> = None;
    let mut ss: Option<u64> = None;
    for part in line.split('|') {
        if let Some((k, v)) = part.split_once('=') {
            match k.trim() {
                "conn" => conn = Some(v),
                "kc" => kc = from_hex(v),
                "ks" => ks = from_hex(v),
                "cs" => cs = v.trim().parse::<u64>().ok(),
                "ss" => ss = v.trim().parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    let (left, right) = conn?.split_once('-')?;
    let (server_ip, server_port) = parse_addr(left)?;
    let (client_ip, client_port) = parse_addr(right)?;
    Some(KeyEntry {
        conn: ConnKey {
            server_ip,
            server_port,
            client_ip,
            client_port,
        },
        kc: kc?,
        ks: ks?,
        cs,
        ss,
    })
}

pub struct KeyStore {
    path: Option<String>,
    pub entries: Vec<KeyEntry>,
    sig: Option<(u128, u64)>,
    last: Option<Instant>,
    min_interval: Duration,
}

impl KeyStore {
    pub fn new(path: Option<&str>) -> Self {
        let mut ks = KeyStore {
            path: path.map(|p| p.to_string()),
            entries: Vec::new(),
            sig: None,
            last: None,
            min_interval: Duration::from_millis(500),
        };
        ks.refresh(true);
        ks
    }

    pub fn add_line(&mut self, line: &str) -> bool {
        match parse_line(line) {
            Some(e) => {
                self.entries.push(e);
                true
            }
            None => false,
        }
    }

    /// Перечитать файл, если он изменился. -> true, если число ключей изменилось.
    pub fn refresh(&mut self, force: bool) -> bool {
        let path = match &self.path {
            Some(p) => p.clone(),
            None => return false,
        };
        let now = Instant::now();
        if !force {
            if let Some(l) = self.last {
                if now.duration_since(l) < self.min_interval {
                    return false;
                }
            }
        }
        self.last = Some(now);
        let md = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(_) => return false,
        };
        let mtime = md
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let sig = (mtime, md.len());
        if self.sig == Some(sig) {
            return false;
        }
        self.sig = Some(sig);
        let text = match std::fs::read(&path) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(_) => return false,
        };
        let entries: Vec<KeyEntry> = text.lines().filter_map(parse_line).collect();
        let changed = entries.len() != self.entries.len();
        self.entries = entries;
        changed
    }

    /// Последняя подходящая запись (порты клиента переиспользуются, новее - ближе к концу).
    /// Если точного совпадения нет — ключ того же сервера: движок всё равно
    /// проверит расшифровку, поэтому чужие сессии не расшифровываются.
    pub fn lookup(&self, c: &ConnKey) -> Option<KeyEntry> {
        self.entries
            .iter()
            .rev()
            .find(|e| e.conn == *c)
            .cloned()
            .or_else(|| {
                self.entries
                    .iter()
                    .rev()
                    .find(|e| {
                        e.conn.server_ip == c.server_ip && e.conn.server_port == c.server_port
                    })
                    .cloned()
            })
    }
}
