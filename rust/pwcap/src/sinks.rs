//! Приёмники данных: запись в папку и вызов своих обработчиков.
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;

use crate::engine::{Dir, Packet, Stats};
use crate::net::{ip_str, ConnKey};

pub trait Sink {
    fn on_open(&mut self, _conn: &ConnKey) {}
    fn on_event(&mut self, _conn: &ConnKey, _text: &str) {}
    /// Расшифрованный поток: name = "c2s" | "s2c" | "c2s_plain" | "s2c_plain".
    fn on_stream(&mut self, _conn: &ConnKey, _name: &str, _data: &[u8]) {}
    fn on_packet(&mut self, _conn: &ConnKey, _pkt: &Packet) {}
    fn on_close(&mut self, _conn: &ConnKey, _stats: &Stats) {}
    /// Вызывается один раз при завершении работы движка.
    fn finish(&mut self) {}
}

// ---------------- свои обработчики ----------------

struct Handler {
    opcode: u32,
    dir: Option<Dir>,
    f: Box<dyn FnMut(&Packet)>,
}

/// Свои обработчики:  sink.on(0x53, Some(Dir::S2C), |p| ...);  sink.on_any(|p| ...).
pub struct CallbackSink {
    handlers: Vec<Handler>,
    any: Vec<Box<dyn FnMut(&Packet)>>,
}

impl CallbackSink {
    pub fn new() -> Self {
        CallbackSink {
            handlers: Vec::new(),
            any: Vec::new(),
        }
    }

    pub fn on<F: FnMut(&Packet) + 'static>(&mut self, opcode: u32, dir: Option<Dir>, f: F) {
        self.handlers.push(Handler {
            opcode,
            dir,
            f: Box::new(f),
        });
    }

    pub fn on_any<F: FnMut(&Packet) + 'static>(&mut self, f: F) {
        self.any.push(Box::new(f));
    }
}

impl Default for CallbackSink {
    fn default() -> Self {
        Self::new()
    }
}

impl Sink for CallbackSink {
    fn on_packet(&mut self, _conn: &ConnKey, pkt: &Packet) {
        for f in self.any.iter_mut() {
            f(pkt);
        }
        for h in self.handlers.iter_mut() {
            if h.opcode == pkt.opcode && (h.dir.is_none() || h.dir == Some(pkt.direction)) {
                (h.f)(pkt);
            }
        }
    }
}

// ---------------- запись в папку ----------------

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

fn unit(b: &[u8], i: usize) -> Option<u16> {
    if i + 1 >= b.len() {
        return None;
    }
    let (lo, hi) = (b[i], b[i + 1]);
    if hi == 0
        && (lo.is_ascii_alphanumeric() || lo == b'_' || lo == b' ' || lo == b'.' || lo == b'-')
    {
        Some(lo as u16)
    } else if hi == 4 && (0x10..=0x4f).contains(&lo) {
        Some(0x0400 | lo as u16) // кириллица U+0410..U+044F
    } else {
        None
    }
}

/// Читаемые UTF-16LE строки (латиница, цифры, кириллица), не короче 3 символов.
pub fn extract_utf16(b: &[u8]) -> Vec<(usize, String)> {
    let mut res = Vec::new();
    let mut i = 0usize;
    while i + 1 < b.len() {
        let mut j = i;
        let mut s = String::new();
        let mut cnt = 0usize;
        while let Some(u) = unit(b, j) {
            if let Some(c) = char::from_u32(u as u32) {
                s.push(c);
            }
            cnt += 1;
            j += 2;
        }
        if cnt >= 3 {
            res.push((i, s));
            i = j;
        } else {
            i += 1;
        }
    }
    res
}

/// Папка на соединение:
///   <порт>_<ip>/c2s_decrypted.bin, s2c_decrypted.bin   - потоки целиком
///               c2s_plain.bin, s2c_plain.bin           - открытое начало (рукопожатие)
///               packets.txt                            - список пакетов
///               by_opcode/<напр>_op_0x..._NNNN.bin     - тела пакетов
///               strings_utf16.txt, events.txt, info.txt
pub struct DumpSink {
    out: PathBuf,
    by_opcode: bool,
    cap: usize,
    dirs: HashMap<ConnKey, PathBuf>,
    files: HashMap<(ConnKey, String), File>,
    counts: HashMap<(ConnKey, Dir, u32), usize>,
}

impl DumpSink {
    pub fn new(out_dir: &str, by_opcode: bool) -> Self {
        DumpSink {
            out: PathBuf::from(out_dir),
            by_opcode,
            cap: 300,
            dirs: HashMap::new(),
            files: HashMap::new(),
            counts: HashMap::new(),
        }
    }

    fn dir_for(&mut self, conn: &ConnKey) -> Option<PathBuf> {
        if let Some(d) = self.dirs.get(conn) {
            return Some(d.clone());
        }
        let base = format!("{}_{}", conn.client_port, ip_str(conn.server_ip));
        let mut d = self.out.join(&base);
        let mut n = 1;
        while d.exists() {
            n += 1;
            d = self.out.join(format!("{}_{}", base, n));
        }
        if fs::create_dir_all(d.join("by_opcode")).is_err() {
            return None;
        }
        self.dirs.insert(*conn, d.clone());
        Some(d)
    }

    fn write_file(&mut self, conn: &ConnKey, name: &str, data: &[u8]) {
        let dir = match self.dir_for(conn) {
            Some(d) => d,
            None => return,
        };
        let key = (*conn, name.to_string());
        if !self.files.contains_key(&key) {
            match OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(name))
            {
                Ok(f) => {
                    self.files.insert(key.clone(), f);
                }
                Err(_) => return,
            }
        }
        if let Some(f) = self.files.get_mut(&key) {
            let _ = f.write_all(data);
        }
    }
}

impl Sink for DumpSink {
    fn on_open(&mut self, conn: &ConnKey) {
        let _ = self.dir_for(conn);
    }

    fn on_event(&mut self, conn: &ConnKey, text: &str) {
        let line = format!("{}\n", text);
        self.write_file(conn, "events.txt", line.as_bytes());
    }

    fn on_stream(&mut self, conn: &ConnKey, name: &str, data: &[u8]) {
        let file = if name.ends_with("_plain") {
            format!("{}.bin", name)
        } else {
            format!("{}_decrypted.bin", name)
        };
        self.write_file(conn, &file, data);
    }

    fn on_packet(&mut self, conn: &ConnKey, pkt: &Packet) {
        let tag = if pkt.direction == Dir::C2S {
            "C>S"
        } else {
            "S>C"
        };
        let preview = &pkt.payload[..pkt.payload.len().min(48)];
        let line = format!(
            "{} #{} t={:.3} op=0x{:x} len={}{} {}\n",
            tag,
            pkt.index,
            pkt.ts,
            pkt.opcode,
            pkt.payload.len(),
            if pkt.plain { " plain" } else { "" },
            hex(preview)
        );
        self.write_file(conn, "packets.txt", line.as_bytes());
        if !self.by_opcode {
            return;
        }
        let key = (*conn, pkt.direction, pkt.opcode);
        let counter = self.counts.entry(key).or_insert(0);
        *counter += 1;
        let n = *counter;
        let base = format!("{}_op_0x{:02x}", pkt.direction.as_str(), pkt.opcode);
        if n <= self.cap {
            if let Some(d) = self.dir_for(conn) {
                let path = d.join("by_opcode").join(format!("{}_{:04}.bin", base, n));
                let _ = fs::write(path, &pkt.payload);
            }
        } else {
            // дальше склеиваем: 4 байта длины (LE) + тело
            let mut rec = (pkt.payload.len() as u32).to_le_bytes().to_vec();
            rec.extend_from_slice(&pkt.payload);
            self.write_file(conn, &format!("by_opcode/{}_more.bin", base), &rec);
        }
    }

    fn on_close(&mut self, conn: &ConnKey, stats: &Stats) {
        self.files.retain(|k, _| k.0 != *conn); // закрыть файлы соединения
        let d = match self.dir_for(conn) {
            Some(d) => d,
            None => return,
        };
        let mut found: Vec<String> = Vec::new();
        for name in ["c2s_decrypted.bin", "s2c_decrypted.bin"] {
            if let Ok(data) = fs::read(d.join(name)) {
                for (pos, s) in extract_utf16(&data) {
                    found.push(format!("{}@{}\t{}", name[..3].to_uppercase(), pos, s));
                }
            }
        }
        if !found.is_empty() {
            let _ = fs::write(d.join("strings_utf16.txt"), found.join("\n") + "\n");
        }
        let mut info = String::new();
        info.push_str(&format!("conn: {}\n", crate::net::conn_str(&stats.conn)));
        info.push_str(&format!("keys: {}\n", stats.keys));
        info.push_str(&format!(
            "c2s_raw: {}\ns2c_raw: {}\n",
            stats.c2s_raw, stats.s2c_raw
        ));
        info.push_str(&format!(
            "c2s_dec: {}\ns2c_dec: {}\n",
            stats.c2s_dec, stats.s2c_dec
        ));
        info.push_str(&format!(
            "c2s_state: {}\ns2c_state: {}\n",
            stats.c2s_state.as_str(),
            stats.s2c_state.as_str()
        ));
        info.push_str(&format!(
            "c2s_packets: {}\ns2c_packets: {}\n",
            stats.c2s_packets, stats.s2c_packets
        ));
        info.push_str("opcodes:\n");
        for ((dir, op), n) in &stats.opcodes {
            info.push_str(&format!("  {} 0x{:x} x{}\n", dir.as_str(), op, n));
        }
        let _ = fs::write(d.join("info.txt"), info);
    }

    fn finish(&mut self) {
        self.files.clear();
    }
}
