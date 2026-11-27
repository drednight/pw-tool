// Ключи GNET, сохранённые после первого удачного рукопожатия.
// Позволяют расшифровывать последующие записи того же сеанса без рукопожатия.

use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;

use crate::net::ConnKey;

#[derive(Clone)]
pub struct CachedKey {
    pub conn: ConnKey,
    pub key_c: [u8; 16],
    pub key_s: [u8; 16],
    pub cli_seq: u32,
    pub srv_seq: u32,
}

fn path() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("keys.txt")))
        .unwrap_or_else(|| PathBuf::from("keys.txt"))
}

pub fn load() -> Vec<CachedKey> {
    let text = fs::read_to_string(path()).unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut conn = None;
            let (mut kc, mut ks) = ([0u8; 16], [0u8; 16]);
            let (mut cs, mut ss) = (0u32, 0u32);
            let mut complete = false;
            for part in line.split('|') {
                let (k, v) = part.split_once('=')?;
                match k {
                    "conn" => {
                        let (left, right) = v.split_once('-')?;
                        let (a, sp) = left.split_once(':')?;
                        let (b, dp) = right.split_once(':')?;
                        conn = Some(ConnKey {
                            src: u32::from(a.parse::<Ipv4Addr>().ok()?), sport: sp.parse().ok()?,
                            dst: u32::from(b.parse::<Ipv4Addr>().ok()?), dport: dp.parse().ok()?,
                        });
                    }
                    "kc" => { hex16(v, &mut kc)?; complete = true; }
                    "ks" => { hex16(v, &mut ks)?; complete = true; }
                    "cs" => { cs = v.parse().ok()?; complete = true; }
                    "ss" => { ss = v.parse().ok()?; complete = true; }
                    _ => {}
                }
            }
            let conn = conn?;
            if complete { Some(CachedKey { conn, key_c: kc, key_s: ks, cli_seq: cs, srv_seq: ss }) } else { None }
        })
        .collect()
}

pub fn save(key: &CachedKey) -> Result<(), String> {
    let c = key.conn;
    let line = format!(
        "conn={}:{}-{}:{}|kc={}|ks={}|cs={}|ss={}",
        Ipv4Addr::from(c.src), c.sport, Ipv4Addr::from(c.dst), c.dport,
        hex(&key.key_c), hex(&key.key_s), key.cli_seq, key.srv_seq,
    );
    let mut lines: Vec<String> = fs::read_to_string(path())
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.starts_with(&format!("conn={}:{}-{}:{}|", Ipv4Addr::from(c.src), c.sport, Ipv4Addr::from(c.dst), c.dport)))
        .map(str::to_string)
        .collect();
    lines.push(line);
    if lines.len() > 20 {
        lines.drain(0..lines.len() - 20);
    }
    fs::write(path(), lines.join("\n") + "\n").map_err(|e| e.to_string())
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn hex16(s: &str, out: &mut [u8; 16]) -> Option<()> {
    if s.len() != 32 { return None; }
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(())
}
