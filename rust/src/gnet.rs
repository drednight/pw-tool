use std::collections::{BTreeMap, BTreeSet};

use crate::crypto::{hmac_md5, Rc4};
use crate::keys::{self, CachedKey};
use crate::mppc::decode_chunk;
use crate::net::{ConnKey, TcpSeg};

const HANDSHAKE: &str = "рукопожатие не поймано: запустите запись ДО входа в игру (на экране входа/лаунчера)";
const MAX_SKIP: usize = 64 * 1024 * 1024;

pub struct Session {
    conn: ConnKey,
    cli: Vec<(u32, Vec<u8>)>,
    srv: BTreeMap<u32, (bool, Vec<u8>)>,
}

pub struct Decoded {
    pub c2s: Vec<u8>,
    pub s2c: Vec<u8>,
    pub info: String,
}

impl Session {
    pub fn new(conn: ConnKey) -> Self {
        Self { conn, cli: Vec::new(), srv: BTreeMap::new() }
    }

    pub fn feed(&mut self, seg: TcpSeg) {
        if seg.payload.is_empty() {
            return;
        }
        if seg.to_server {
            self.cli.push((seg.seq, seg.payload));
        } else {
            self.srv.insert(seg.seq, (seg.psh, seg.payload));
        }
    }

    fn server_chunks(&self) -> Vec<(u32, Vec<u8>)> {
        if self.srv.is_empty() {
            return Vec::new();
        }
        let base = *self.srv.keys().next().unwrap();
        let mut buf = Vec::new();
        let mut pos = base;
        let mut ends = BTreeSet::new();
        for (seq, (psh, d)) in &self.srv {
            if (*seq as u64 + d.len() as u64) <= pos as u64 {
                continue;
            }
            if *seq > pos {
                buf.resize(buf.len() + (*seq - pos) as usize, 0);
                pos = *seq;
            }
            let skip = pos.wrapping_sub(*seq) as usize;
            if skip < d.len() {
                buf.extend_from_slice(&d[skip..]);
            }
            pos = seq.wrapping_add(d.len() as u32);
            if *psh {
                ends.insert((pos.wrapping_sub(base)) as usize);
            }
        }
        let mut out = Vec::new();
        let mut prev = 0usize;
        for e in ends {
            if e > prev && e <= buf.len() {
                out.push((base.wrapping_add(prev as u32), buf[prev..e].to_vec()));
                prev = e;
            }
        }
        if prev < buf.len() {
            out.push((base.wrapping_add(prev as u32), buf[prev..].to_vec()));
        }
        out
    }

    pub fn decode(&self) -> Result<Decoded, String> {
        let sv = self.server_chunks();
        if let Ok(d) = self.decode_handshake(&sv) {
            return Ok(d);
        }
        let mut best: Option<Decoded> = None;
        let mut errors = Vec::new();
        for key in keys::load() {
            match self.decode_cached(&sv, &key) {
                Ok(d) => {
                    if best.as_ref().map_or(true, |b| d.s2c.len() > b.s2c.len()) {
                        best = Some(d);
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        best.ok_or_else(|| {
            if errors.is_empty() {
                HANDSHAKE.into()
            } else {
                format!("{}\nключи из кэша не подошли: {}", HANDSHAKE, errors.join("; "))
            }
        })
    }

    fn decode_handshake(&self, sv: &[(u32, Vec<u8>)]) -> Result<Decoded, String> {
        if self.cli.len() < 2 || sv.len() < 2 {
            return Err(HANDSHAKE.into());
        }
        let first = &self.cli[0].1;
        if first.len() < 13 {
            return Err(HANDSHAKE.into());
        }
        let l1 = first[12] as usize;
        if 13 + l1 > first.len() || l1 == 0 {
            return Err(HANDSHAKE.into());
        }
        let ident = &first[3..12];
        let resp = &first[13..13 + l1];
        if sv[1].1.len() < 19 {
            return Err(HANDSHAKE.into());
        }
        let srand = &sv[1].1[3..19];

        let mut msg = Vec::with_capacity(resp.len() + srand.len());
        msg.extend_from_slice(resp);
        msg.extend_from_slice(srand);
        let key_c = hmac_md5(ident, &msg);
        let mut c2s = Vec::new();
        let mut rc = Rc4::new(&key_c);
        for (_, p) in &self.cli[1..] {
            c2s.extend_from_slice(&rc.crypt(p));
        }
        if c2s.len() < 19 {
            return Err("короткий расшифрованный клиентский поток".into());
        }
        let crand = &c2s[3..19];
        let mut msg = Vec::with_capacity(resp.len() + crand.len());
        msg.extend_from_slice(resp);
        msg.extend_from_slice(crand);
        let key_s = hmac_md5(ident, &msg);
        let mut rc = Rc4::new(&key_s);

        let mut s2c = Vec::new();
        let mut blocks = 0usize;
        let mut bad = 0usize;
        for (_, c) in &sv[2..] {
            let d = rc.crypt(c);
            let (b, bd) = decode_chunk(&d, &mut s2c);
            blocks += b;
            bad += bd;
        }

        let mut extra = format!("источник ключей рукопожатие\nident       {}\n", String::from_utf8_lossy(ident));
        if sv.len() >= 3 {
            let key = CachedKey {
                conn: self.conn,
                key_c,
                key_s,
                cli_seq: self.cli[1].0,
                srv_seq: sv[2].0,
            };
            match keys::save(&key) {
                Ok(_) => extra.push_str("ключи сохранены в keys.txt\n"),
                Err(e) => extra.push_str(format!("ключи не сохранены: {}\n", e).as_str()),
            }
        }
        Ok(self.result(c2s, s2c, key_c, key_s, blocks, bad, &extra))
    }

    // Запись начата с середины соединения: подматываем RC4 по разнице TCP seq.
    fn decode_cached(&self, sv: &[(u32, Vec<u8>)], key: &CachedKey) -> Result<Decoded, String> {
        let Some((base, _)) = sv.first() else { return Err("нет данных от сервера".into()) };
        let Some((cli_base, _)) = self.cli.first() else { return Err("нет данных от клиента".into()) };
        let skip_s = base.wrapping_sub(key.srv_seq) as usize;
        let skip_c = cli_base.wrapping_sub(key.cli_seq) as usize;
        if skip_s > MAX_SKIP || skip_c > MAX_SKIP {
            return Err("ключ от другого сеанса".into());
        }
        let mut rc = Rc4::new(&key.key_s);
        rc.skip(skip_s);
        let mut s2c = Vec::new();
        let mut blocks = 0usize;
        let mut bad = 0usize;
        for (_, c) in sv {
            let d = rc.crypt(c);
            let (b, bd) = decode_chunk(&d, &mut s2c);
            blocks += b;
            bad += bd;
        }
        if s2c.len() < 4096 {
            return Err("ключ из кэша не подошёл".into());
        }
        let mut rc = Rc4::new(&key.key_c);
        rc.skip(skip_c);
        let mut c2s = Vec::new();
        for (_, p) in &self.cli {
            c2s.extend_from_slice(&rc.crypt(p));
        }
        let extra = format!(
            "источник ключей кэш keys.txt (без рукопожатия)\nпропущено байт: сервер {}, клиент {}\n",
            skip_s, skip_c
        );
        Ok(self.result(c2s, s2c, key.key_c, key.key_s, blocks, bad, &extra))
    }

    fn result(
        &self, c2s: Vec<u8>, s2c: Vec<u8>, key_c: [u8; 16], key_s: [u8; 16],
        blocks: usize, bad: usize, extra: &str,
    ) -> Decoded {
        let mut info = String::new();
        info.push_str(extra);
        info.push_str(&format!("key client  {}\n", hex(&key_c)));
        info.push_str(&format!("key server  {}\n", hex(&key_s)));
        info.push_str(&format!("client segs {}\n", self.cli.len()));
        info.push_str(&format!("server blks {} bad {}\n", blocks, bad));
        info.push_str(&format!("c2s bytes   {}\n", c2s.len()));
        info.push_str(&format!("s2c bytes   {}\n", s2c.len()));
        info.push_str("\nGNET packet types (s2c):\n");
        let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
        for (t, _) in packets(&s2c) {
            *counts.entry(t).or_insert(0) += 1;
        }
        let mut top: Vec<_> = counts.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1));
        for (t, n) in top.into_iter().take(40) {
            info.push_str(&format!("  {:>5}  {}\n", t, n));
        }
        Decoded { c2s, s2c, info }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn cuint(buf: &[u8], p: usize) -> Option<(u32, usize)> {
    let b = *buf.get(p)?;
    if b < 0x80 {
        Some((b as u32, p + 1))
    } else if b < 0xC0 {
        let hi = ((b & 0x3f) as u32) << 8;
        Some((hi | (*buf.get(p + 1)? as u32), p + 2))
    } else if b < 0xE0 {
        Some((
            u32::from_be_bytes([
                b & 0x1f,
                *buf.get(p + 1)?,
                *buf.get(p + 2)?,
                *buf.get(p + 3)?,
            ]),
            p + 4,
        ))
    } else {
        Some((
            u32::from_be_bytes([
                *buf.get(p + 1)?,
                *buf.get(p + 2)?,
                *buf.get(p + 3)?,
                *buf.get(p + 4)?,
            ]),
            p + 5,
        ))
    }
}

pub fn packets(buf: &[u8]) -> Vec<(u32, &[u8])> {
    let mut p = 0usize;
    let mut out = Vec::new();
    while p < buf.len() {
        let (t, q) = match cuint(buf, p) {
            Some(v) => v,
            None => break,
        };
        let (s, q) = match cuint(buf, q) {
            Some(v) => v,
            None => break,
        };
        if q + s as usize > buf.len() {
            break;
        }
        out.push((t, &buf[q..q + s as usize]));
        p = q + s as usize;
    }
    out
}
