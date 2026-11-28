//! Движок: TCP-сегменты -> потоки -> RC4/MPPC -> пакеты PW.
use std::collections::{HashMap, HashSet};

use crate::crypto::{MppcDecoder, Rc4};
use crate::keys::{KeyEntry, KeyStore};
use crate::net::{conn_str, ConnKey, Segment, ACK, FIN, RST, SYN};
use crate::protocol::{looks_like_packets, next_frame, plain_prefix_len, Frame};
use crate::sinks::Sink;
use crate::stream::Reassembler;

const MAX_RAW_WAIT: usize = 64 * 1024 * 1024; // сколько держать сырых байт, пока нет ключей
const PROBE_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dir {
    C2S,
    S2C,
}

impl Dir {
    pub fn as_str(self) -> &'static str {
        match self {
            Dir::C2S => "c2s",
            Dir::S2C => "s2c",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Wait,
    Run,
    Broken,
    Undetected,
    Desync,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Wait => "wait",
            State::Run => "run",
            State::Broken => "broken",
            State::Undetected => "undetected",
            State::Desync => "desync",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub conn: ConnKey,
    pub direction: Dir,
    pub index: u64,
    pub ts: f64,
    pub opcode: u32,
    pub payload: Vec<u8>,
    pub plain: bool,
}

/// Итоги по закрытому соединению.
#[derive(Clone, Debug)]
pub struct Stats {
    pub conn: ConnKey,
    pub c2s_raw: u64,
    pub s2c_raw: u64,
    pub c2s_dec: u64,
    pub s2c_dec: u64,
    pub c2s_state: State,
    pub s2c_state: State,
    pub c2s_packets: u64,
    pub s2c_packets: u64,
    pub opcodes: Vec<((Dir, u32), u64)>,
    pub keys: bool,
}

/// Результаты работы направления; движок раздаёт их приёмникам после каждого сегмента.
pub enum Out {
    Event(ConnKey, String),
    Stream(ConnKey, &'static str, Vec<u8>),
    Packet(Packet),
}

pub struct Direction {
    pub name: Dir,
    pub reasm: Reassembler,
    pub raw: Vec<u8>,
    pub state: State,
    rc4: Option<Rc4>,
    mppc: Option<MppcDecoder>,
    pbuf: Vec<u8>,
    plain_override: Option<usize>,
    index: u64,
    pub bytes_raw: u64,
    pub bytes_dec: u64,
}

impl Direction {
    fn new(name: Dir, plain_override: Option<usize>) -> Self {
        Direction {
            name,
            reasm: Reassembler::new(),
            raw: Vec::new(),
            state: State::Wait,
            rc4: None,
            mppc: if name == Dir::S2C {
                Some(MppcDecoder::new())
            } else {
                None
            },
            pbuf: Vec::new(),
            plain_override,
            index: 0,
            bytes_raw: 0,
            bytes_dec: 0,
        }
    }

    fn stream_name(&self) -> &'static str {
        match self.name {
            Dir::C2S => "c2s",
            Dir::S2C => "s2c",
        }
    }

    fn plain_name(&self) -> &'static str {
        match self.name {
            Dir::C2S => "c2s_plain",
            Dir::S2C => "s2c_plain",
        }
    }

    fn on_segment(
        &mut self,
        seg: &Segment,
        keys: Option<&KeyEntry>,
        conn: ConnKey,
        out: &mut Vec<Out>,
    ) {
        let (data, lost) = self.reasm.add(seg.seq, &seg.payload, seg.flags & SYN != 0);
        if lost > 0 {
            self.state = State::Broken;
            out.push(Out::Event(
                conn,
                format!(
                    "{}: потеряно {} байт в потоке - RC4/MPPC дальше не расшифровать",
                    self.name.as_str(),
                    lost
                ),
            ));
        }
        if data.is_empty() {
            return;
        }
        self.bytes_raw += data.len() as u64;
        match self.state {
            State::Run => self.run(&data, seg.ts, conn, out),
            State::Wait | State::Undetected => {
                self.raw.extend_from_slice(&data);
                self.try_start(keys, seg.ts, conn, out);
            }
            _ => {}
        }
    }

    /// Если уже есть данные, а ключи только что появились.
    fn start_waiting(&mut self, keys: &KeyEntry, ts: f64, conn: ConnKey, out: &mut Vec<Out>) {
        if (self.state == State::Wait || self.state == State::Undetected) && !self.raw.is_empty() {
            self.state = State::Wait;
            self.try_start(Some(keys), ts, conn, out);
        }
    }

    /// Определить, сколько открытых пакетов в начале потока, и запустить расшифровку.
    fn try_start(&mut self, keys: Option<&KeyEntry>, ts: f64, conn: ConnKey, out: &mut Vec<Out>) {
        let keys = match keys {
            Some(k) => k,
            None => {
                if self.raw.len() > MAX_RAW_WAIT {
                    self.raw = Vec::new();
                }
                return;
            }
        };
        let key: &[u8] = if self.name == Dir::C2S {
            &keys.kc
        } else {
            &keys.ks
        };
        let cands: Vec<usize> = if let Some(k) = self.plain_override {
            vec![k]
        } else if self.name == Dir::C2S {
            vec![1, 0, 2, 3]
        } else {
            vec![2, 1, 0, 3]
        };
        let mut best: Option<(usize, usize, usize)> = None; // (оценка, k, длина открытой части)
        for &k in &cands {
            let l = if k == 0 {
                Some(0)
            } else {
                plain_prefix_len(&self.raw, k)
            };
            let l = match l {
                Some(l) => l,
                None => continue,
            };
            if self.plain_override.is_some() {
                best = Some((0, k, l));
                break;
            }
            let end = (l + PROBE_BYTES).min(self.raw.len());
            let sample = &self.raw[l..end];
            if sample.len() < 16 {
                continue;
            }
            let mut dec = Rc4::new(key).crypt_vec(sample);
            if self.name == Dir::S2C {
                match MppcDecoder::new().feed(&dec) {
                    Ok(v) => dec = v,
                    Err(_) => continue,
                }
            }
            if let Some(n) = looks_like_packets(&dec) {
                if best.map_or(true, |b| n > b.0) {
                    best = Some((n, k, l));
                }
            }
        }
        let (_, k, l) = match best {
            Some(b) => b,
            None => {
                if self.raw.len() >= 8192 && self.state == State::Wait {
                    self.state = State::Undetected;
                    out.push(Out::Event(
                        conn,
                        format!(
                            "{}: не удалось определить схему рукопожатия (ключи не подходят или поток начался до начала захвата)",
                            self.name.as_str()
                        ),
                    ));
                }
                return;
            }
        };
        self.state = State::Run;
        out.push(Out::Event(
            conn,
            format!(
                "{}: открытых пакетов в начале: {} ({} Б), дальше RC4{}",
                self.name.as_str(),
                k,
                l,
                if self.name == Dir::S2C { " + MPPC" } else { "" }
            ),
        ));
        let plain: Vec<u8> = self.raw[..l].to_vec();
        out.push(Out::Stream(conn, self.plain_name(), plain.clone()));
        let mut i = 0usize;
        while i < plain.len() {
            match next_frame(&plain, i) {
                Frame::Ok(op, a, b) => {
                    self.emit(op, plain[a..b].to_vec(), ts, true, conn, out);
                    i = b;
                }
                _ => break,
            }
        }
        self.rc4 = Some(Rc4::new(key));
        let rest: Vec<u8> = self.raw[l..].to_vec();
        self.raw = Vec::new();
        if !rest.is_empty() {
            self.run(&rest, ts, conn, out);
        }
    }

    /// Расшифровка (и распаковка) очередной порции потока и разбор на пакеты.
    fn run(&mut self, data: &[u8], ts: f64, conn: ConnKey, out: &mut Vec<Out>) {
        let mut dec = data.to_vec();
        if let Some(rc4) = self.rc4.as_mut() {
            rc4.crypt(&mut dec);
        }
        if let Some(m) = self.mppc.as_mut() {
            match m.feed(&dec) {
                Ok(v) => dec = v,
                Err(e) => {
                    self.state = State::Broken;
                    out.push(Out::Event(
                        conn,
                        format!("s2c: ошибка MPPC ({}) - дальше расшифровать нельзя", e),
                    ));
                    return;
                }
            }
        }
        if dec.is_empty() {
            return;
        }
        self.bytes_dec += dec.len() as u64;
        out.push(Out::Stream(conn, self.stream_name(), dec.clone()));
        if self.state == State::Desync {
            return;
        }
        self.pbuf.extend_from_slice(&dec);
        let mut i = 0usize;
        loop {
            match next_frame(&self.pbuf, i) {
                Frame::Need => break,
                Frame::Bad => {
                    self.state = State::Desync;
                    out.push(Out::Event(
                        conn,
                        format!(
                            "{}: нарушена разметка пакетов; сырые данные продолжают сохраняться",
                            self.name.as_str()
                        ),
                    ));
                    break;
                }
                Frame::Ok(op, a, b) => {
                    let payload = self.pbuf[a..b].to_vec();
                    self.emit(op, payload, ts, false, conn, out);
                    i = b;
                }
            }
        }
        self.pbuf.drain(..i);
    }

    fn emit(
        &mut self,
        opcode: u32,
        payload: Vec<u8>,
        ts: f64,
        plain: bool,
        conn: ConnKey,
        out: &mut Vec<Out>,
    ) {
        self.index += 1;
        out.push(Out::Packet(Packet {
            conn,
            direction: self.name,
            index: self.index,
            ts,
            opcode,
            payload,
            plain,
        }));
    }
}

pub struct Session {
    pub conn: ConnKey,
    pub keys: Option<KeyEntry>,
    pub c2s: Direction,
    pub s2c: Direction,
    fin: [Option<u32>; 2],
    opcodes: HashMap<(Dir, u32), u64>,
    t_first: f64,
}

impl Session {
    fn new(conn: ConnKey, t_first: f64, ov: [Option<usize>; 2]) -> Self {
        Session {
            conn,
            keys: None,
            c2s: Direction::new(Dir::C2S, ov[0]),
            s2c: Direction::new(Dir::S2C, ov[1]),
            fin: [None, None],
            opcodes: HashMap::new(),
            t_first,
        }
    }

    fn dir_mut(&mut self, d: Dir) -> &mut Direction {
        match d {
            Dir::C2S => &mut self.c2s,
            Dir::S2C => &mut self.s2c,
        }
    }

    fn try_find_keys(&mut self, ks: &mut Option<KeyStore>, out: &mut Vec<Out>) -> bool {
        let store = match ks.as_mut() {
            Some(s) => s,
            None => return self.keys.is_some(),
        };
        let changed = store.refresh(false);
        // Ключ мог не подойти (например, взят с того же сервера, но другой
        // сессии). Если keys.txt обновился — пробуем ещё раз.
        let retry = self.c2s.state == State::Undetected || self.s2c.state == State::Undetected;
        if self.keys.is_some() && (!changed || !retry) {
            return true;
        }
        let found = store.lookup(&self.conn);
        if let Some(e) = found {
            let conn = self.conn;
            let ts = self.t_first;
            out.push(Out::Event(conn, "ключи найдены".to_string()));
            // ключи могли появиться позже данных: запустить ждущие направления
            self.c2s.start_waiting(&e, ts, conn, out);
            self.s2c.start_waiting(&e, ts, conn, out);
            self.keys = Some(e);
            return true;
        }
        false
    }

    fn feed(&mut self, d: Dir, seg: &Segment, ks: &mut Option<KeyStore>, out: &mut Vec<Out>) {
        let state = match d {
            Dir::C2S => self.c2s.state,
            Dir::S2C => self.s2c.state,
        };
        let need_keys = state == State::Wait || state == State::Undetected;
        if need_keys {
            self.try_find_keys(ks, out);
        }
        let keys = if need_keys { self.keys.clone() } else { None };
        let conn = self.conn;
        self.dir_mut(d).on_segment(seg, keys.as_ref(), conn, out);
    }
}

pub struct Engine {
    keystore: Option<KeyStore>,
    sinks: Vec<Box<dyn Sink>>,
    server_port: u16,
    plain_override: [Option<usize>; 2],
    log: Option<Box<dyn Fn(&str)>>,
    sessions: HashMap<ConnKey, Session>,
    closed: HashSet<ConnKey>,
    pub finished: Vec<Stats>,
    pub segments: u64,
}

impl Engine {
    pub fn new(keystore: Option<KeyStore>, server_port: u16) -> Self {
        Engine {
            keystore,
            sinks: Vec::new(),
            server_port,
            plain_override: [None, None],
            log: None,
            sessions: HashMap::new(),
            closed: HashSet::new(),
            finished: Vec::new(),
            segments: 0,
        }
    }

    pub fn add_sink(&mut self, sink: Box<dyn Sink>) {
        self.sinks.push(sink);
    }

    pub fn set_log(&mut self, f: Box<dyn Fn(&str)>) {
        self.log = Some(f);
    }

    /// Вручную задать число открытых пакетов в начале потоков (None - определять автоматически).
    pub fn set_plain_override(&mut self, c2s: Option<usize>, s2c: Option<usize>) {
        self.plain_override = [c2s, s2c];
    }

    /// Доступ к хранилищу ключей (например, чтобы добавить ключ программно).
    pub fn keystore_mut(&mut self) -> Option<&mut KeyStore> {
        self.keystore.as_mut()
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn feed_segment(&mut self, seg: &Segment) {
        let (d, conn) = if seg.dport == self.server_port {
            (
                Dir::C2S,
                ConnKey {
                    server_ip: seg.dst,
                    server_port: seg.dport,
                    client_ip: seg.src,
                    client_port: seg.sport,
                },
            )
        } else if seg.sport == self.server_port {
            (
                Dir::S2C,
                ConnKey {
                    server_ip: seg.src,
                    server_port: seg.sport,
                    client_ip: seg.dst,
                    client_port: seg.dport,
                },
            )
        } else {
            return;
        };
        self.segments += 1;
        let new_conn = d == Dir::C2S && seg.flags & SYN != 0 && seg.flags & ACK == 0;
        let mut close_old = false;
        if let Some(s) = self.sessions.get(&conn) {
            if new_conn && s.c2s.bytes_raw > 0 && !s.c2s.reasm.same_connection_syn(seg.seq) {
                close_old = true; // тот же порт клиента, новое соединение
            }
        }
        if close_old {
            self.close_conn(&conn);
        }
        if !self.sessions.contains_key(&conn) {
            if self.closed.contains(&conn) && !new_conn {
                return; // хвостовые ACK/FIN уже закрытого соединения
            }
            if seg.payload.is_empty() && seg.flags & SYN == 0 {
                return;
            }
            self.closed.remove(&conn);
            self.sessions
                .insert(conn, Session::new(conn, seg.ts, self.plain_override));
            for s in self.sinks.iter_mut() {
                s.on_open(&conn);
            }
        }
        let mut out: Vec<Out> = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&conn) {
            sess.feed(d, seg, &mut self.keystore, &mut out);
        }
        self.flush(out);
        if seg.flags & RST != 0 {
            self.close_conn(&conn);
            return;
        }
        if seg.flags & FIN != 0 {
            if let Some(s) = self.sessions.get_mut(&conn) {
                let idx = if d == Dir::C2S { 0 } else { 1 };
                s.fin[idx] = Some(seg.seq.wrapping_add(seg.payload.len() as u32));
            }
        }
        // закрываем, когда обе стороны прислали FIN и все данные до него собраны
        let should_close = match self.sessions.get(&conn) {
            Some(s) => match (s.fin[0], s.fin[1]) {
                (Some(a), Some(b)) => s.c2s.reasm.next == Some(a) && s.s2c.reasm.next == Some(b),
                _ => false,
            },
            None => false,
        };
        if should_close {
            self.close_conn(&conn);
        }
    }

    /// Вызывать периодически (раз в секунду): подхватить ключи, появившиеся в keys.txt позже.
    pub fn poll(&mut self) {
        let conns: Vec<ConnKey> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.keys.is_none() && (!s.c2s.raw.is_empty() || !s.s2c.raw.is_empty()))
            .map(|(c, _)| *c)
            .collect();
        for c in conns {
            let mut out: Vec<Out> = Vec::new();
            if let Some(s) = self.sessions.get_mut(&c) {
                s.try_find_keys(&mut self.keystore, &mut out);
            }
            self.flush(out);
        }
    }

    pub fn close(&mut self) {
        let conns: Vec<ConnKey> = self.sessions.keys().cloned().collect();
        for c in conns {
            self.close_conn(&c);
        }
        for s in self.sinks.iter_mut() {
            s.finish();
        }
    }

    fn close_conn(&mut self, conn: &ConnKey) {
        let sess = match self.sessions.remove(conn) {
            Some(s) => s,
            None => return,
        };
        let mut opcodes: Vec<((Dir, u32), u64)> =
            sess.opcodes.iter().map(|(k, v)| (*k, *v)).collect();
        opcodes.sort();
        let stats = Stats {
            conn: sess.conn,
            c2s_raw: sess.c2s.bytes_raw,
            s2c_raw: sess.s2c.bytes_raw,
            c2s_dec: sess.c2s.bytes_dec,
            s2c_dec: sess.s2c.bytes_dec,
            c2s_state: sess.c2s.state,
            s2c_state: sess.s2c.state,
            c2s_packets: sess.c2s.index,
            s2c_packets: sess.s2c.index,
            opcodes,
            keys: sess.keys.is_some(),
        };
        for s in self.sinks.iter_mut() {
            s.on_close(&sess.conn, &stats);
        }
        self.finished.push(stats);
        self.closed.insert(*conn);
    }

    fn flush(&mut self, out: Vec<Out>) {
        for o in out {
            match o {
                Out::Event(conn, text) => {
                    if let Some(l) = &self.log {
                        let msg = format!("[{}] {}", conn_str(&conn), text);
                        l(msg.as_str());
                    }
                    for s in self.sinks.iter_mut() {
                        s.on_event(&conn, &text);
                    }
                }
                Out::Stream(conn, name, data) => {
                    for s in self.sinks.iter_mut() {
                        s.on_stream(&conn, name, &data);
                    }
                }
                Out::Packet(p) => {
                    if let Some(s) = self.sessions.get_mut(&p.conn) {
                        *s.opcodes.entry((p.direction, p.opcode)).or_insert(0) += 1;
                    }
                    for s in self.sinks.iter_mut() {
                        s.on_packet(&p.conn, &p);
                    }
                }
            }
        }
    }
}
