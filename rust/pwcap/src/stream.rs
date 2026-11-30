//! Сборка TCP-потока одного направления (перестановки, повторы, переполнение seq).
use std::collections::HashMap;

const HALF: u32 = 1 << 31;

pub struct Reassembler {
    pub next: Option<u32>,
    pending: HashMap<u32, Vec<u8>>,
    pending_bytes: usize,
    max_pending: usize,
    pub lost: u64,
    pub isn: Option<u32>,
    pub first_seq: Option<u32>,
}

impl Reassembler {
    pub fn new() -> Self {
        Reassembler {
            next: None,
            pending: HashMap::new(),
            pending_bytes: 0,
            max_pending: 4 * 1024 * 1024,
            lost: 0,
            isn: None,
            first_seq: None,
        }
    }

    /// Это повтор/запоздавший SYN уже идущего соединения (а не новое с тем же портом)?
    pub fn same_connection_syn(&self, syn_seq: u32) -> bool {
        if let Some(isn) = self.isn {
            return isn == syn_seq;
        }
        match self.first_seq {
            Some(f) => syn_seq.wrapping_add(1) == f,
            None => false,
        }
    }

    /// Возвращает (новые подряд идущие байты, сколько байт потеряно перед ними).
    pub fn add(&mut self, seq: u32, payload: &[u8], syn: bool) -> (Vec<u8>, u32) {
        if syn {
            self.isn = Some(seq);
            if self.next.is_none() {
                self.next = Some(seq.wrapping_add(1));
            }
        }
        if payload.is_empty() {
            return (Vec::new(), 0);
        }
        if self.next.is_none() {
            self.next = Some(seq);
        }
        if self.first_seq.is_none() {
            self.first_seq = Some(seq);
        }
        let next = self.next.unwrap();
        let d0 = seq.wrapping_sub(next);
        let (data, d): (&[u8], u32) = if d0 >= HALF {
            // начало раньше ожидаемого: повтор или перекрытие
            let overlap = next.wrapping_sub(seq) as usize;
            if overlap >= payload.len() {
                return (Vec::new(), 0);
            }
            (&payload[overlap..], 0)
        } else {
            (payload, d0)
        };
        if d > 0 {
            let old_len = self.pending.get(&seq).map(|v| v.len()).unwrap_or(0);
            if old_len < data.len() {
                self.pending_bytes += data.len() - old_len;
                self.pending.insert(seq, data.to_vec());
            }
            if self.pending_bytes > self.max_pending {
                return self.skip_gap();
            }
            return (Vec::new(), 0);
        }
        let mut out = data.to_vec();
        self.next = Some(next.wrapping_add(data.len() as u32));
        self.drain(&mut out);
        (out, 0)
    }

    fn drain(&mut self, out: &mut Vec<u8>) {
        loop {
            let next = match self.next {
                Some(n) => n,
                None => return,
            };
            let mut found: Option<u32> = None;
            for (&s, _) in self.pending.iter() {
                let d = s.wrapping_sub(next);
                if d == 0 || d >= HALF {
                    found = Some(s);
                    break;
                }
            }
            let s = match found {
                Some(s) => s,
                None => return,
            };
            let p = self.pending.remove(&s).unwrap();
            self.pending_bytes -= p.len();
            if s.wrapping_sub(next) == 0 {
                out.extend_from_slice(&p);
                self.next = Some(next.wrapping_add(p.len() as u32));
            } else {
                let ov = next.wrapping_sub(s) as usize;
                if ov < p.len() {
                    out.extend_from_slice(&p[ov..]);
                    self.next = Some(next.wrapping_add((p.len() - ov) as u32));
                }
            }
        }
    }

    /// Пропущенный сегмент не пришёл: прыгаем к ближайшему. Для шифров с состоянием
    /// (RC4/MPPC) поток после этого уже не расшифровать.
    fn skip_gap(&mut self) -> (Vec<u8>, u32) {
        let next = self.next.unwrap();
        let s = *self
            .pending
            .keys()
            .min_by_key(|&&k| k.wrapping_sub(next))
            .unwrap();
        let lost = s.wrapping_sub(next);
        self.lost += lost as u64;
        self.next = Some(s);
        let mut out = Vec::new();
        self.drain(&mut out);
        (out, lost)
    }
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}
