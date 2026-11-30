//! RC4 и потоковый MPPC-8K (RFC 2118), как в протоколе PW.
use std::fmt;

pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        assert!(!key.is_empty(), "пустой ключ RC4");
        let mut s = [0u8; 256];
        for (n, v) in s.iter_mut().enumerate() {
            *v = n as u8;
        }
        let mut j: u8 = 0;
        for i in 0..256usize {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    /// Шифрует/расшифровывает на месте (RC4 симметричен), состояние сохраняется между вызовами.
    pub fn crypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            self.i = self.i.wrapping_add(1);
            let si = self.s[self.i as usize];
            self.j = self.j.wrapping_add(si);
            let sj = self.s[self.j as usize];
            self.s[self.i as usize] = sj;
            self.s[self.j as usize] = si;
            *b ^= self.s[si.wrapping_add(sj) as usize];
        }
    }

    pub fn crypt_vec(&mut self, data: &[u8]) -> Vec<u8> {
        let mut v = data.to_vec();
        self.crypt(&mut v);
        v
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MppcError {
    BadLength,
    BadOffset(usize, usize),
}

impl fmt::Display for MppcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MppcError::BadLength => write!(f, "неверная длина копирования"),
            MppcError::BadOffset(o, h) => write!(f, "смещение {} больше истории {}", o, h),
        }
    }
}

impl std::error::Error for MppcError {}

/// Достать n бит (n <= 24) начиная с битовой позиции p; None - данных не хватает.
fn get(buf: &[u8], nbits: usize, p: usize, n: usize) -> Option<u32> {
    if p + n > nbits {
        return None;
    }
    let b0 = p >> 3;
    let b1 = (p + n + 7) >> 3;
    let mut v: u64 = 0;
    for &b in &buf[b0..b1] {
        v = (v << 8) | b as u64;
    }
    let shift = (b1 << 3) - p - n;
    Some(((v >> shift) & ((1u64 << n) - 1)) as u32)
}

macro_rules! need {
    ($e:expr) => {
        match $e {
            Some(v) => v,
            None => return Ok(None),
        }
    };
}

/// Разобрать один токен. Ok(Some(новая_позиция)), Ok(None) - данных не хватает (токен не тронут).
fn token(
    buf: &[u8],
    nbits: usize,
    start: usize,
    hist: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<Option<usize>, MppcError> {
    let mut pos = start;
    let b1 = need!(get(buf, nbits, pos, 1));
    if b1 == 0 {
        // 0xxxxxxx
        let v = need!(get(buf, nbits, pos + 1, 7));
        let c = v as u8;
        out.push(c);
        hist.push(c);
        return Ok(Some(pos + 8));
    }
    let two = need!(get(buf, nbits, pos, 2));
    if two == 2 {
        // 10xxxxxxx
        let v = need!(get(buf, nbits, pos + 2, 7));
        let c = 0x80u8 | (v as u8);
        out.push(c);
        hist.push(c);
        return Ok(Some(pos + 9));
    }
    let pre = need!(get(buf, nbits, pos, 4));
    let off: usize;
    if pre == 0xF {
        // 1111 + 6 бит
        let v = need!(get(buf, nbits, pos + 4, 6));
        let o = v as usize;
        pos += 10;
        if o == 0 {
            // маркер конца блока: выравнивание по байту
            return Ok(Some((pos + 7) & !7usize));
        }
        off = o;
    } else if pre == 0xE {
        // 1110 + 8 бит
        let v = need!(get(buf, nbits, pos + 4, 8));
        off = 64 + v as usize;
        pos += 12;
    } else {
        // 110 + 13 бит
        let v = need!(get(buf, nbits, pos + 3, 13));
        off = 320 + v as usize;
        pos += 16;
    }
    let l0 = need!(get(buf, nbits, pos, 1));
    let ln: usize;
    if l0 == 0 {
        pos += 1;
        ln = 3;
    } else {
        let mut k = 0usize;
        loop {
            let bit = need!(get(buf, nbits, pos + k, 1));
            if bit == 1 {
                k += 1;
                if k > 12 {
                    return Err(MppcError::BadLength);
                }
            } else {
                break;
            }
        }
        let v = need!(get(buf, nbits, pos + k + 1, k + 1));
        ln = (1usize << (k + 1)) + v as usize;
        pos += 2 * k + 2;
    }
    if off > hist.len() {
        return Err(MppcError::BadOffset(off, hist.len()));
    }
    for _ in 0..ln {
        let c = hist[hist.len() - off];
        out.push(c);
        hist.push(c);
    }
    Ok(Some(pos))
}

/// Потоковый декодер: данные можно подавать кусками любого размера.
/// Маркер конца блока (1111 000000) выравнивает поток по байту; история сохраняется.
pub struct MppcDecoder {
    buf: Vec<u8>,
    pos: usize, // битовая позиция внутри buf
    hist: Vec<u8>,
}

impl MppcDecoder {
    pub fn new() -> Self {
        MppcDecoder {
            buf: Vec::new(),
            pos: 0,
            hist: Vec::new(),
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, MppcError> {
        self.buf.extend_from_slice(data);
        let nbits = self.buf.len() * 8;
        let mut pos = self.pos;
        let mut out: Vec<u8> = Vec::new();
        while pos < nbits {
            match token(&self.buf, nbits, pos, &mut self.hist, &mut out)? {
                Some(p) => pos = p,
                None => break,
            }
        }
        let whole = pos >> 3;
        self.buf.drain(..whole);
        self.pos = pos & 7;
        if self.hist.len() > 32768 {
            let cut = self.hist.len() - 16384;
            self.hist.drain(..cut);
        }
        Ok(out)
    }
}

impl Default for MppcDecoder {
    fn default() -> Self {
        Self::new()
    }
}
