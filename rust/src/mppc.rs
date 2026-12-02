// MPPC/MPPCS — тот же потоковый алгоритм, что в gnet_stage4.py.
// Словарь = весь уже распакованный поток; на границе блока он НЕ сбрасывается.

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    nbits: usize,
}

impl<'a> Bits<'a> {
    fn rd(&mut self, n: usize) -> Option<u32> {
        if self.pos + n > self.nbits {
            return None;
        }
        let mut v = 0u32;
        for _ in 0..n {
            v = (v << 1) | (((self.d[self.pos >> 3] >> (7 - (self.pos & 7))) & 1) as u32);
            self.pos += 1;
        }
        Some(v)
    }
}

enum TokErr {
    End,
    Eob,
    BadOff,
}

fn tokens(data: &[u8], pos: usize, hist: &mut Vec<u8>, nbits: usize) -> (usize, TokErr) {
    let mut br = Bits {
        d: data,
        pos,
        nbits,
    };
    macro_rules! rd {
        ($n:expr) => {
            match br.rd($n) {
                Some(v) => v,
                None => return (br.pos, TokErr::End),
            }
        };
    }
    loop {
        let ts = br.pos;
        if br.pos + 8 > nbits {
            return (br.pos, TokErr::End);
        }
        if rd!(1) == 0 {
            hist.push(rd!(7) as u8);
            continue;
        }
        if rd!(1) == 0 {
            hist.push(0x80 | rd!(7) as u8);
            continue;
        }
        let off = if rd!(1) == 1 {
            if rd!(1) == 1 {
                rd!(6)
            } else {
                rd!(8) + 64
            }
        } else {
            rd!(13) + 320
        };
        if off == 0 {
            return (br.pos, TokErr::Eob);
        }
        if off as usize > hist.len() || off > 8511 {
            return (ts, TokErr::BadOff);
        }
        let len = if rd!(1) == 0 {
            3u32
        } else {
            let mut k = 1u32;
            while rd!(1) == 1 {
                k += 1;
                if k > 20 {
                    return (ts, TokErr::BadOff);
                }
            }
            (1u32 << (k + 1)) + rd!(k as usize + 1)
        };
        for _ in 0..len {
            let l = hist.len();
            let b = hist[l - off as usize];
            hist.push(b);
        }
    }
}

pub fn decode_chunk(data: &[u8], out: &mut Vec<u8>) -> (usize, usize) {
    decode_chunk_inner(data, out, false)
}

/// То же, но с восстановлением после сбоя.
///
/// Обычный `decode_chunk` при первой же испорченной ссылке прекращает
/// разбор — это правильно для потока, начатого с рукопожатия. Но если запись
/// началась с середины соединения, словарь MPPC пустой, первые же ссылки
/// не находят адресата, и весь поток теряется.
///
/// В режиме восстановления такой блок пропускается, разбор продолжается со
/// следующего байта, а число пропущенных блоков возвращается вторым числом.
/// Пропущенное видно в отчёте, а не прячется.
pub fn decode_chunk_resync(data: &[u8], out: &mut Vec<u8>) -> (usize, usize) {
    decode_chunk_inner(data, out, true)
}

fn decode_chunk_inner(data: &[u8], out: &mut Vec<u8>, resync: bool) -> (usize, usize) {
    let nbits = data.len() * 8;
    let mut pos = 0usize;
    let mut blocks = 0usize;
    let mut bad = 0usize;
    while pos + 8 <= nbits {
        // Словарь MPPC — весь уже распакованный поток, поэтому декодируем
        // прямо в `out`, а не в копию. Раньше здесь клонировался весь выход
        // на каждый блок: на больших записях это давало квадратичное время.
        let (p, err) = tokens(data, pos, out, nbits);
        match err {
            TokErr::Eob => {
                blocks += 1;
                pos = (p + 7) / 8 * 8;
            }
            TokErr::End => break,
            TokErr::BadOff => {
                bad += 1;
                if !resync {
                    break;
                }
                // Пропускаем испорченный блок и ищем следующий: граница
                // целого байта после начала сбойного блока.
                let next = (p / 8 + 1) * 8;
                if next <= pos {
                    break;
                }
                pos = next;
            }
        }
    }
    (blocks, bad)
}
