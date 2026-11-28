//! Кадрирование пакетов PW: cuint opcode, cuint length, тело.

pub const MAX_PACKET: u32 = 1 << 24;

/// cuint: <0x80 - 1 байт; 0x80..0xBF - 2 байта; 0xC0..0xDF - 4 байта; иначе 5 байт.
/// -> (значение, новый индекс) или None, если данных не хватает.
pub fn read_cuint(buf: &[u8], i: usize) -> Option<(u32, usize)> {
    let n = buf.len();
    if i >= n {
        return None;
    }
    let x = buf[i];
    if x < 0x80 {
        return Some((x as u32, i + 1));
    }
    if x < 0xC0 {
        if i + 2 > n {
            return None;
        }
        return Some(((((x & 0x3F) as u32) << 8) | buf[i + 1] as u32, i + 2));
    }
    if x < 0xE0 {
        if i + 4 > n {
            return None;
        }
        let v = (((x & 0x1F) as u32) << 24)
            | ((buf[i + 1] as u32) << 16)
            | ((buf[i + 2] as u32) << 8)
            | buf[i + 3] as u32;
        return Some((v, i + 4));
    }
    if i + 5 > n {
        return None;
    }
    Some((
        u32::from_be_bytes([buf[i + 1], buf[i + 2], buf[i + 3], buf[i + 4]]),
        i + 5,
    ))
}

pub fn write_cuint(v: u32, out: &mut Vec<u8>) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.push(0x80 | (v >> 8) as u8);
        out.push((v & 0xFF) as u8);
    } else if v < 0x2000_0000 {
        out.extend_from_slice(&(v | 0xC000_0000).to_be_bytes());
    } else {
        out.push(0xE0);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Frame {
    /// не хватает данных
    Need,
    /// заведомо неверная длина
    Bad,
    /// (opcode, начало тела, конец тела)
    Ok(u32, usize, usize),
}

pub fn next_frame(buf: &[u8], i: usize) -> Frame {
    let (op, j) = match read_cuint(buf, i) {
        Some(v) => v,
        None => return Frame::Need,
    };
    let (ln, j) = match read_cuint(buf, j) {
        Some(v) => v,
        None => return Frame::Need,
    };
    if ln > MAX_PACKET {
        return Frame::Bad;
    }
    let end = j + ln as usize;
    if end > buf.len() {
        return Frame::Need;
    }
    Frame::Ok(op, j, end)
}

/// Суммарная длина первых k открытых пакетов или None, если данных мало/кадры неверны.
pub fn plain_prefix_len(buf: &[u8], k: usize) -> Option<usize> {
    let mut i = 0usize;
    for _ in 0..k {
        match next_frame(buf, i) {
            Frame::Ok(_, _, e) => i = e,
            _ => return None,
        }
    }
    Some(i)
}

/// Сколько подряд целых пакетов разбирается в buf; признак, что цепочка закончилась
/// ровно на конце или оборвалась на неполном пакете, а не на мусоре; сколько байт
/// покрыто целыми пакетами.
pub fn chain_score(buf: &[u8]) -> (usize, bool, usize) {
    let mut i = 0usize;
    let mut n = 0usize;
    while i < buf.len() {
        match next_frame(buf, i) {
            Frame::Bad => return (n, false, i),
            Frame::Need => return (n, n > 0, i),
            Frame::Ok(_, _, e) => {
                n += 1;
                i = e;
            }
        }
    }
    (n, true, i)
}

/// Число пакетов, если buf похож на поток пакетов PW, иначе None.
/// Нужно >= 4 целых пакетов, и либо они покрывают >= половины данных, либо их >= 8.
pub fn looks_like_packets(buf: &[u8]) -> Option<usize> {
    let (n, ok, covered) = chain_score(buf);
    if ok && n >= 4 && (covered * 2 >= buf.len() || n >= 8) {
        Some(n)
    } else {
        None
    }
}
