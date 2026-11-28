// Минимальный разбор Ethernet/IPv4/TCP — только то, что нужно для GNET.

pub const GNET_PORT: u16 = 29000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub src: u32,
    pub sport: u16,
    pub dst: u32,
    pub dport: u16,
}

#[derive(Debug, Clone)]
pub struct TcpSeg {
    pub conn: ConnKey,
    pub to_server: bool,
    pub seq: u32,
    pub psh: bool,
    pub syn: bool,
    pub payload: Vec<u8>,
}

pub fn parse_frame(data: &[u8], linktype: i32) -> Option<TcpSeg> {
    // Смещение начала IP-заголовка в зависимости от типа кадра.
    let ip = match linktype {
        1 => 14,             // Ethernet
        0 => 4,              // NULL / loopback
        12 | 101 | 228 => 0, // raw IPv4 (228 = loopback на Windows)
        113 => 16,           // Linux cooked
        _ => return None,
    };
    if data.len() < ip + 20 || data[ip] >> 4 != 4 {
        return None;
    }
    let ihl = (data[ip] & 0x0f) as usize * 4;
    if ihl < 20 || data[ip + 9] != 6 || data.len() < ip + ihl + 20 {
        return None;
    }
    let tcp = ip + ihl;
    let sport = u16::from_be_bytes([data[tcp], data[tcp + 1]]);
    let dport = u16::from_be_bytes([data[tcp + 2], data[tcp + 3]]);
    let to_server = dport == GNET_PORT;
    if !to_server && sport != GNET_PORT {
        return None;
    }
    let seq = u32::from_be_bytes(data[tcp + 4..tcp + 8].try_into().ok()?);
    let doff = (data[tcp + 12] >> 4) as usize * 4;
    if doff < 20 {
        return None;
    }
    let total = u16::from_be_bytes([data[ip + 2], data[ip + 3]]) as usize;
    let end = if total >= ihl + doff && ip + total <= data.len() {
        ip + total
    } else {
        data.len()
    };
    let start = tcp + doff;
    if end < start {
        return None;
    }
    let a = (
        u32::from_be_bytes(data[ip + 12..ip + 16].try_into().ok()?),
        sport,
    );
    let b = (
        u32::from_be_bytes(data[ip + 16..ip + 20].try_into().ok()?),
        dport,
    );
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let conn = ConnKey {
        src: lo.0,
        sport: lo.1,
        dst: hi.0,
        dport: hi.1,
    };
    Some(TcpSeg {
        conn,
        to_server,
        seq,
        psh: data[tcp + 13] & 0x08 != 0,
        syn: data[tcp + 13] & 0x02 != 0,
        payload: data[start..end].to_vec(),
    })
}
