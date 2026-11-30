//! Разбор IPv4/TCP.
use crate::pcapio::{LINKTYPE_ETHERNET, LINKTYPE_RAW};

pub const FIN: u8 = 0x01;
pub const SYN: u8 = 0x02;
pub const RST: u8 = 0x04;
pub const ACK: u8 = 0x10;

#[derive(Clone, Debug)]
pub struct Segment {
    pub ts: f64,
    pub src: [u8; 4],
    pub sport: u16,
    pub dst: [u8; 4],
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

/// Идентификатор соединения: сервер + клиент.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ConnKey {
    pub server_ip: [u8; 4],
    pub server_port: u16,
    pub client_ip: [u8; 4],
    pub client_port: u16,
}

pub fn ip_str(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

pub fn conn_str(c: &ConnKey) -> String {
    format!(
        "{}:{} <- {}:{}",
        ip_str(c.server_ip),
        c.server_port,
        ip_str(c.client_ip),
        c.client_port
    )
}

/// -> Segment или None (не IPv4/TCP, фрагмент, мусор).
pub fn parse_frame(data: &[u8], linktype: u32, ts: f64) -> Option<Segment> {
    let ip: &[u8] = if linktype == LINKTYPE_ETHERNET {
        if data.len() < 14 {
            return None;
        }
        let mut et = u16::from_be_bytes([data[12], data[13]]);
        let mut off = 14usize;
        if et == 0x8100 && data.len() >= 18 {
            et = u16::from_be_bytes([data[16], data[17]]);
            off = 18;
        }
        if et != 0x0800 {
            return None;
        }
        &data[off..]
    } else if linktype == LINKTYPE_RAW {
        data
    } else {
        return None;
    };
    if ip.len() < 20 || (ip[0] >> 4) != 4 || ip[9] != 6 {
        return None;
    }
    let ihl = ((ip[0] & 15) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 20 {
        return None;
    }
    let tot = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x1FFF != 0 {
        return None; // не первый фрагмент
    }
    // tot == 0 бывает при TCP segmentation offload: берём фактическую длину
    let end = if tot > 0 && tot <= ip.len() {
        tot
    } else {
        ip.len()
    };
    let sport = u16::from_be_bytes([ip[ihl], ip[ihl + 1]]);
    let dport = u16::from_be_bytes([ip[ihl + 2], ip[ihl + 3]]);
    let seq = u32::from_be_bytes([ip[ihl + 4], ip[ihl + 5], ip[ihl + 6], ip[ihl + 7]]);
    let ack = u32::from_be_bytes([ip[ihl + 8], ip[ihl + 9], ip[ihl + 10], ip[ihl + 11]]);
    let thl = ((ip[ihl + 12] >> 4) as usize) * 4;
    if thl < 20 || ihl + thl > end {
        return None;
    }
    let flags = ip[ihl + 13];
    Some(Segment {
        ts,
        src: [ip[12], ip[13], ip[14], ip[15]],
        sport,
        dst: [ip[16], ip[17], ip[18], ip[19]],
        dport,
        seq,
        ack,
        flags,
        payload: ip[ihl + thl..end].to_vec(),
    })
}
