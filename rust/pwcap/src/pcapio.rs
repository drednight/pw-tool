//! Чтение и запись классических .pcap (Ethernet и Raw IP).
use std::fs::File;
use std::io::{self, BufReader, BufWriter, Read, Write};

pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101; // пакеты начинаются сразу с IP-заголовка (так даёт raw-сокет)

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

fn rd32(b: &[u8], big: bool) -> u32 {
    let a = [b[0], b[1], b[2], b[3]];
    if big {
        u32::from_be_bytes(a)
    } else {
        u32::from_le_bytes(a)
    }
}

pub struct PcapReader<R: Read> {
    r: R,
    big: bool,
    res: f64,
    pub linktype: u32,
}

impl PcapReader<BufReader<File>> {
    pub fn open(path: &str) -> io::Result<Self> {
        let f = File::open(path)?;
        PcapReader::new(BufReader::with_capacity(1 << 20, f))
    }
}

impl<R: Read> PcapReader<R> {
    pub fn new(mut r: R) -> io::Result<Self> {
        let mut h = [0u8; 24];
        r.read_exact(&mut h)
            .map_err(|_| bad("файл слишком короткий"))?;
        if h[..4] == [0x0a, 0x0d, 0x0d, 0x0a] {
            return Err(bad(
                "pcapng не поддерживается: сохраните как .pcap (Wireshark: Save As -> pcap)",
            ));
        }
        let (big, res) = match [h[0], h[1], h[2], h[3]] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, 1e-6),
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, 1e-6),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, 1e-9),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, 1e-9),
            _ => return Err(bad("это не pcap-файл")),
        };
        let linktype = rd32(&h[20..24], big);
        Ok(PcapReader {
            r,
            big,
            res,
            linktype,
        })
    }

    /// Следующий пакет: (время, байты) или None в конце файла.
    pub fn next_packet(&mut self) -> io::Result<Option<(f64, Vec<u8>)>> {
        let mut h = [0u8; 16];
        match self.r.read_exact(&mut h) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let sec = rd32(&h[0..4], self.big) as f64;
        let frac = rd32(&h[4..8], self.big) as f64;
        let incl = rd32(&h[8..12], self.big) as usize;
        if incl > (1 << 26) {
            return Err(bad("слишком большой пакет в pcap"));
        }
        let mut data = vec![0u8; incl];
        match self.r.read_exact(&mut data) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        Ok(Some((sec + frac * self.res, data)))
    }
}

pub struct PcapWriter<W: Write> {
    w: W,
}

impl PcapWriter<BufWriter<File>> {
    pub fn create(path: &str, linktype: u32) -> io::Result<Self> {
        let f = File::create(path)?;
        PcapWriter::new(BufWriter::new(f), linktype)
    }
}

impl<W: Write> PcapWriter<W> {
    pub fn new(mut w: W, linktype: u32) -> io::Result<Self> {
        w.write_all(&0xA1B2C3D4u32.to_le_bytes())?;
        w.write_all(&2u16.to_le_bytes())?;
        w.write_all(&4u16.to_le_bytes())?;
        w.write_all(&0i32.to_le_bytes())?;
        w.write_all(&0u32.to_le_bytes())?;
        w.write_all(&65535u32.to_le_bytes())?;
        w.write_all(&linktype.to_le_bytes())?;
        Ok(PcapWriter { w })
    }

    pub fn write_packet(&mut self, ts: f64, data: &[u8]) -> io::Result<()> {
        let sec = ts.floor();
        let usec = ((ts - sec) * 1e6) as u32;
        self.w.write_all(&(sec as u32).to_le_bytes())?;
        self.w.write_all(&usec.to_le_bytes())?;
        self.w.write_all(&(data.len() as u32).to_le_bytes())?;
        self.w.write_all(&(data.len() as u32).to_le_bytes())?;
        self.w.write_all(data)
    }

    pub fn flush(&mut self) -> io::Result<()> {
        self.w.flush()
    }

    /// Вернуть внутренний приёмник (для записи в память в тестах).
    pub fn into_inner(self) -> W {
        self.w
    }
}

/// pcapNG (минимальный): SHB + IDB + EPB/SPB. Извлекает пакеты.
pub struct PcapNgReader<R: Read> {
    r: std::io::BufReader<R>,
    pub linktype: u32,
}

impl PcapNgReader<std::fs::File> {
    pub fn open(path: &str) -> io::Result<Self> {
        let f = std::fs::File::open(path)?;
        Ok(PcapNgReader::new(std::io::BufReader::with_capacity(
            1 << 20,
            f,
        ))?)
    }
}

impl<R: Read> PcapNgReader<R> {
    pub fn new(r: std::io::BufReader<R>) -> io::Result<Self> {
        Ok(PcapNgReader {
            r,
            linktype: LINKTYPE_ETHERNET,
        })
    }
    pub fn next_packet(&mut self) -> io::Result<Option<(f64, Vec<u8>)>> {
        loop {
            let mut hdr = [0u8; 8];
            match self.r.read_exact(&mut hdr) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
                Err(e) => return Err(e),
            }
            let btype = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let blen = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
            if blen < 12 || blen > (1 << 28) {
                return Err(bad("pcapng: плохая длина блока"));
            }
            let mut body = vec![0u8; blen - 12];
            self.r.read_exact(&mut body)?;
            let mut tail = [0u8; 4];
            self.r.read_exact(&mut tail)?;
            match btype {
                1 => {
                    if body.len() >= 8 {
                        self.linktype = u16::from_le_bytes([body[0], body[1]]) as u32;
                    }
                }
                6 => {
                    if body.len() >= 20 {
                        let caplen =
                            u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
                        let ts_hi = u32::from_le_bytes([body[4], body[5], body[6], body[7]]);
                        let ts_lo = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
                        let ts = (((ts_hi as u64) << 32) | ts_lo as u64) as f64 * 1e-6;
                        let start = 20;
                        let end = start + caplen;
                        if end <= body.len() {
                            let data = body[start..end].to_vec();
                            return Ok(Some((ts, data)));
                        }
                    }
                }
                3 => {
                    if body.len() >= 8 {
                        let orig =
                            u32::from_le_bytes([body[0], body[1], body[2], body[3]]) as usize;
                        let n = orig.min(body.len() - 4);
                        return Ok(Some((0.0, body[4..4 + n].to_vec())));
                    }
                }
                _ => {}
            }
        }
    }
}
