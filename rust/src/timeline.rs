// Привязка байтов расшифрованного потока s2c к меткам времени pcap.
//
// Точный путь: `actions::decode_file` при расшифровке пишет рядом с s2c.bin
// файл `s2c_time.csv` — границы MPPC-блоков и время кадра pcap. Тогда событие
// внутри s2c получает время того блока, в котором оно находится.
//
// Если файла нет (старая запись), используем честную оценку: первое и последнее
// время s2c-потока из pcap, растянутое на длину расшифрованного потока. Такая
// привязка помечается как приблизительная.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::net::{ConnKey, TcpSeg};

#[derive(Clone, Debug, Default)]
pub struct TimeMap {
    /// (смещение в s2c, секунды от начала записи), по возрастанию смещения.
    pub points: Vec<(usize, f64)>,
    /// true — границы MPPC-блоков из pcap; false — линейная оценка.
    pub exact: bool,
}

impl TimeMap {
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.points.is_empty()
    }

    pub fn source(&self) -> &'static str {
        if self.exact {
            "s2c_time.csv (границы MPPC-блоков)"
        } else {
            "оценка по pcap (без s2c_time.csv)"
        }
    }
}

fn find_pcap(dir: &Path) -> Option<PathBuf> {
    let direct = dir.join("запись.pcap");
    if direct.exists() {
        return Some(direct);
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension()
                .and_then(|s| s.to_str())
                .map(|s| s.eq_ignore_ascii_case("pcap") || s.eq_ignore_ascii_case("pcapng"))
                .unwrap_or(false)
            {
                return Some(p);
            }
        }
    }
    None
}

/// Загрузить точную карту времени, если decode_file её сохранил.
fn load_exact(dir: &Path) -> Option<TimeMap> {
    let text = fs::read_to_string(dir.join("s2c_time.csv")).ok()?;
    let mut points = Vec::new();
    for line in text.lines().skip(1) {
        let line = line.trim_start_matches('\u{feff}');
        let mut f = line.split(';');
        let off: usize = f.next()?.trim().parse().ok()?;
        let sec: f64 = f.next()?.trim().replace(',', ".").parse().ok()?;
        points.push((off, sec));
    }
    if points.len() < 2 {
        return None;
    }
    points.sort_by_key(|(off, _)| *off);
    if points[0].0 > 0 {
        let first = points[0].1;
        points.insert(0, (0, first));
    }
    Some(TimeMap {
        points,
        exact: true,
    })
}

/// Оценка по pcap: время первого и последнего кадра s2c, растянутое на
/// длину расшифрованного потока.
fn estimate(dir: &Path) -> Option<TimeMap> {
    let pcap = find_pcap(dir)?;
    let path = pcap.to_string_lossy().into_owned();
    let magic = fs::read(&path).ok()?;
    let magic4: Vec<u8> = magic.iter().take(4).copied().collect();
    let mut conns: HashMap<ConnKey, (usize, f64, f64)> = HashMap::new();

    let mut add = |seg: TcpSeg, ts: f64| {
        if seg.to_server {
            return;
        }
        let e = conns.entry(seg.conn).or_insert((0, ts, ts));
        e.0 += seg.payload.len();
        if ts < e.1 {
            e.1 = ts;
        }
        if ts > e.2 {
            e.2 = ts;
        }
    };

    if magic4 == vec![0x0a, 0x0d, 0x0d, 0x0a] {
        let mut rd = pwcap::pcapio::PcapNgReader::open(&path).ok()?;
        loop {
            match rd.next_packet() {
                Ok(Some((ts, p))) => {
                    let link = rd.linktype as i32;
                    if let Some(seg) = crate::net::parse_frame(&p, link) {
                        add(seg, ts);
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    } else {
        let mut rd = pwcap::pcapio::PcapReader::open(&path).ok()?;
        let link = rd.linktype as i32;
        while let Ok(Some((ts, p))) = rd.next_packet() {
            if let Some(seg) = crate::net::parse_frame(&p, link) {
                add(seg, ts);
            }
        }
    }

    let (_, first, last) = conns.values().max_by_key(|(n, _, _)| *n)?;
    let decoded_len = fs::metadata(dir.join("s2c.bin")).ok()?.len() as usize;
    if decoded_len == 0 {
        return None;
    }
    Some(TimeMap {
        points: vec![(0, 0.0), (decoded_len, (last - first).max(0.0))],
        exact: false,
    })
}

/// Карта времени для папки сессии: точная или оценочная.
pub fn load(dir: &Path) -> Option<TimeMap> {
    load_exact(dir).or_else(|| estimate(dir))
}

/// Время для смещения в s2c: ближайшая предшествующая граница блока.
pub fn time_for(map: &TimeMap, off: usize) -> Option<f64> {
    if map.points.is_empty() {
        return None;
    }
    let mut lo = 0usize;
    let mut hi = map.points.len();
    while lo < hi {
        let mid = (lo + hi) / 2;
        if map.points[mid].0 <= off {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 {
        Some(map.points[0].1)
    } else {
        Some(map.points[lo - 1].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_for_uses_last_boundary() {
        let m = TimeMap {
            points: vec![(0, 0.0), (100, 1.5), (200, 3.0)],
            exact: true,
        };
        assert_eq!(time_for(&m, 0), Some(0.0));
        assert_eq!(time_for(&m, 99), Some(0.0));
        assert_eq!(time_for(&m, 100), Some(1.5));
        assert_eq!(time_for(&m, 250), Some(3.0));
    }
}
