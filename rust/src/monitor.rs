// Живая активность: сколько пакетов 29000 видно. СВОЙ pwcap, без Npcap.
//
// Сокеты открываются по каждому локальному IPv4 — так же, как в захвате.
// Старый вариант слушал 0.0.0.0 и поэтому никогда не видел кадры.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use crate::net;

#[derive(Clone, Default)]
pub struct DevStats {
    pub total: u64,
    pub gnet: u64,
    pub syn: u64,
    pub bytes: u64,
    pub error: String,
}

pub fn spawn(devices: Vec<String>, tx: mpsc::Sender<Vec<DevStats>>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let ips = crate::actions::capture_ips();
        let count = ips.len().max(devices.len()).max(1);
        let mut stats = vec![DevStats::default(); count];
        let mut caps: Vec<Option<pwcap::capture::RawCapture>> =
            (0..ips.len()).map(|_| None).collect();
        for (i, ip) in ips.iter().enumerate() {
            match pwcap::capture::RawCapture::open(*ip) {
                Ok(c) => caps[i] = Some(c),
                Err(e) => stats[i].error = e,
            }
        }
        if caps.iter().all(Option::is_none) && stats.iter().all(|s| s.error.is_empty()) {
            stats[0].error = "нет доступных сетевых адаптеров".to_string();
        }
        let mut buf = vec![0u8; 1 << 20];
        while stop.load(Ordering::SeqCst) {
            for (i, cap) in caps.iter_mut().enumerate() {
                let Some(c) = cap.as_mut() else { continue };
                match c.recv(&mut buf) {
                    Ok(Some(n)) => {
                        stats[i].total += 1;
                        stats[i].bytes += n as u64;
                        if let Some(seg) = net::parse_frame(&buf[..n], 12) {
                            stats[i].gnet += 1;
                            if seg.syn {
                                stats[i].syn += 1;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        stats[i].error = e;
                        *cap = None;
                    }
                }
            }
            if tx.send(stats.clone()).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
}
