// Живая активность: сколько пакетов 29000 видно. СВОЙ pwcap, без Npcap.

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

pub fn spawn(_devices: Vec<String>, tx: mpsc::Sender<Vec<DevStats>>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut stats = DevStats::default();
        let mut cap = match pwcap::capture::RawCapture::open(
            [0, 0, 0, 0], // SIO_RCVALL все интерфейсы
        ) {
            Ok(c) => Some(c),
            Err(e) => {
                let mut s = DevStats::default();
                s.error = e;
                let _ = tx.send(vec![s]);
                None
            }
        };
        let mut buf = vec![0u8; 1 << 20];
        while stop.load(Ordering::SeqCst) {
            if let Some(c) = cap.as_mut() {
                match c.recv(&mut buf) {
                    Ok(Some(n)) => {
                        stats.total += 1;
                        stats.bytes += n as u64;
                        if let Some(seg) = net::parse_frame(&buf[..n], 12) {
                            stats.gnet += 1;
                            if seg.syn {
                                stats.syn += 1;
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        stats.error = e;
                        cap = None;
                    }
                }
            }
            if tx.send(vec![stats.clone()]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
}
