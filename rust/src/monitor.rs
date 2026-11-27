// Живая активность адаптеров: сколько пакетов 29000 видно на каждом.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use pcap::{Capture, Device, Error as PcapError};

use crate::net;

#[derive(Clone, Default)]
pub struct DevStats {
    pub total: u64,
    pub gnet: u64,
    pub syn: u64,
    pub bytes: u64,
    pub error: String,
}

pub fn spawn(devices: Vec<Device>, tx: mpsc::Sender<Vec<DevStats>>, stop: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let mut caps: Vec<_> = Vec::new();
        for d in devices {
            let opened = Capture::from_device(d)
                .and_then(|b| b.promisc(true).snaplen(65535).timeout(100).open());
            match opened {
                Ok(mut cap) => {
                    let link = cap.get_datalink().0;
                    if let Err(e) = cap.filter("tcp port 29000", true) {
                        caps.push((None, 0, DevStats { error: e.to_string(), ..Default::default() }));
                    } else {
                        caps.push((Some(cap), link, DevStats::default()));
                    }
                }
                Err(e) => {
                    caps.push((None, 0, DevStats { error: e.to_string(), ..Default::default() }));
                }
            }
        }
        while stop.load(Ordering::SeqCst) {
            for (cap, link, stats) in &mut caps {
                let Some(c) = cap else { continue };
                match c.next_packet() {
                    Ok(p) => {
                        stats.total += 1;
                        stats.bytes += p.data.len() as u64;
                        if let Some(seg) = net::parse_frame(p.data, *link) {
                            stats.gnet += 1;
                            if seg.syn {
                                stats.syn += 1;
                            }
                        }
                    }
                    Err(PcapError::TimeoutExpired) => {}
                    Err(e) => {
                        stats.error = e.to_string();
                        *cap = None;
                    }
                }
            }
            let snap: Vec<DevStats> = caps.iter().map(|(_, _, s)| s.clone()).collect();
            if tx.send(snap).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    });
}
