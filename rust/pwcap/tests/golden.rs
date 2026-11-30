//! Сверка Rust-реализации с эталоном, собранным и проверенным Python-версией.
//! Эталонные данные: tests/golden_data.inc (генерирует tools/gen_golden.py).
use std::cell::RefCell;
use std::rc::Rc;

use pwcap::crypto::{MppcDecoder, Rc4};
use pwcap::engine::{Dir, Engine, Packet};
use pwcap::keys::{parse_line, KeyStore};
use pwcap::net::{parse_frame, Segment};
use pwcap::pcapio::{PcapReader, PcapWriter, LINKTYPE_ETHERNET, LINKTYPE_RAW};
use pwcap::protocol::{chain_score, looks_like_packets, read_cuint, write_cuint};
use pwcap::sinks::{extract_utf16, CallbackSink};
use pwcap::stream::Reassembler;

include!("golden_data.inc");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

// ---------------- примитивы ----------------

#[test]
fn rc4_known_vector() {
    let mut data = b"Plaintext".to_vec();
    Rc4::new(b"Key").crypt(&mut data);
    assert_eq!(data, unhex("bbf316e8d940af0ad3"));
}

#[test]
fn rc4_chunking_is_same_as_whole() {
    let key = [7u8; 16];
    let data: Vec<u8> = (0..1000u32).map(|i| (i * 31 + 7) as u8).collect();
    let whole = Rc4::new(&key).crypt_vec(&data);
    let mut r = Rc4::new(&key);
    let mut parts = Vec::new();
    for c in data.chunks(37) {
        parts.extend(r.crypt_vec(c));
    }
    assert_eq!(whole, parts);
}

#[test]
fn cuint_roundtrip() {
    for v in [
        0u32,
        5,
        0x7F,
        0x80,
        0x3FFF,
        0x4000,
        0x1FFF_FFFF,
        0x2000_0000,
        0xFFFF_FFFF,
    ] {
        let mut b = Vec::new();
        write_cuint(v, &mut b);
        assert_eq!(read_cuint(&b, 0), Some((v, b.len())), "v={}", v);
    }
    assert_eq!(read_cuint(&[0x80], 0), None); // не хватает данных
}

#[test]
fn mppc_golden_any_chunking() {
    let blob = unhex(MPPC_BLOB_HEX);
    let want = unhex(MPPC_PLAIN_HEX);
    assert_eq!(MppcDecoder::new().feed(&blob).unwrap(), want);
    for step in [1usize, 2, 3, 7, 50] {
        let mut d = MppcDecoder::new();
        let mut got = Vec::new();
        for c in blob.chunks(step) {
            got.extend(d.feed(c).unwrap());
        }
        assert_eq!(got, want, "chunk={}", step);
    }
}

#[test]
fn chain_score_on_valid_and_random() {
    let plain = unhex(MPPC_PLAIN_HEX);
    let (n, ok, covered) = chain_score(&plain);
    assert!(ok && n == 5 && covered == plain.len(), "n={} ok={}", n, ok);
    assert_eq!(looks_like_packets(&plain), Some(5));
    // псевдослучайные данные не должны выглядеть как цепочка >= 4 пакетов
    let mut x: u32 = 12345;
    let mut bad = 0;
    for _ in 0..200 {
        let mut buf = Vec::new();
        for _ in 0..256 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            buf.push((x >> 8) as u8);
        }
        if looks_like_packets(&buf).is_some() {
            bad += 1;
        }
    }
    assert!(bad < 10, "слишком много ложных срабатываний: {}", bad);
}

#[test]
fn keys_parse() {
    let e = parse_line("conn=1.2.3.4:29000-10.0.0.2:50000|kc=00ff|ks=11|cs=5|ss=6").unwrap();
    assert_eq!(e.conn.server_ip, [1, 2, 3, 4]);
    assert_eq!(e.conn.client_port, 50000);
    assert_eq!(e.kc, vec![0x00, 0xff]);
    assert_eq!(e.ks, vec![0x11]);
    assert_eq!(e.cs, Some(5));
    assert!(parse_line("мусор").is_none());
    assert!(parse_line("conn=1.2.3.4:29000-10.0.0.2:50000|kc=zz|ks=11").is_none());
}

#[test]
fn utf16_strings() {
    let mut b = vec![0xAAu8, 0xBB];
    for c in "Дред_1".chars() {
        let u = c as u32 as u16;
        b.extend_from_slice(&u.to_le_bytes());
    }
    b.push(0xFF);
    let found = extract_utf16(&b);
    assert!(found.iter().any(|(_, s)| s == "Дред_1"), "{:?}", found);
}

// ---------------- сборка потока ----------------

#[test]
fn reassembler_shuffled_duplicates_wraparound() {
    let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let start: u32 = 0xFFFF_FF00;
    let mut parts: Vec<(u32, Vec<u8>)> = Vec::new();
    for (n, c) in data.chunks(700).enumerate() {
        parts.push((start.wrapping_add((n * 700) as u32), c.to_vec()));
    }
    // SYN задаёт начало потока, дальше порядок произвольный
    let order = [3usize, 1, 0, 6, 2, 5, 4, 7, 2, 7];
    let mut r = Reassembler::new();
    r.add(start.wrapping_sub(1), &[], true);
    let mut out = Vec::new();
    for &i in &order {
        if i < parts.len() {
            let (o, lost) = r.add(parts[i].0, &parts[i].1, false);
            assert_eq!(lost, 0);
            out.extend(o);
        }
    }
    assert_eq!(out, data);
}

#[test]
fn reassembler_syn_and_retransmit() {
    let mut r = Reassembler::new();
    r.add(999, &[], true);
    let mut out = Vec::new();
    for (s, p) in [
        (1002u32, b"cd".to_vec()),
        (1000, b"ab".to_vec()),
        (1000, b"ab".to_vec()),
        (1004, b"ef".to_vec()),
    ] {
        out.extend(r.add(s, &p, false).0);
    }
    assert_eq!(out, b"abcdef".to_vec());
}

// ---------------- pcap и разбор кадров ----------------

fn ipv4_tcp(
    src: [u8; 4],
    dst: [u8; 4],
    sport: u16,
    dport: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tot = 20 + 20 + payload.len();
    let mut p = vec![
        0x45,
        0,
        (tot >> 8) as u8,
        (tot & 0xFF) as u8,
        0,
        0,
        0,
        0,
        64,
        6,
        0,
        0,
    ];
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(&sport.to_be_bytes());
    p.extend_from_slice(&dport.to_be_bytes());
    p.extend_from_slice(&seq.to_be_bytes());
    p.extend_from_slice(&0u32.to_be_bytes());
    p.extend_from_slice(&[0x50, flags, 0, 0, 0, 0, 0, 0]);
    p.extend_from_slice(payload);
    p
}

#[test]
fn parse_frame_raw_and_ethernet() {
    let ip = ipv4_tcp(
        [10, 0, 0, 2],
        [1, 2, 3, 4],
        50000,
        29000,
        777,
        0x18,
        b"hello",
    );
    let s = parse_frame(&ip, LINKTYPE_RAW, 1.5).unwrap();
    assert_eq!(
        (s.sport, s.dport, s.seq, s.flags),
        (50000, 29000, 777, 0x18)
    );
    assert_eq!(s.payload, b"hello".to_vec());
    assert_eq!(s.src, [10, 0, 0, 2]);
    let mut eth = vec![0u8; 12];
    eth.extend_from_slice(&[0x08, 0x00]);
    eth.extend_from_slice(&ip);
    eth.extend_from_slice(&[0u8; 6]); // добивка Ethernet не должна попасть в данные
    let s2 = parse_frame(&eth, LINKTYPE_ETHERNET, 0.0).unwrap();
    assert_eq!(s2.payload, b"hello".to_vec());
    // TSO: поле длины 0 - берётся фактическая длина
    let mut tso = ip.clone();
    tso[2] = 0;
    tso[3] = 0;
    assert_eq!(
        parse_frame(&tso, LINKTYPE_RAW, 0.0).unwrap().payload,
        b"hello".to_vec()
    );
    assert!(parse_frame(&[1, 2, 3], LINKTYPE_RAW, 0.0).is_none());
}

#[test]
fn pcap_write_read_roundtrip() {
    let ip = ipv4_tcp([10, 0, 0, 2], [1, 2, 3, 4], 1, 2, 3, 0x10, b"x");
    let mut w = PcapWriter::new(Vec::new(), LINKTYPE_RAW).unwrap();
    w.write_packet(1795804236.5, &ip).unwrap();
    w.write_packet(1795804237.25, &ip).unwrap();
    let bytes = w.into_inner();
    let mut r = PcapReader::new(&bytes[..]).unwrap();
    assert_eq!(r.linktype, LINKTYPE_RAW);
    let (t, d) = r.next_packet().unwrap().unwrap();
    assert!((t - 1795804236.5).abs() < 1e-3);
    assert_eq!(d, ip);
    assert!(r.next_packet().unwrap().is_some());
    assert!(r.next_packet().unwrap().is_none());
}

// ---------------- весь конвейер на эталонной сессии ----------------

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const SERVER: [u8; 4] = [1, 2, 3, 4];

fn push_chunks(segs: &mut Vec<Segment>, data: &[u8], isn: u32, from_client: bool) {
    for (n, chunk) in data.chunks(40).enumerate() {
        let (src, sport, dst, dport) = if from_client {
            (CLIENT, 50000, SERVER, 29000)
        } else {
            (SERVER, 29000, CLIENT, 50000)
        };
        segs.push(Segment {
            ts: 0.0,
            src,
            sport,
            dst,
            dport,
            seq: isn.wrapping_add((n * 40) as u32),
            ack: 0,
            flags: 0x18,
            payload: chunk.to_vec(),
        });
    }
}

fn make_segments(swap_pairs: bool) -> Vec<Segment> {
    // SYN/SYN-ACK задают начало потоков, поэтому данные после них можно переставлять
    let mut segs = vec![
        Segment {
            ts: 0.0,
            src: CLIENT,
            sport: 50000,
            dst: SERVER,
            dport: 29000,
            seq: 999,
            ack: 0,
            flags: 0x02,
            payload: Vec::new(),
        },
        Segment {
            ts: 0.0,
            src: SERVER,
            sport: 29000,
            dst: CLIENT,
            dport: 50000,
            seq: 4999,
            ack: 1000,
            flags: 0x12,
            payload: Vec::new(),
        },
    ];
    let mut data = Vec::new();
    push_chunks(&mut data, &unhex(C2S_HEX), 1000, true);
    push_chunks(&mut data, &unhex(S2C_HEX), 5000, false);
    if swap_pairs {
        let mut i = 0;
        while i + 1 < data.len() {
            data.swap(i, i + 1);
            i += 2;
        }
    }
    segs.extend(data);
    segs
}

fn run_engine(kc: &str, ks: &str, segs: &[Segment], late_at: Option<usize>) -> Vec<Packet> {
    let got: Rc<RefCell<Vec<Packet>>> = Rc::new(RefCell::new(Vec::new()));
    let mut sink = CallbackSink::new();
    let g = got.clone();
    sink.on_any(move |p| g.borrow_mut().push(p.clone()));
    let mut eng = Engine::new(Some(KeyStore::new(None)), 29000);
    eng.add_sink(Box::new(sink));
    let line = format!(
        "conn=1.2.3.4:29000-10.0.0.2:50000|kc={}|ks={}|cs=1|ss=2",
        kc, ks
    );
    if late_at.is_none() {
        eng.keystore_mut().unwrap().add_line(&line);
    }
    for (n, s) in segs.iter().enumerate() {
        if late_at == Some(n) {
            eng.keystore_mut().unwrap().add_line(&line);
            eng.poll();
        }
        eng.feed_segment(s);
    }
    eng.close();
    let v = got.borrow().clone();
    v
}

fn check(got: &[Packet], dir: Dir, exp: &[(&str, u32, bool, usize, u32)]) {
    let list: Vec<(u32, bool, usize, u32)> = got
        .iter()
        .filter(|p| p.direction == dir)
        .map(|p| {
            (
                p.opcode,
                p.plain,
                p.payload.len(),
                p.payload.iter().map(|&b| b as u32).sum::<u32>(),
            )
        })
        .collect();
    let want: Vec<(u32, bool, usize, u32)> = exp.iter().map(|e| (e.1, e.2, e.3, e.4)).collect();
    assert_eq!(list, want, "направление {:?}", dir);
}

#[test]
fn pipeline_in_order() {
    let got = run_engine(KC_HEX, KS_HEX, &make_segments(false), None);
    check(&got, Dir::C2S, EXPECTED_C2S);
    check(&got, Dir::S2C, EXPECTED_S2C);
}

#[test]
fn pipeline_out_of_order() {
    let got = run_engine(KC_HEX, KS_HEX, &make_segments(true), None);
    check(&got, Dir::C2S, EXPECTED_C2S);
    check(&got, Dir::S2C, EXPECTED_S2C);
}

#[test]
fn pipeline_keys_arrive_late() {
    let segs = make_segments(false);
    let got = run_engine(KC_HEX, KS_HEX, &segs, Some(segs.len() / 2));
    check(&got, Dir::C2S, EXPECTED_C2S);
    check(&got, Dir::S2C, EXPECTED_S2C);
}

#[test]
fn pipeline_wrong_keys_give_no_packets() {
    let zeros = "00000000000000000000000000000000";
    let got = run_engine(zeros, zeros, &make_segments(false), None);
    assert!(
        got.iter().all(|p| p.plain),
        "расшифровка неверным ключом дала пакеты"
    );
}
