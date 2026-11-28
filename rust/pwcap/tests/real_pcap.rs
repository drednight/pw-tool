//! Сверка на реальной записи. Запуск:
//!   set PW_PCAP=C:\path\запись.pcap
//!   set PW_KEYS=C:\path\keys.txt
//!   cargo test --test real_pcap -- --nocapture
//! Без переменных окружения тест пропускается.
use pwcap::engine::{Engine, State};
use pwcap::keys::KeyStore;
use pwcap::net::parse_frame;
use pwcap::pcapio::PcapReader;

#[test]
fn real_capture_decodes() {
    let (pcap, keys) = match (std::env::var("PW_PCAP"), std::env::var("PW_KEYS")) {
        (Ok(a), Ok(b)) => (a, b),
        _ => {
            eprintln!("PW_PCAP/PW_KEYS не заданы - тест пропущен");
            return;
        }
    };
    let mut rd = PcapReader::open(&pcap).expect("открыть pcap");
    let lt = rd.linktype;
    let mut eng = Engine::new(Some(KeyStore::new(Some(keys.as_str()))), 29000);
    while let Some((ts, data)) = rd.next_packet().expect("чтение pcap") {
        if let Some(seg) = parse_frame(&data, lt, ts) {
            eng.feed_segment(&seg);
        }
    }
    eng.close();
    let decoded: Vec<_> = eng.finished.iter().filter(|s| s.keys).collect();
    assert!(!decoded.is_empty(), "ни одно соединение не нашло ключи");
    for st in &decoded {
        eprintln!(
            "{:?}: c2s {} пакетов ({}), s2c {} пакетов ({})",
            st.conn,
            st.c2s_packets,
            st.c2s_state.as_str(),
            st.s2c_packets,
            st.s2c_state.as_str()
        );
        assert_eq!(st.c2s_state, State::Run);
        assert_eq!(st.s2c_state, State::Run);
        assert!(st.c2s_packets > 0 && st.s2c_packets > 0);
    }
}
