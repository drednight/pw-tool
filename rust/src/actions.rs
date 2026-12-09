// Общие действия для консоли и графического интерфейса.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pwcap;

use crate::gnet::{Decoded, Session};
use crate::{net, tables};

pub fn config_path() -> PathBuf {
    let p = data_dir().join("tables.ini");
    if p.exists() {
        return p;
    }
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join("tables.ini")))
        .unwrap_or_else(|| env::current_dir().unwrap_or_default().join("tables.ini"))
}

/// Папка, где лежит программа: рядом с ней examples, saved, tables.ini.
pub fn app_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| env::current_dir().unwrap_or_default())
}

/// Папка с данными программы: `tables.ini`, `examples`, `saved`.
///
/// Когда программа запущена из исходников (`cargo run` в VS Code), рядом с
/// `.exe` лежит `rust\target\debug`, а данные лежат в корне проекта. Поэтому
/// приоритет у текущей папки, если в ней видны файлы проекта.
pub fn data_dir() -> PathBuf {
    let cwd = env::current_dir().unwrap_or_default();
    if cwd.join("tables.ini").exists() || cwd.join("examples").is_dir() {
        return cwd;
    }
    // Корень проекта (там `tables.ini`, `examples`, `tools`) важнее `rust\target\debug`.
    let root = crate::workspace::project_root();
    if root.join("tables.ini").exists() || root.join("examples").is_dir() {
        return root;
    }
    app_dir()
}

/// Состояние захвата: свой pwcap + права администратора.
pub struct PcapStatus {
    /// Локальные IPv4, на которых можно слушать SIO_RCVALL.
    pub devices: Result<Vec<String>, String>,
    /// SIO_RCVALL требует прав администратора.
    pub admin: bool,
}

impl PcapStatus {
    pub fn ok(&self) -> bool {
        self.devices.is_ok() && self.admin
    }
}

/// Собрать состояние окружения захвата.
/// Состояние правила брандмауэра вместе с причиной, почему оно не работает.
///
/// Здесь ничего не проверяется: берётся последнее известное состояние.
/// Настоящая проверка идёт при захвате (PowerShell занимает время, а
/// интерфейс спрашивает про правило на каждом кадре).
pub fn firewall_state() -> pwcap::capture::Firewall {
    #[cfg(windows)]
    {
        pwcap::capture::firewall_rule()
    }
    #[cfg(not(windows))]
    {
        // На других системах брандмауэр Windows не используется.
        pwcap::capture::Firewall::Ready
    }
}

/// Проверить правило на самом деле и создать, если его нет.
///
/// Вызывается один раз перед захватом: с этого момента входящие кадры
/// доходят до программы.
pub fn refresh_firewall_rule() -> pwcap::capture::Firewall {
    #[cfg(windows)]
    {
        pwcap::capture::refresh_firewall_rule()
    }
    #[cfg(not(windows))]
    {
        pwcap::capture::Firewall::Ready
    }
}

pub fn pcap_status() -> PcapStatus {
    PcapStatus {
        devices: device_list(),
        admin: pwcap::capture::is_admin(),
    }
}

/// Открыть папку в проводнике.
#[cfg(windows)]
pub fn open_folder(dir: &Path) -> Result<(), String> {
    if !dir.exists() {
        return Err(format!("папка {} не найдена", dir.display()));
    }
    std::process::Command::new("explorer")
        .arg(dir)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_folder(_dir: &Path) -> Result<(), String> {
    Err("открытие папки поддерживается только в Windows".into())
}

fn ipv4(u: u32) -> String {
    std::net::Ipv4Addr::from(u).to_string()
}

/// Все локальные IPv4, на которых можно слушать (кроме loopback).
pub fn capture_ips() -> Vec<[u8; 4]> {
    let mut ips: Vec<[u8; 4]> = pwcap::capture::local_ipv4s()
        .into_iter()
        .filter(|ip| *ip != [127, 0, 0, 1])
        .collect();
    if ips.is_empty() {
        if let Some(ip) = pwcap::capture::default_route_ip() {
            ips.push(ip);
        }
    }
    ips
}

/// Свой pwcap: raw-сокет на КАЖДОМ локальном IPv4 (в т.ч. TUN-адаптер прокси).
pub fn raw_devices() -> Result<Vec<String>, String> {
    Ok(capture_ips()
        .into_iter()
        .map(|ip| format!("pwcap raw-socket {}", std::net::Ipv4Addr::from(ip)))
        .collect())
}

pub fn device_list() -> Result<Vec<String>, String> {
    Ok(raw_devices()?
        .into_iter()
        .enumerate()
        .map(|(i, d)| format!("[{}] {}", i, d))
        .collect())
}

/// Открыть сокеты: либо все адаптеры, либо один выбранный в UI.
fn open_captures(
    dev_idx: Option<usize>,
) -> Result<Vec<(String, pwcap::capture::RawCapture)>, String> {
    let mut targets = capture_ips();
    if let Some(i) = dev_idx {
        targets = targets
            .get(i)
            .map(|ip| vec![*ip])
            .ok_or_else(|| format!("нет адаптера #{}", i))?;
    }
    let mut caps = Vec::new();
    let mut errors = Vec::new();
    for ip in targets {
        let label = std::net::Ipv4Addr::from(ip).to_string();
        match pwcap::capture::RawCapture::open(ip) {
            Ok(c) => caps.push((label, c)),
            Err(e) => errors.push(format!("{}: {}", label, e)),
        }
    }
    if caps.is_empty() {
        return Err(errors.join("; "));
    }
    Ok(caps)
}

/// Один поток на адаптер; все кадры стекаются в общий канал и пишутся в один pcap.
fn spawn_captures(
    caps: Vec<(String, pwcap::capture::RawCapture)>,
    stop: &Arc<AtomicBool>,
) -> (
    std::sync::mpsc::Receiver<(f64, Vec<u8>)>,
    Vec<std::thread::JoinHandle<()>>,
) {
    let (tx, rx) = std::sync::mpsc::channel::<(f64, Vec<u8>)>();
    let mut threads = Vec::new();
    for (label, mut cap) in caps {
        let stop = stop.clone();
        let tx = tx.clone();
        threads.push(std::thread::spawn(move || {
            let mut buf = vec![0u8; 1 << 20];
            while stop.load(Ordering::SeqCst) {
                match cap.recv(&mut buf) {
                    Ok(Some(n)) => {
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs_f64())
                            .unwrap_or(0.0);
                        if tx.send((ts, buf[..n].to_vec())).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                    Err(_) => {}
                }
            }
            let _ = label;
        }));
    }
    (rx, threads)
}

fn frame_hash(frame: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    frame.hash(&mut h);
    h.finish()
}

// libpcap на Windows открывает файлы только по ASCII-пути.
#[cfg(windows)]
fn ascii_path(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let need = GetShortPathNameW(wide.as_ptr(), std::ptr::null_mut(), 0);
        if need == 0 {
            return path.to_path_buf();
        }
        let mut buf = vec![0u16; need as usize];
        let got = GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32);
        if got == 0 || got as usize >= buf.len() {
            return path.to_path_buf();
        }
        buf.truncate(got as usize);
        PathBuf::from(OsString::from_wide(&buf))
    }
}

#[cfg(not(windows))]
fn ascii_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}

#[derive(Clone, Copy, Default)]
pub struct CaptureStats {
    pub packets: usize,
    pub gnet: usize,
    pub syn: usize,
    pub bytes: usize,
    /// кадры от сервера (29000 -> клиент)
    pub incoming: usize,
    /// кадры от клиента (клиент -> 29000)
    pub outgoing: usize,
}

/// Единая функция захвата: пишет исходный трафик И сразу расшифровывает его.
///
/// Раньше было две разные функции — `capture` (просто пишет pcap) и
/// `capture_live` (пишет pcap и параллельно расшифровывает). Пользователю
/// это различие было не нужно: он просто хотел записать игру и получить
/// разбор. Теперь захват всегда один: пишет `запись.pcap` в папку сессии и
/// одновременно учит ключи, а после остановки вызывает `post_process`,
/// который раскладывает по той же папке все результаты.
///
/// Если ключа нет — это не ошибка: исходная запись сохраняется как есть,
/// а статус честно сообщает, что расшифровать не удалось.
pub fn capture_session(
    out: &Path,
    session_dir: &Path,
    dev_idx: Option<usize>,
    stop: Arc<AtomicBool>,
    events: std::sync::mpsc::Sender<LiveEvent>,
) -> Result<CaptureSummary, String> {
    let live = capture_live(out, session_dir, dev_idx, stop, events)?;
    // Расшифровка идёт после остановки: сначала собираем всё, что успели
    // расшифровать на лету, потом — полный разбор файла.
    let post = post_process(session_dir);
    Ok(CaptureSummary { live, post })
}

/// Итог единого захвата: что записано и что удалось разобрать.
#[derive(Clone, Debug, Default)]
pub struct CaptureSummary {
    /// Статистика живого захвата.
    pub live: LiveSummary,
    /// Результат пост-обработки (расшифровка и разборы).
    pub post: PostResult,
}

/// Что получилось после остановки записи.
#[derive(Clone, Debug, Default)]
pub struct PostResult {
    /// Расшифровка удалась.
    pub decoded: bool,
    /// Понятный статус для пользователя.
    pub status: String,
    /// Строки журнала разбора.
    pub lines: Vec<String>,
    /// Покрытие расшифровки в процентах (если удалось посчитать).
    pub coverage: Option<crate::sessions::Coverage>,
    /// Пакетов GNET в записи.
    pub gnet_packets: usize,
    /// Соединений в записи.
    pub connections: usize,
    /// Размер расшифрованного потока s2c.
    pub s2c_bytes: usize,
    /// Размер расшифрованного потока c2s.
    pub c2s_bytes: usize,
    /// CSV-таблицы, собранные из записи.
    pub table_files: Vec<std::path::PathBuf>,
    /// Разбор боя по записи.
    pub damage: Option<crate::damage::Analysis>,
}

pub fn capture(
    out: &Path,
    dev_idx: Option<usize>,
    stop: Arc<AtomicBool>,
) -> Result<CaptureStats, String> {
    // Свой pwcap: raw-сокет + SIO_RCVALL на ВСЕХ локальных IPv4 (включая TUN прокси),
    // без Npcap/драйвера. Кадры с нескольких адаптеров идут в один общий pcap.
    let caps = open_captures(dev_idx)?;
    let adapters = caps.len();
    let (rx, threads) = spawn_captures(caps, &stop);
    let _ = fs::create_dir_all(out.parent().unwrap_or(Path::new(".")));
    let mut writer =
        pwcap::pcapio::PcapWriter::create(&out.to_string_lossy(), pwcap::pcapio::LINKTYPE_RAW)
            .map_err(|e| e.to_string())?;
    let mut stats = CaptureStats::default();

    // Один и тот же пакет может прийти на два сокета (LAN + TUN) — убираем копии.
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    while stop.load(Ordering::SeqCst) {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok((ts, frame)) => {
                let h = frame_hash(&frame);
                if !seen.insert(h) {
                    continue;
                }
                if seen.len() > 200_000 {
                    seen.clear();
                }
                stats.packets += 1;
                stats.bytes += frame.len();
                // В pcap попадают только TCP-пакеты игрового порта 29000.
                if let Some(s) = net::parse_frame(&frame, 12) {
                    stats.gnet += 1;
                    if s.to_server {
                        stats.outgoing += 1;
                    } else {
                        stats.incoming += 1;
                    }
                    let _ = writer.write_packet(ts, &frame);
                    if s.syn {
                        stats.syn += 1;
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = writer.flush();
    drop(rx);
    for t in threads {
        let _ = t.join();
    }
    let _ = adapters;
    Ok(stats)
}

/// Сохранить карту «смещение в s2c → секунды от начала записи».
/// Она позволяет привязывать события боя ко времени, не перешифровывая pcap.
fn write_time_map(path: &Path, map: &[(usize, f64)], t0: f64) {
    if map.is_empty() {
        return;
    }
    let mut out = String::from("offset;seconds\n");
    for (off, ts) in map {
        let rel = if *ts > 0.0 { (ts - t0).max(0.0) } else { 0.0 };
        out.push_str(&format!("{};{:.6}\n", off, rel));
    }
    let _ = fs::write(path, out);
}

/// Итог восстановления ключа.
#[derive(Clone, Debug, Default)]
pub struct RecoverOutcome {
    /// Человеческие строки для журнала.
    pub lines: Vec<String>,
    /// Найден ли ключ.
    pub found: bool,
    /// Оценка качества расшифровки: 0..=100.
    pub score: u32,
    /// Куда сохранён расшифрованный поток (если нашлось).
    pub saved: Option<PathBuf>,
}

/// Восстановить ключ для записи, в которой нет рукопожатия.
///
/// Порядок работы:
///   1. читаем запись и собираем соединения;
///   2. для каждого соединения берём зашифрованные байты клиента и сервера;
///   3. перебираем ключи из кэша и сдвиги ключевого потока;
///   4. клиентский поток после RC4 — обычный GNET: длинная цепочка пакетов
///      подтверждает ключ и сдвиг;
///   5. серверный поток после RC4 — MPPC: оцениваем его через блоки MPPC;
///   6. расшифровываем потоки и сохраняем рядом с записью.
///
/// Ничего не угадывается: сдвиг подтверждается только тем, что после него
/// поток действительно разбирается.
pub fn recover_key(pcap: &Path, dir: &Path) -> Result<RecoverOutcome, String> {
    let mut out = RecoverOutcome::default();
    let path = ascii_path(pcap).to_string_lossy().into_owned();
    let magic = std::fs::read(&path)
        .map(|b| b.iter().take(4).copied().collect::<Vec<u8>>())
        .unwrap_or_default();

    // Собираем соединения из записи.
    let mut sessions: HashMap<net::ConnKey, Session> = HashMap::new();
    let feed = |seg: net::TcpSeg, ts: f64, sessions: &mut HashMap<net::ConnKey, Session>| {
        sessions
            .entry(seg.conn)
            .or_insert_with(|| Session::new(seg.conn))
            .feed_at(seg, ts);
    };

    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut rd = pwcap::pcapio::PcapNgReader::open(&path)
            .map_err(|e| format!("{}: {}", pcap.display(), e))?;
        loop {
            match rd.next_packet() {
                Ok(Some((ts, p))) => {
                    let link = rd.linktype as i32;
                    if let Some(seg) = net::parse_frame(&p, link) {
                        feed(seg, ts, &mut sessions);
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    } else {
        let mut rd = pwcap::pcapio::PcapReader::open(&path)
            .map_err(|e| format!("{}: {}", pcap.display(), e))?;
        let link = rd.linktype as i32;
        while let Ok(Some((ts, p))) = rd.next_packet() {
            if let Some(seg) = net::parse_frame(&p, link) {
                feed(seg, ts, &mut sessions);
            }
        }
    }

    if sessions.is_empty() {
        return Err(format!("в {} нет соединений порта 29000", pcap.display()));
    }

    // Ключи из кэша.
    let cached = crate::keys::load();
    if cached.is_empty() {
        return Err("кэш ключей пуст — восстанавливать нечего".to_string());
    }
    out.lines.push(format!(
        "соединений в записи: {}, ключей в кэше: {}",
        sessions.len(),
        cached.len()
    ));

    // Перебираем соединения: ищем то, где ключ подходит.
    let mut ordered: Vec<&Session> = sessions.values().collect();
    ordered.sort_by_key(|s| (s.conn.src, s.conn.sport, s.conn.dst, s.conn.dport));

    // Максимальный сдвиг — разумный предел: больше 4 МБ ключевого потока
    // до начала записи не бывает.
    let max_skip = crate::recover::MAX_SKIP;

    for sess in &ordered {
        // После RC4 клиентский поток — обычный GNET, серверный — MPPC.
        // Строгий критерий даёт клиентский поток; серверный оцениваем через
        // блоки MPPC (искать сдвиг по нему дороже, но проверка честная).
        let client_cipher = sess.encrypted_client_stream();
        let server_cipher = sess.encrypted_server_stream();
        if client_cipher.len() < 512 && server_cipher.len() < 512 {
            continue;
        }
        // Ключи этого же сервера — сначала, потом остальные.
        let server = format!(
            "{}:{}",
            std::net::Ipv4Addr::from(sess.conn.dst),
            sess.conn.dport
        );
        let mut mine: Vec<&crate::keys::CachedKey> = Vec::new();
        let mut others: Vec<&crate::keys::CachedKey> = Vec::new();
        for k in &cached {
            if k.server_id() == server {
                mine.push(k);
            } else {
                others.push(k);
            }
        }
        for key in mine.iter().chain(others.iter()) {
            let Some(rec) = crate::recover::recover_from_cache(
                &client_cipher,
                &server_cipher,
                std::slice::from_ref(key),
                max_skip,
            ) else {
                continue;
            };
            out.lines.push(format!(
                "ключ {} подтверждён: сдвиг клиента {} байт, сервера {} байт",
                key.server_id(),
                rec.skip_client,
                rec.skip_server
            ));
            out.lines.push(rec.note.clone());
            out.found = true;
            out.score = rec.score;

            // Расшифровываем потоки найденным ключом и сохраняем их рядом
            // с записью.
            let _ = fs::create_dir_all(dir);
            let mut rc = crate::crypto::Rc4::new(&key.key_c);
            rc.skip(rec.skip_client);
            let c2s = rc.crypt(&client_cipher);
            let mut rc = crate::crypto::Rc4::new(&key.key_s);
            rc.skip(rec.skip_server);
            let s2c_raw = rc.crypt(&server_cipher);
            // Серверный поток после RC4 — MPPC: распаковываем, чтобы рядом
            // лежали настоящие данные, а не сжатые байты.
            let mut s2c = Vec::new();
            let st = crate::mppc::decode_chunk_resync_stats(&s2c_raw, &mut s2c);
            out.lines.push(format!(
                "сервер: блоков MPPC {}, плохих {}, распаковано {} байт",
                st.blocks,
                st.bad,
                s2c.len()
            ));
            out.lines.push(crate::integrity::check(&s2c).report());

            let saved_c = dir.join("c2s_восстановленный.bin");
            match fs::write(&saved_c, &c2s) {
                Ok(()) => {
                    out.lines
                        .push(format!("поток клиента сохранён: {}", saved_c.display()));
                    out.saved = Some(saved_c);
                }
                Err(e) => out.lines.push(format!("поток клиента не сохранён: {}", e)),
            }
            let saved_s = dir.join("s2c_восстановленный.bin");
            match fs::write(&saved_s, &s2c) {
                Ok(()) => out
                    .lines
                    .push(format!("поток сервера сохранён: {}", saved_s.display())),
                Err(e) => out.lines.push(format!("поток сервера не сохранён: {}", e)),
            }
            return Ok(out);
        }
    }

    out.lines.push("подходящий ключ не найден".to_string());
    Ok(out)
}

pub fn decode_file(pcap: &Path, dir: &Path) -> Result<(Decoded, usize, usize), String> {
    // pwcap: classic pcap + pcapNG, без Npcap.
    let path = ascii_path(pcap).to_string_lossy().into_owned();
    let magic = std::fs::read(&path)
        .map(|b| b.iter().take(4).copied().collect::<Vec<u8>>())
        .unwrap_or_default();
    let mut sessions = HashMap::new();
    let mut seen = 0usize;
    let mut t0 = f64::INFINITY;

    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        // pcapNG
        let mut rd = pwcap::pcapio::PcapNgReader::open(&path)
            .map_err(|e| format!("{}: {}", pcap.display(), e))?;
        loop {
            match rd.next_packet() {
                Ok(Some((ts, p))) => {
                    let link = rd.linktype as i32;
                    if let Some(seg) = net::parse_frame(&p, link) {
                        let conn = seg.conn;
                        t0 = t0.min(ts);
                        sessions
                            .entry(conn)
                            .or_insert_with(|| Session::new(conn))
                            .feed_at(seg, ts);
                        seen += 1;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    } else {
        let mut rd = pwcap::pcapio::PcapReader::open(&path)
            .map_err(|e| format!("{}: {}", pcap.display(), e))?;
        let link = rd.linktype as i32;
        while let Ok(Some((ts, p))) = rd.next_packet() {
            if let Some(seg) = net::parse_frame(&p, link) {
                let conn = seg.conn;
                t0 = t0.min(ts);
                sessions
                    .entry(conn)
                    .or_insert_with(|| Session::new(conn))
                    .feed_at(seg, ts);
                seen += 1;
            }
        }
    }
    if !t0.is_finite() {
        t0 = 0.0;
    }

    let count = sessions.len();

    // Стабильный порядок соединений (чтобы новые ключи обрабатывались
    // предсказуемо и не зависели от порядка обхода HashMap).
    let mut ordered: Vec<&Session> = sessions.values().collect();
    ordered.sort_by(|a, b| {
        let ka = (
            ipv4(a.conn.src),
            a.conn.sport,
            ipv4(a.conn.dst),
            a.conn.dport,
        );
        let kb = (
            ipv4(b.conn.src),
            b.conn.sport,
            ipv4(b.conn.dst),
            b.conn.dport,
        );
        ka.cmp(&kb)
    });

    // Два прохода:
    //   1) рукопожатия — узнать ключи (каждое соединение со своим ключом,
    //      при переходе с сервера на сервер их может быть много) и сохранить;
    //   2) кэш — расшифровать соединения без рукопожатия, переиспользуя ключи.
    let mut results: Vec<(net::ConnKey, Decoded)> = Vec::new();
    let mut done: std::collections::HashSet<net::ConnKey> = std::collections::HashSet::new();

    for s in &ordered {
        match s.decode_handshake_only() {
            Ok(d) => {
                done.insert(s.conn);
                results.push((s.conn, d));
            }
            Err(_) => {}
        }
    }
    for s in &ordered {
        if done.contains(&s.conn) {
            continue;
        }
        match s.decode_cached_any() {
            Ok(d) => results.push((s.conn, d)),
            Err(_) => {}
        }
    }

    if results.is_empty() {
        let mut errors = Vec::new();
        for s in &ordered {
            if let Err(e) = s.decode() {
                errors.push(e);
            }
        }
        return Err(format!(
            "не удалось расшифровать ни одно соединение: {}",
            errors.join("; ")
        ));
    }

    // Основная сессия — с самым объёмным выходом s2c; она же идёт наверх.
    results.sort_by(|a, b| b.1.s2c.len().cmp(&a.1.s2c.len()));
    let best = &results[0].1;

    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("s2c.bin"), &best.s2c).map_err(|e| e.to_string())?;
    fs::write(dir.join("c2s.bin"), &best.c2s).map_err(|e| e.to_string())?;
    write_time_map(&dir.join("s2c_time.csv"), &best.time_map, t0);

    // Каждое соединение — отдельно, чтобы ничего не терялось.
    let conns_dir = dir.join("connections");
    let mut session_info = String::new();
    session_info.push_str(&best.info);
    session_info.push_str(&format!(
        "\nвсего соединений: {}, расшифровано: {}, пакетов GNET: {}\n",
        count,
        results.len(),
        seen
    ));
    session_info.push_str("\n--- по соединениям ---\n");
    for (i, (conn, d)) in results.iter().enumerate() {
        let name = format!(
            "{:02}_{}-{}_to_{}-{}",
            i + 1,
            ipv4(conn.src),
            conn.sport,
            ipv4(conn.dst),
            conn.dport
        );
        let cdir = conns_dir.join(&name);
        let _ = fs::create_dir_all(&cdir);
        let _ = fs::write(cdir.join("s2c.bin"), &d.s2c);
        let _ = fs::write(cdir.join("c2s.bin"), &d.c2s);
        write_time_map(&cdir.join("s2c_time.csv"), &d.time_map, t0);
        let _ = fs::write(cdir.join("session.txt"), &d.info);
        session_info.push_str(&format!(
            "\n[{}] s2c {}, c2s {}\n",
            name,
            d.s2c.len(),
            d.c2s.len()
        ));
    }
    fs::write(dir.join("session.txt"), &session_info).map_err(|e| e.to_string())?;

    // Полный разбор без потерь: `dump\` (всё сохранено, ничего не выброшено).
    let _ = crate::dump::dump(dir, &best.s2c, &best.c2s);

    Ok((best.clone(), seen, count))
}

/// Полный разбор записи после остановки: расшифровка, таблицы, отчёты,
/// покрытие — всё складывается в папку этой же записи.
///
/// Порядок важен:
///   1. расшифровка (`запись.pcap` → `s2c.bin`, `c2s.bin`, `session.txt`,
///      `connections\`, `dump\`);
///   2. таблицы → `таблицы\`;
///   3. покрытие расшифровки → `покрытие.md` и `покрытие.csv`;
///   4. сводка по записи → `разборы\разбор_записи.md`;
///   5. общая база → `База\` (персонажи, гильдии, факты).
///
/// Если ключа нет — `decode_file` вернёт ошибку, но исходная запись и её
/// описание остаются на месте, а статус объясняет, что произошло.
pub fn post_process(dir: &Path) -> PostResult {
    let mut res = PostResult::default();
    let pcap = dir.join(crate::sessions::RAW_PCAP);
    let cfg = config_path();

    // 1) расшифровка.
    let decoded = if pcap.is_file() {
        match decode_file(&pcap, dir) {
            Ok((dec, seen, count)) => {
                res.gnet_packets = seen;
                res.connections = count;
                res.s2c_bytes = dec.s2c.len();
                res.c2s_bytes = dec.c2s.len();
                res.lines.push(format!(
                    "расшифровано: пакетов GNET {} в {} соединениях",
                    seen, count
                ));
                // 2) таблицы.
                match make_tables(dir, &cfg, &dec) {
                    Ok(lines) => res.lines.extend(lines),
                    Err(e) => res.lines.push(format!("таблицы: {}", e)),
                }
                // Собранные CSV — чтобы сводка показывала те же таблицы,
                // что и ручной разбор.
                if let Ok(rd) = fs::read_dir(dir.join(crate::sessions::TABLES_DIR)) {
                    let mut files: Vec<std::path::PathBuf> =
                        rd.flatten().map(|e| e.path()).collect();
                    files.sort();
                    res.table_files = files;
                }
                // 3) покрытие.
                if let Some(cov) = crate::sessions::coverage_in(dir) {
                    res.coverage = Some(cov);
                    match crate::sessions::save_coverage(dir, &cov) {
                        Ok((md, csv)) => res.lines.push(format!(
                            "покрытие: {} (и {})",
                            md.display(),
                            csv.display()
                        )),
                        Err(e) => res.lines.push(format!("покрытие: {}", e)),
                    }
                }
                // 3б) чат: `чат_весь.csv` рядом с потоком.
                let chat_lines =
                    crate::chatextract::extract_to_csv(&dir.join(crate::sessions::S2C));
                if chat_lines > 0 {
                    res.lines.push(format!(
                        "чат: {} реплик ({})",
                        chat_lines,
                        dir.join(crate::chatextract::FILE_NAME).display()
                    ));
                }
                // 4) сводка по записи.
                write_session_report(dir, &dec, seen, count);
                // 5) общая база: персонажи и гильдии из таблиц, боевые факты
                //    из разбора удара по целям.
                let dmg = crate::damage::analyze_dir(dir).ok();
                res.damage = dmg.clone();
                match crate::db::absorb(dir, dmg.as_ref()) {
                    Ok(m) => res.lines.push(m.summary()),
                    Err(e) => res.lines.push(format!("общая база: {}", e)),
                }
                Some(dec)
            }
            Err(e) => {
                res.lines.push(format!("расшифровка не удалась: {}", e));
                None
            }
        }
    } else {
        res.lines
            .push(format!("исходная запись не найдена: {}", pcap.display()));
        None
    };

    res.decoded = decoded.is_some();
    res.status = match (&decoded, res.coverage.as_ref()) {
        (Some(_), Some(c)) => format!(
            "готово: расшифровано, разобрано {:.1}% байт. Файлы в {}",
            c.parsed_percent(),
            dir.display()
        ),
        (Some(_), None) => format!("готово: расшифровано. Файлы в {}", dir.display()),
        (None, _) => format!(
            "запись сохранена без расшифровки: ключ не найден. Исходный трафик в {}",
            dir.display()
        ),
    };
    res
}

/// Числа сессии из `session.txt`: (соединений, пакетов GNET).
///
/// Файл пишет сама программа, поэтому строки известного вида. Нужны, чтобы
/// пересобрать сводку по записи, не расшифровывая pcap заново.
pub fn session_stats(dir: &Path) -> Option<(usize, usize)> {
    let text = fs::read_to_string(dir.join(crate::sessions::SESSION_TXT)).ok()?;
    let mut conns = None;
    let mut packets = None;
    for line in text.lines() {
        // Строка целиком: «всего соединений: 8, расшифровано: 2,
        // пакетов GNET: 32868» — числа стоят в середине.
        let l = line.trim();
        if let Some(rest) = l.split("всего соединений:").nth(1) {
            let n = rest.split(',').next().unwrap_or("").trim();
            conns = n.parse::<usize>().ok();
        }
        if let Some(rest) = l.split("пакетов GNET:").nth(1) {
            let n = rest.split(',').next().unwrap_or("").trim();
            packets = n.parse::<usize>().ok();
        }
    }
    Some((conns?, packets?))
}

/// Откуда запись — путь, как его видел пользователь.
///
/// В `описание.txt` сохраняется путь на машине, где шла запись. Он и есть
/// источник: путь текущей машины в отчёте о записи только вводит в
/// заблуждение.
fn source_label(dir: &Path) -> String {
    let local = dir.join(crate::sessions::RAW_PCAP).display().to_string();
    let Ok(text) = fs::read_to_string(dir.join("описание.txt")) else {
        return local;
    };
    for line in text.lines() {
        let l = line.trim();
        let Some(rest) = l.strip_prefix("Источник:") else {
            continue;
        };
        // «Источник:  запись трафика (C:\...\2026-12-03_16-18-06)»
        if let Some(open) = rest.find('(') {
            if let Some(close) = rest.rfind(')') {
                let p = rest[open + 1..close].trim();
                if !p.is_empty() {
                    // В описании путь к папке; в отчёте — к самому pcap.
                    return format!(
                        "{}\\{}",
                        p.trim_end_matches(['\\', '/']),
                        crate::sessions::RAW_PCAP
                    );
                }
            }
        }
    }
    local
}

/// Сводка по записи: `разборы\разбор_записи.md`.
pub fn write_session_report(dir: &Path, dec: &Decoded, seen: usize, count: usize) {
    let reports = dir.join(crate::sessions::REPORTS_DIR);
    let _ = fs::create_dir_all(&reports);
    let cov = crate::sessions::coverage_in(dir);
    let mut body = String::new();
    body.push_str("# Разбор записи\n\n");
    body.push_str(&format!("Источник: `{}`\n\n", source_label(dir)));
    body.push_str(&format!("Пакетов GNET: {}\n", seen));
    body.push_str(&format!("Соединений: {}\n", count));
    body.push_str(&format!("s2c: {} байт\n", dec.s2c.len()));
    body.push_str(&format!("c2s: {} байт\n", dec.c2s.len()));
    if let Some(c) = cov.as_ref() {
        body.push_str(&format!(
            "Разобрано байт: {:.1}% (известные типы {:.1}%, неизвестные {:.1}%, потеряно {:.1}%)\n",
            c.parsed_percent(),
            c.known_percent(),
            c.unknown_percent(),
            c.lost_percent()
        ));
    }
    body.push_str("\n## Что в папке записи\n\n");
    body.push_str("| файл | что это |\n|---|---|\n");
    body.push_str(&format!(
        "| `{}` | исходная запись трафика (порт 29000) |\n",
        crate::sessions::RAW_PCAP
    ));
    body.push_str(&format!(
        "| `{}` | ключи сеанса и статистика пакетов |\n",
        crate::sessions::SESSION_TXT
    ));
    body.push_str("| `s2c.bin` / `c2s.bin` | расшифрованные потоки основной сессии |\n");
    body.push_str("| `connections\\` | каждое TCP-соединение отдельно |\n");
    body.push_str("| `таблицы\\` | CSV, собранные из этих потоков |\n");
    body.push_str("| `разборы\\` | отчёты по этой записи |\n");
    body.push_str("| `dump\\` | полный дамп без потерь |\n");
    let _ = fs::write(reports.join("разбор_записи.md"), body);
}

pub fn make_tables(dir: &Path, cfg: &Path, dec: &Decoded) -> Result<Vec<String>, String> {
    let tables = tables::load(cfg)?;
    let mut lines = vec![format!("конфиг: {}", cfg.display())];
    // Таблицы живут в подпапке `таблицы\`: в корне сессии остаются только
    // исходная запись и потоки, поэтому структура папки всегда одинакова.
    let tdir = dir.join(crate::sessions::TABLES_DIR);
    let _ = fs::create_dir_all(&tdir);
    for t in &tables {
        let src = if t.source == "c2s" {
            &dec.c2s
        } else {
            &dec.s2c
        };
        let rows = tables::extract(src, t);
        if rows.is_empty() {
            lines.push(format!("  {}: ничего (порог {} строк)", t.name, t.min_rows));
            continue;
        }
        let path = tdir.join(format!("{}.csv", t.name));
        tables::write_csv(&path, t, &rows)?;
        // Файл происхождения: где в потоке лежит каждое значение.
        // Без него в базу попадут только сами числа, без привязки к пакету.
        let prov = tdir.join(format!("{}.provenance", t.name));
        if let Err(e) = tables::write_provenance(&prov, t, &rows, src) {
            lines.push(format!("  {}: происхождение не записано ({})", t.name, e));
        }
        lines.push(format!(
            "  {}: {} строк -> {}",
            t.name,
            rows.len(),
            path.display()
        ));
    }
    write_role_clan(&tdir, &tables, &dec.s2c, &mut lines);
    write_diplomacy(&tdir, &tables, &dec.s2c, &mut lines);
    Ok(lines)
}

/// Записи 851 (дипломатия/атрибуты гильдий) в отдельную таблицу.
fn write_diplomacy(
    tdir: &Path,
    tables: &[tables::Table],
    s2c: &[u8],
    lines: &mut Vec<String>,
) {
    let scan = crate::gnet::scan(s2c);
    let mut rows: Vec<(usize, u8, u16, u32)> = Vec::new();
    for p in &scan.packets {
        if p.kind != 851 {
            continue;
        }
        let body = &s2c[p.body..p.body + p.len];
        if let Some(crate::fixed::Content::Attributes { items, .. }) =
            crate::fixed::parse(851, body, None)
        {
            for item in items {
                rows.push((p.offset, item.index, item.kind, item.value));
            }
        }
    }
    if rows.is_empty() {
        return;
    }
    let mut names = std::collections::BTreeMap::<u32, String>::new();
    for source in ["guilds", "guilds_local"] {
        let Some(t) = tables.iter().find(|t| t.name == source) else {
            continue;
        };
        let header = t.field_names();
        let (Some(id_i), Some(name_i)) = (
            header.iter().position(|h| h == "ID"),
            header.iter().position(|h| h == "Название"),
        ) else {
            continue;
        };
        for row in tables::extract(s2c, t) {
            if let (Some(id), Some(name)) = (row.get(id_i), row.get(name_i)) {
                if let Ok(id) = id.text().parse::<u32>() {
                    names.entry(id).or_insert_with(|| name.text());
                }
            }
        }
    }
    let mut out = vec![0xef, 0xbb, 0xbf];
    out.extend_from_slice("смещение;номер;вид;значение;гильдия\n".as_bytes());
    for (offset, index, kind, value) in &rows {
        let name = names.get(value).cloned().unwrap_or_default();
        let line = vec![
            offset.to_string(),
            index.to_string(),
            kind.to_string(),
            value.to_string(),
            name,
        ];
        out.extend_from_slice(quote_line(&line).as_bytes());
        out.push(b'\n');
    }
    let path = tdir.join("diplomacy.csv");
    match fs::write(&path, out) {
        Ok(()) => lines.push(format!(
            "  diplomacy: {} строк -> {}",
            rows.len(),
            path.display()
        )),
        Err(e) => lines.push(format!("  diplomacy: не записан ({})", e)),
    }
}

/// Свести «персонаж → клан» (4817) с названиями кланов (4815).
///
/// Оба пакета приходят клиенту, поэтому имя клана берётся из этой же записи,
/// без общей базы. Если сведений о клане в записи не было, колонка названия
/// остаётся пустой — тогда имя можно взять из базы позже.
fn write_role_clan(tdir: &Path, tables: &[tables::Table], s2c: &[u8], lines: &mut Vec<String>) {
    let Some(rf) = tables.iter().find(|t| t.name == "role_faction") else {
        return;
    };
    let rows = tables::extract(s2c, rf);
    if rows.is_empty() {
        return;
    }
    let mut names = std::collections::BTreeMap::<String, String>::new();
    for source in ["guilds", "guilds_local"] {
        let Some(t) = tables.iter().find(|t| t.name == source) else {
            continue;
        };
        let header = t.field_names();
        let (Some(id_i), Some(name_i)) = (
            header.iter().position(|h| h == "ID"),
            header.iter().position(|h| h == "Название"),
        ) else {
            continue;
        };
        for row in tables::extract(s2c, t) {
            if let (Some(id), Some(name)) = (row.get(id_i), row.get(name_i)) {
                names.entry(id.text()).or_insert_with(|| name.text());
            }
        }
    }
    let header = rf.field_names();
    let idx = |n: &str| header.iter().position(|h| h == n);
    let (Some(i_id), Some(i_nick), Some(i_clan)) = (idx("id"), idx("Никнейм"), idx("Клан"))
    else {
        return;
    };
    let i_class = idx("Класс");
    let i_post = idx("Должность");
    let i_tag = idx("Тег мира");
    let cell = |row: &[tables::CellAt], i: Option<usize>| {
        i.and_then(|i| row.get(i))
            .map(|c| c.text())
            .unwrap_or_default()
    };
    let mut out = vec![0xef, 0xbb, 0xbf];
    out.extend_from_slice(
        "id;Никнейм;Клан;Название клана;Тег мира;Класс;Должность;Иконки\n".as_bytes(),
    );
    let mut matched = 0usize;
    for row in &rows {
        let clan = cell(row, Some(i_clan));
        let name = names.get(&clan).cloned().unwrap_or_default();
        if !name.is_empty() {
            matched += 1;
        }
        let line = vec![
            cell(row, Some(i_id)),
            cell(row, Some(i_nick)),
            clan.clone(),
            name,
            cell(row, i_tag),
            cell(row, i_class),
            cell(row, i_post),
            crate::iconlists::guild_frames(clan.parse().unwrap_or(0)),
        ];
        out.extend_from_slice(quote_line(&line).as_bytes());
        out.push(b'\n');
    }
    let path = tdir.join("role_clan.csv");
    match fs::write(&path, out) {
        Ok(()) => lines.push(format!(
            "  role_clan: {} строк, названий найдено {} -> {}",
            rows.len(),
            matched,
            path.display()
        )),
        Err(e) => lines.push(format!("  role_clan: не записан ({})", e)),
    }
}

/// Собрать строку CSV, взяв в кавычки значения с разделителем.
fn quote_line(cells: &[String]) -> String {
    cells
        .iter()
        .map(|v| {
            if v.contains(';') || v.contains('"') || v.contains('\n') {
                format!("\"{}\"", v.replace('"', "\"\""))
            } else {
                v.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(";")
}

pub fn read_csv(path: &Path) -> Result<(Vec<String>, Vec<Vec<String>>), String> {
    let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
    let text = text.trim_start_matches('\u{feff}');
    let mut lines = text.lines();
    let header = split_csv(lines.next().unwrap_or(""));
    let rows = lines.filter(|l| !l.is_empty()).map(split_csv).collect();
    Ok((header, rows))
}

fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    quoted = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            quoted = true;
        } else if c == ';' {
            out.push(cur.clone());
            cur.clear();
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

// ───────────────────────── LIVE-ЗАХВАТ + ПАРАЛЛЕЛЬНАЯ РАСШИФРОВКА ─────────────────────────
//
// `capture` пишет только raw; `decode_file` разбирает готовый файл ПОСЛЕ.
// `capture_live` делает оба одновременно и параллельно и шлёт «живой лог»:
//   поток чтения pcap (пишет raw .pcap всегда) отдаёт копии пакетов рабочему
//   потоку расшифровки, который копит соединения, ловит рукопожатия, учит
//   ключи (keys.txt, кросс-процессно и атомарно), пробует расшифровку на лету,
//   сопоставляет с уже известными ключами и пишет `live.log`.
// Захват не блокируется расшифровкой.

#[derive(Clone, Debug)]
pub enum LiveEvent {
    Packet {
        conn: String,
        to_server: bool,
        len: usize,
        syn: bool,
        total: usize,
    },
    /// Сводка захвата для интерфейса, обновляется раз в секунду.
    Stats {
        packets: usize,
        gnet: usize,
        syn: usize,
        incoming: usize,
        outgoing: usize,
        bytes: usize,
        connections: usize,
    },
    NewConn {
        conn: String,
    },
    /// Рукопожатие поймано: сессионные ключи известны.
    Handshake {
        conn: String,
        ident: String,
        key_c: String,
        key_s: String,
    },
    KeyLearned {
        conn: String,
        source: String,
    },
    Decoded {
        conn: String,
        s2c: usize,
        c2s: usize,
        blocks: usize,
        bad: usize,
        /// Сколько байт последнего блока MPPC осталось недописанным.
        pending: usize,
        matched_known: bool,
    },
    LiveLog(String),
    Done(LiveSummary),
    /// Что-то пошло не так: не расшифровалось соединение, не открылся файл.
    Error(String),
}

#[derive(Clone, Debug, Default)]
pub struct LiveSummary {
    pub packets: usize,
    pub gnet: usize,
    pub syn: usize,
    pub bytes: usize,
    pub incoming: usize,
    pub outgoing: usize,
    pub connections: usize,
    pub handshakes: usize,
    pub keys_known: usize,
    pub decoded: usize,
    pub raw_pcap: String,
    pub live_log: String,
    pub session_dir: String,
}

fn conn_str(c: &net::ConnKey) -> String {
    format!("{}:{}-{}:{}", ipv4(c.src), c.sport, ipv4(c.dst), c.dport)
}

pub fn capture_live(
    out: &Path,
    session_dir: &Path,
    dev_idx: Option<usize>,
    stop: Arc<AtomicBool>,
    events: std::sync::mpsc::Sender<LiveEvent>,
) -> Result<LiveSummary, String> {
    use crate::gnet::Session;
    use std::collections::HashMap;

    // Правило брандмауэра: без него входящие кадры не доходят, и рукопожатие
    // поймать нельзя. Проверяем и создаём один раз — до открытия сокетов.
    let fw = refresh_firewall_rule();
    // Слушаем ВСЕ локальные IPv4: LAN + TUN-адаптер прокси (Karing и т.п.).
    // Иначе виден только исходящий трафик и рукопожатие не ловится.
    let caps = open_captures(dev_idx)?;
    let adapters: Vec<String> = caps.iter().map(|(l, _)| l.clone()).collect();
    let (rx, cap_threads) = spawn_captures(caps, &stop);
    let _ = fs::create_dir_all(session_dir);
    let _ = fs::create_dir_all(out.parent().unwrap_or(session_dir));
    let mut file =
        pwcap::pcapio::PcapWriter::create(&out.to_string_lossy(), pwcap::pcapio::LINKTYPE_RAW)
            .map_err(|e| e.to_string())?;

    let live_log_path = session_dir.join("live.log");
    let mut live_log = String::new();
    macro_rules! note { ($($a:tt)*) => {{ let s = format!($($a)*); live_log.push_str(&s); live_log.push('\n'); let _ = events.send(LiveEvent::LiveLog(s.clone())); s }}; }
    let _ = note!("адаптеры: {}", adapters.join(", "));
    if !fw.ready() {
        // Говорим сразу и прямо: иначе запись получится пустой, а человек
        // будет гадать, почему.
        let _ = note!("ВНИМАНИЕ: {}", fw.hint());
    }
    let _ =
        note!("ожидание рукопожатия: начните запись ДО входа в игру (на экране входа/лаунчера)");

    // рабочий поток расшифровки (параллельно захвату)
    let (seg_tx, seg_rx) =
        std::sync::mpsc::channel::<(net::ConnKey, bool, u32, bool, bool, Vec<u8>)>();
    let ev = events.clone();
    let session_dir_w = session_dir.to_path_buf();
    let known0 = crate::keys::load().len();
    let stop_worker = stop.clone();
    let worker = std::thread::spawn(move || -> LiveSummary {
        let mut sessions: HashMap<net::ConnKey, Session> = HashMap::new();
        let mut summary = LiveSummary {
            keys_known: known0,
            ..Default::default()
        };
        let mut conn_seen: std::collections::HashSet<net::ConnKey> =
            std::collections::HashSet::new();
        // Расшифровка всего накопленного потока — дорогая операция. Раньше она
        // запускалась на каждый PSH, из-за чего после «Стоп» рабочий поток
        // оставался должен разобрать огромную очередь и GUI висел на join.
        let mut fed_bytes: HashMap<net::ConnKey, usize> = HashMap::new();
        let mut last_decode: HashMap<net::ConnKey, Instant> = HashMap::new();
        // Последний удачно расшифрованный результат на соединение: на стопе
        // пишем его в файлы, а не перешифруем всё заново.
        let mut last_ok: HashMap<net::ConnKey, Decoded> = HashMap::new();
        // Соединения, которые уже не расшифровались: о неудаче сообщаем
        // один раз, иначе журнал забивается одинаковыми строками.
        let mut failed: std::collections::HashSet<net::ConnKey> = std::collections::HashSet::new();
        let mut last_report = Instant::now();
        while let Ok((conn, to_server, seq, psh, syn, payload)) = seg_rx.recv() {
            let s = sessions.entry(conn).or_insert_with(|| {
                let s = Session::new(conn);
                if conn_seen.insert(conn) {
                    let _ = ev.send(LiveEvent::NewConn {
                        conn: conn_str(&conn),
                    });
                }
                s
            });
            let payload_len = payload.len();
            s.feed(net::TcpSeg {
                conn,
                to_server,
                seq,
                psh,
                syn,
                payload,
            });
            *fed_bytes.entry(conn).or_insert(0) += payload_len;
            // Полная расшифровка накопленного потока дорогая: пробуем её не
            // чаще раза в 2 секунды на соединение и НЕ после нажатия «Стоп».
            // Иначе очередь PSH растёт быстрее расшифровки, и stop висит на join.
            let stopping = !stop_worker.load(Ordering::SeqCst);
            if !stopping && fed_bytes.get(&conn).copied().unwrap_or(0) >= 256 {
                let now = Instant::now();
                let due = last_decode
                    .get(&conn)
                    .map_or(true, |t| now.duration_since(*t) >= Duration::from_secs(2));
                if due {
                    last_decode.insert(conn, now);
                    // Важно: замерить ключи ДО расшифровки — иначе новый ключ
                    // уже окажется в keys.txt и событие никогда не сработает.
                    let keys_before = crate::keys::load().len();
                    match s.decode() {
                        Ok(d) => {
                            let info = d.info.clone();
                            let handshake = info.contains("источник ключей рукопожатие");
                            let first_ok = !last_ok.contains_key(&conn);
                            if handshake && first_ok {
                                summary.handshakes += 1;
                                let _ = ev.send(LiveEvent::Handshake {
                                    conn: conn_str(&conn),
                                    ident: info
                                        .lines()
                                        .find(|l| l.starts_with("ident"))
                                        .map(|l| l.trim_start_matches("ident").trim().to_string())
                                        .unwrap_or_default(),
                                    key_c: info
                                        .lines()
                                        .find(|l| l.starts_with("key client"))
                                        .map(|l| {
                                            l.trim_start_matches("key client").trim().to_string()
                                        })
                                        .unwrap_or_default(),
                                    key_s: info
                                        .lines()
                                        .find(|l| l.starts_with("key server"))
                                        .map(|l| {
                                            l.trim_start_matches("key server").trim().to_string()
                                        })
                                        .unwrap_or_default(),
                                });
                            }
                            summary.keys_known = crate::keys::load().len();
                            let key_new = summary.keys_known > keys_before;
                            // Не засыпаем GUI событием на каждый PSH: иначе очередь
                            // разрастается быстрее отрисовки и «Стоп» не доходит.
                            if handshake
                                || key_new
                                || last_report.elapsed() >= Duration::from_secs(2)
                            {
                                last_report = Instant::now();
                                let _ = ev.send(LiveEvent::Decoded {
                                    conn: conn_str(&conn),
                                    s2c: d.s2c.len(),
                                    c2s: d.c2s.len(),
                                    blocks: parse_blocks(&info),
                                    bad: parse_bad(&info),
                                    pending: d.pending,
                                    matched_known: info.contains("кэш keys.txt")
                                        || !crate::keys::load().is_empty(),
                                });
                            }
                            if key_new {
                                let _ = ev.send(LiveEvent::KeyLearned {
                                    conn: conn_str(&conn),
                                    source: "рукопожатие".into(),
                                });
                            }
                            last_ok.insert(conn, d);
                        }
                        Err(e) => {
                            // Ошибка расшифровки — это не «ничего страшного»:
                            // без неё не понять, почему запись осталась пустой.
                            if failed.insert(conn) {
                                let _ = ev.send(LiveEvent::Error(format!(
                                    "{}: {}",
                                    conn_str(&conn),
                                    e
                                )));
                            }
                        }
                    }
                }
            }
        }
        summary.connections = conn_seen.len();
        summary.keys_known = crate::keys::load().len();
        summary.decoded = last_ok.len();
        // Файлы пишем из последнего удачного результата. Никакого повторного
        // decode() на стопе: он и был причиной «ожидание завершения записи».
        let best = last_ok.iter().max_by_key(|(_, d)| d.s2c.len());
        if let Some((conn, d)) = best {
            let _ = std::fs::write(session_dir_w.join("s2c.bin"), &d.s2c);
            let _ = std::fs::write(session_dir_w.join("c2s.bin"), &d.c2s);
            let _ = std::fs::write(session_dir_w.join("session.txt"), &d.info);
            let _ = ev.send(LiveEvent::LiveLog(format!(
                "FINAL {} s2c={} c2s={}",
                conn_str(conn),
                d.s2c.len(),
                d.c2s.len()
            )));
        } else {
            let _ = ev.send(LiveEvent::LiveLog(
                "FINAL: расшифрованных потоков нет (ключ не найден или запись остановлена рано)"
                    .into(),
            ));
        }
        summary
    });

    let mut stats = CaptureStats::default();
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    // Соединения, у которых уже была первая клиентская посылка: её и
    // смотрим на открытый заголовок (вход `03 41` или токен `84 51`).
    let mut first_client: std::collections::HashSet<net::ConnKey> =
        std::collections::HashSet::new();
    let mut observed_connections: std::collections::HashSet<net::ConnKey> =
        std::collections::HashSet::new();
    let mut last_note = std::time::Instant::now();
    let mut last_stats = std::time::Instant::now();
    while stop.load(Ordering::SeqCst) {
        match rx.recv_timeout(std::time::Duration::from_millis(200)) {
            Ok((ts, frame)) => {
                let h = frame_hash(&frame);
                if !seen.insert(h) {
                    continue;
                }
                if seen.len() > 200_000 {
                    seen.clear();
                }
                stats.packets += 1;
                stats.bytes += frame.len();
                // В pcap попадают только TCP-пакеты игрового порта 29000.
                if let Some(seg) = net::parse_frame(&frame, 12) {
                    observed_connections.insert(seg.conn);
                    stats.gnet += 1;
                    if seg.to_server {
                        stats.outgoing += 1;
                    } else {
                        stats.incoming += 1;
                    }
                    let _ = file.write_packet(ts, &frame);
                    if seg.syn {
                        stats.syn += 1;
                    }
                    // Открытая клиентская посылка — признак того, что запись
                    // поймала нужное: `03 41` (вход, из него берётся ключ) или
                    // `84 51` (токен `0x451`, вход на игровой сервер). Раньше в
                    // живом логе были только счётчики, и было не видно, поймано
                    // ли токенное соединение — а это и есть цель записи.
                    //
                    // Смотрим ТОЛЬКО первую клиентскую посылку соединения:
                    // дальше идёт шифротекст, где случайные байты `84 51` не
                    // должны выглядеть как токен.
                    if seg.to_server && !seg.payload.is_empty() && first_client.insert(seg.conn) {
                        if let Some(kind) = crate::gnet::client_open_kind(&seg.payload) {
                            let what = match kind {
                                crate::gnet::ClientOpen::Token => {
                                    "открытый токен 0x451 — вход на игровой сервер"
                                }
                                crate::gnet::ClientOpen::Login => "пакет входа 03 41 — рукопожатие",
                            };
                            let _ = note!("{}: {}", conn_str(&seg.conn), what);
                        }
                    }
                    // Не шлём событие на каждый пакет: при живом трафике очередь
                    // разрасталась быстрее GUI, и кнопка «Остановить» не дожидалась
                    // события Done. Сводка каждые 3 секунды ниже + SYN как редкое событие.
                    if seg.syn {
                        let _ = events.send(LiveEvent::Packet {
                            conn: conn_str(&seg.conn),
                            to_server: seg.to_server,
                            len: seg.payload.len(),
                            syn: true,
                            total: stats.gnet,
                        });
                    }
                    let _ = seg_tx.send((
                        seg.conn,
                        seg.to_server,
                        seg.seq,
                        seg.psh,
                        seg.syn,
                        seg.payload.clone(),
                    ));
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if last_stats.elapsed() >= std::time::Duration::from_secs(1) {
            last_stats = std::time::Instant::now();
            let _ = events.send(LiveEvent::Stats {
                packets: stats.packets,
                gnet: stats.gnet,
                syn: stats.syn,
                incoming: stats.incoming,
                outgoing: stats.outgoing,
                bytes: stats.bytes,
                connections: observed_connections.len(),
            });
        }
        if last_note.elapsed() >= std::time::Duration::from_secs(3) {
            last_note = std::time::Instant::now();
            let _ = note!(
                "живой лог: gnet={} in={} out={} syn={}",
                stats.gnet,
                stats.incoming,
                stats.outgoing,
                stats.syn
            );
        }
    }
    let _ = file.flush();
    drop(seg_tx);
    drop(rx);
    for t in cap_threads {
        let _ = t.join();
    }
    let mut summary = worker.join().unwrap_or_default();
    summary.packets = stats.packets;
    summary.gnet = stats.gnet;
    summary.syn = stats.syn;
    summary.bytes = stats.bytes;
    summary.incoming = stats.incoming;
    summary.outgoing = stats.outgoing;
    summary.raw_pcap = out.to_string_lossy().into_owned();
    summary.live_log = live_log_path.to_string_lossy().into_owned();
    summary.session_dir = session_dir.to_string_lossy().into_owned();

    let _ = note!(
        "capture done packets={} gnet={} in={} out={} syn={} conns={} handshakes={} keys={} decoded={}",
        summary.packets,
        summary.gnet,
        summary.incoming,
        summary.outgoing,
        summary.syn,
        summary.connections,
        summary.handshakes,
        summary.keys_known,
        summary.decoded
    );
    let _ = fs::write(&live_log_path, &live_log);
    let _ = events.send(LiveEvent::Done(summary.clone()));
    Ok(summary)
}

fn parse_blocks(info: &str) -> usize {
    info.lines()
        .find(|l| l.starts_with("server blks"))
        .and_then(|l| l.split_whitespace().nth(2))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0)
}
fn parse_bad(info: &str) -> usize {
    info.lines()
        .find(|l| l.starts_with("server blks"))
        .and_then(|l| l.split_whitespace().nth(4))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0)
}
