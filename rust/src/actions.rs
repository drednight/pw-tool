// Общие действия для консоли и графического интерфейса.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pcap::{Capture, Device, Error as PcapError};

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
    app_dir()
}

/// Найти вспомогательный скрипт: сначала в папке данных, потом рядом с программой.
pub fn script_path(name: &str) -> Option<PathBuf> {
    let a = data_dir().join("tools").join(name);
    if a.exists() {
        return Some(a);
    }
    let b = app_dir().join("tools").join(name);
    if b.exists() {
        return Some(b);
    }
    None
}

/// Есть ли wpcap.dll рядом с программой.
pub fn wpcap_local() -> Option<PathBuf> {
    let p = app_dir().join("wpcap.dll");
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

/// Есть ли wpcap.dll в системной папке (то есть установлен ли Npcap).
pub fn wpcap_system() -> Option<PathBuf> {
    let win = env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".to_string());
    let p = PathBuf::from(win).join("System32").join("wpcap.dll");
    if p.exists() {
        Some(p)
    } else {
        None
    }
}

/// Состояние библиотеки захвата.
pub struct PcapStatus {
    /// wpcap.dll рядом с программой.
    pub local: Option<PathBuf>,
    /// wpcap.dll в системе (Npcap установлен).
    pub system: Option<PathBuf>,
    /// Доступные адаптеры (пусто, если библиотека не загрузилась).
    pub devices: Result<Vec<String>, String>,
}

impl PcapStatus {
    pub fn ok(&self) -> bool {
        self.devices.is_ok()
    }
}

/// Собрать состояние окружения захвата.
pub fn pcap_status() -> PcapStatus {
    PcapStatus {
        local: wpcap_local(),
        system: wpcap_system(),
        devices: device_list(),
    }
}

/// Запустить установку Npcap с повышенными правами (UAC).
///
/// Используется ShellExecute с глаголом `runas`: если пользователь откажется
/// в диалоге UAC, вернётся ошибка с понятным текстом.
#[cfg(windows)]
pub fn install_npcap(silent: bool) -> Result<(), String> {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    let script = script_path("install-npcap.ps1")
        .ok_or_else(|| "не найден скрипт tools\\install-npcap.ps1".to_string())?;
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    let params = format!(
        "-NoProfile -ExecutionPolicy Bypass -File \"{}\"{}",
        script.display(),
        if silent { " -Silent" } else { "" }
    );
    let verb = wide("runas");
    let file = wide("powershell.exe");
    let args = wide(&params);
    let rc = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), args.as_ptr(), std::ptr::null(), SW_SHOWNORMAL) };
    if rc as isize <= 32 {
        return Err(
            "установка Npcap не запущена: нужны права администратора (разрешите запрос UAC)".into(),
        );
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn install_npcap(_silent: bool) -> Result<(), String> {
    Err("установка Npcap доступна только в Windows".into())
}

/// Открыть папку с установочными скриптами в проводнике.
#[cfg(windows)]
pub fn open_tools_dir() -> Result<(), String> {
    let dir = data_dir().join("tools");
    if !dir.exists() {
        return Err(format!("папка {} не найдена", dir.display()));
    }
    std::process::Command::new("explorer")
        .arg(&dir)
        .spawn()
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(not(windows))]
pub fn open_tools_dir() -> Result<(), String> {
    Err("открытие папки поддерживается только в Windows".into())
}

/// Понятное объяснение ошибки pcap вместо служебного текста.
pub fn pcap_message(e: &PcapError) -> String {
    let s = e.to_string();
    let low = s.to_lowercase();
    if low.contains("wpcap") || low.contains("module") || low.contains("dll") {
        return format!(
            "не удалось загрузить wpcap.dll — запустите tools\\install-npcap.cmd: скрипт ставит Npcap \
             с режимом «WinPcap API compatible mode» и кладёт wpcap.dll рядом с программой. \
             Подробности: {}",
            s
        );
    }
    s
}

pub fn default_capture_name() -> String {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    format!("capture_{}.pcap", stamp)
}

fn pick_device(idx: Option<usize>) -> Result<Device, String> {
    match idx {
        Some(i) => Device::list()
            .map_err(|e| e.to_string())?
            .get(i)
            .cloned()
            .ok_or_else(|| format!("нет адаптера {}", i)),
        None => Device::lookup()
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "не найден сетевой адаптер".into()),
    }
}

pub fn raw_devices() -> Result<Vec<Device>, String> {
    Device::list().map_err(|e| pcap_message(&e))
}

pub fn device_list() -> Result<Vec<String>, String> {
    Ok(Device::list()
        .map_err(|e| pcap_message(&e))?
        .iter()
        .enumerate()
        .map(|(i, d)| {
            let desc = d.desc.as_deref().unwrap_or("");
            let name = if desc.trim().is_empty() { d.name.clone() } else { desc.to_string() };
            format!("[{}] {}", i, name)
        })
        .collect())
}

// libpcap на Windows открывает файлы только по ASCII-пути.
#[cfg(windows)]
fn ascii_path(path: &Path) -> PathBuf {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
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
}

pub fn capture(out: &Path, dev_idx: Option<usize>, stop: Arc<AtomicBool>) -> Result<CaptureStats, String> {
    let dev = pick_device(dev_idx)?;
    let mut cap = Capture::from_device(dev)
        .map_err(|e| pcap_message(&e))?
        .promisc(true)
        .snaplen(65535)
        .timeout(500)
        .open()
        .map_err(|e| e.to_string())?;
    cap.filter("tcp port 29000", true).map_err(|e| e.to_string())?;
    let link = cap.get_datalink().0;
    let mut file = cap.savefile(ascii_path(out)).map_err(|e| e.to_string())?;
    let mut stats = CaptureStats::default();
    while stop.load(Ordering::SeqCst) {
        match cap.next_packet() {
            Ok(p) => {
                file.write(&p);
                stats.packets += 1;
                stats.bytes += p.data.len();
                if let Some(seg) = net::parse_frame(p.data, link) {
                    stats.gnet += 1;
                    if seg.syn {
                        stats.syn += 1;
                    }
                }
            }
            Err(PcapError::TimeoutExpired) => {}
            Err(_) => break,
        }
    }
    Ok(stats)
}

pub fn decode_file(pcap: &Path, dir: &Path) -> Result<(Decoded, usize, usize), String> {
    let mut cap = Capture::from_file(ascii_path(pcap)).map_err(|e| pcap_message(&e))?;
    let link = cap.get_datalink().0;
    let mut sessions = HashMap::new();
    let mut seen = 0usize;
    loop {
        match cap.next_packet() {
            Ok(p) => {
                if let Some(seg) = net::parse_frame(p.data, link) {
                    let conn = seg.conn;
                    sessions
                        .entry(conn)
                        .or_insert_with(|| Session::new(conn))
                        .feed(seg);
                    seen += 1;
                }
            }
            Err(_) => break,
        }
    }
    let count = sessions.len();
    let mut errors = Vec::new();
    let mut decoded = None;
    for s in sessions.values() {
        match s.decode() {
            Ok(d) => {
                decoded = Some(d);
                break;
            }
            Err(e) => errors.push(e),
        }
    }
    let dec = decoded.ok_or_else(|| {
        format!("не удалось расшифровать ни одно соединение: {}", errors.join("; "))
    })?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    fs::write(dir.join("s2c.bin"), &dec.s2c).map_err(|e| e.to_string())?;
    fs::write(dir.join("c2s.bin"), &dec.c2s).map_err(|e| e.to_string())?;
    fs::write(dir.join("session.txt"), &dec.info).map_err(|e| e.to_string())?;
    Ok((dec, seen, count))
}

pub fn make_tables(dir: &Path, cfg: &Path, dec: &Decoded) -> Result<Vec<String>, String> {
    let tables = tables::load(cfg)?;
    let mut lines = vec![format!("конфиг: {}", cfg.display())];
    for t in &tables {
        let src = if t.source == "c2s" { &dec.c2s } else { &dec.s2c };
        let rows = tables::extract(src, t);
        if rows.is_empty() {
            lines.push(format!("  {}: ничего (порог {} строк)", t.name, t.min_rows));
            continue;
        }
        let path = dir.join(format!("{}.csv", t.name));
        tables::write_csv(&path, t, &rows)?;
        lines.push(format!("  {}: {} строк -> {}", t.name, rows.len(), path.display()));
    }
    Ok(lines)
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
