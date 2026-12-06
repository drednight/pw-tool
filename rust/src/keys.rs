// Ключи GNET, сохранённые после успешного рукопожатия.
// Позволяют расшифровывать последующие записи без рукопожатия.
//
// Ключи копятся в ОДНОМ файле `PWtool\Ключи\keys.txt`. Кэш не ограничен
// фиксированным числом записей: каждое новое соединение (и каждый новый
// сервер при переходе с сервера на сервер) добавляет свою строку, старые
// не вытесняются. Совпадающие по соединению записи обновляются на месте.
//
// ФОРМАТ — обычный текст, одна строка на соединение:
//
//   conn=10.0.0.1:5000-10.0.0.2:29000|kc=<32 hex>|ks=<32 hex>|cs=1234|ss=5678
//
// Почему текст, а не JSON/бинарник/SQLite:
//   * файл маленький (одна строка на сервер) — выигрыш в размере нулевой;
//   * его можно открыть блокнотом, грепнуть и починить руками;
//   * ключи нужны на ДРУГИХ машинах: анализ чужих .pcap часто делают не там,
//     где играли. Шифрование привязало бы файл к учётной записи Windows и
//     сломало бы перенос;
//   * файл лежит в папке данных, которая не попадает в git (в старой истории
//     репозитория он остался — там он больше не нужен).
//
// Строки, начинающиеся с `#`, — комментарии, они игнорируются. Первая строка
// файла — заголовок с версией формата, чтобы при следующем изменении старые
// копии читались без сюрпризов.
//
// Для совместимости при чтении дополнительно просматриваются старые копии
// `keys.txt` рядом с программой и в `PWtool\`, и `keys.txt` в текущей папке;
// при сохранении всё сливается в канонический файл. Новые ключи, появившиеся
// на диске (другой сервер, другая сессия, другая копия программы),
// подхватываются автоматически при каждой загрузке.

use std::collections::HashMap;
use std::env;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use crate::net::ConnKey;

#[derive(Clone)]
pub struct CachedKey {
    pub conn: ConnKey,
    pub key_c: [u8; 16],
    pub key_s: [u8; 16],
    pub cli_seq: u32,
    pub srv_seq: u32,
    /// Отпечаток сервера: строка `адрес:порт`, к которому шло подключение.
    ///
    /// Нужен, чтобы при смене сервера старый ключ не применялся молча: у
    /// другого сервера другой ключ, и подстановка чужого ключа даёт мусор
    /// вместо данных. Пустая строка — отпечаток неизвестен (старый формат).
    pub server: String,
}

impl CachedKey {
    /// Отпечаток сервера, если известен; иначе — адрес из соединения.
    pub fn server_id(&self) -> String {
        if self.server.is_empty() {
            format!("{}:{}", Ipv4Addr::from(self.conn.dst), self.conn.dport)
        } else {
            self.server.clone()
        }
    }
}

/// Заголовок файла ключей: версия формата и пояснение полей.
const HEADER: &str = "# PWtool keys v1 | conn=IP:порт-IP:порт | kc,ks=ключ по 16 байт (hex) | cs,ss=счётчики пакетов | srv=отпечаток сервера (необязательно)";

/// Канонический файл ключей.
pub fn path() -> PathBuf {
    crate::workspace::keys_file()
}

/// Все места, где могут лежать ключи (канонический файл — первым).
fn all_paths() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = vec![path()];
    let mut push = |p: PathBuf| {
        if !out.iter().any(|x| x == &p) {
            out.push(p);
        }
    };
    // Старое расположение рядом с программой...
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            push(dir.join("keys.txt"));
            push(dir.join("PWtool").join("keys.txt"));
            push(
                dir.join(crate::workspace::DIR_NAME)
                    .join(crate::workspace::KEYS_NAME),
            );
        }
    }
    // ...и в текущей папке.
    if let Ok(cwd) = env::current_dir() {
        push(cwd.join("keys.txt"));
        push(cwd.join("PWtool").join("keys.txt"));
    }
    out
}

/// Ключ соединения как строка для слияния дубликатов.
fn conn_id(c: &ConnKey) -> String {
    format!(
        "{}:{}-{}:{}",
        Ipv4Addr::from(c.src),
        c.sport,
        Ipv4Addr::from(c.dst),
        c.dport
    )
}

/// Загрузить все ключи из всех известных файлов, слить по соединению.
///
/// Если одно и то же соединение встречается в нескольких файлах, побеждает
/// запись из канонического файла (он идёт первым); внутри файла — последняя.
pub fn load() -> Vec<CachedKey> {
    let mut by_conn: HashMap<String, CachedKey> = HashMap::new();
    let mut order: Vec<String> = Vec::new();
    for p in all_paths() {
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        for key in parse(&text) {
            let id = conn_id(&key.conn);
            if !by_conn.contains_key(&id) {
                order.push(id.clone());
            }
            // первый файл в списке выигрывает: не перезатираем уже взятое
            by_conn.entry(id).or_insert(key);
        }
    }
    // Порядок стабилен: как впервые встретили.
    order
        .into_iter()
        .filter_map(|id| by_conn.remove(&id))
        .collect()
}

/// Сформировать переносимый файл ключей только для соединений этой записи.
/// `connections` использует строку `conn=...` из существующего формата.
pub fn export_for_connections(connections: &[String]) -> (String, usize) {
    let wanted: std::collections::HashSet<String> = connections.iter().cloned().collect();
    let selected: Vec<CachedKey> = load()
        .into_iter()
        .filter(|key| wanted.contains(&conn_id(&key.conn)))
        .collect();
    let mut text = format!("{}\n", HEADER);
    text.push_str("# Ключи только для соединений, вошедших в эту запись.\n");
    for key in &selected {
        text.push_str(&render(key));
        text.push('\n');
    }
    if selected.is_empty() {
        text.push_str("# Ключ не получен: запись могла начаться после рукопожатия.\n");
    }
    (text, selected.len())
}

/// Импортировать переносимый файл ключей, не перезаписывая остальные записи.
pub fn import_file(path: &Path) -> Result<usize, String> {
    let text = fs::read_to_string(path)
        .map_err(|e| format!("не удалось прочитать {}: {}", path.display(), e))?;
    let imported = parse(&text);
    if imported.is_empty() {
        return Err(format!("в {} не найдено корректных ключей", path.display()));
    }
    let count = imported.len();
    for key in &imported {
        save(key)?;
    }
    Ok(count)
}

fn parse(text: &str) -> Vec<CachedKey> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            // Комментарий или пустая строка — не запись.
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            let mut conn = None;
            let (mut kc, mut ks) = ([0u8; 16], [0u8; 16]);
            let (mut cs, mut ss) = (0u32, 0u32);
            let mut server = String::new();
            let mut complete = false;
            for part in line.split('|') {
                let (k, v) = part.split_once('=')?;
                match k {
                    "conn" => {
                        let (left, right) = v.split_once('-')?;
                        let (a, sp) = left.split_once(':')?;
                        let (b, dp) = right.split_once(':')?;
                        conn = Some(ConnKey {
                            src: u32::from(a.parse::<Ipv4Addr>().ok()?),
                            sport: sp.parse().ok()?,
                            dst: u32::from(b.parse::<Ipv4Addr>().ok()?),
                            dport: dp.parse().ok()?,
                        });
                    }
                    "kc" => {
                        hex16(v, &mut kc)?;
                        complete = true;
                    }
                    "ks" => {
                        hex16(v, &mut ks)?;
                        complete = true;
                    }
                    "cs" => {
                        cs = v.parse().ok()?;
                        complete = true;
                    }
                    "ss" => {
                        ss = v.parse().ok()?;
                        complete = true;
                    }
                    "srv" => {
                        server = v.trim().to_string();
                    }
                    _ => {}
                }
            }
            let conn = conn?;
            if complete {
                Some(CachedKey {
                    conn,
                    key_c: kc,
                    key_s: ks,
                    cli_seq: cs,
                    srv_seq: ss,
                    server,
                })
            } else {
                None
            }
        })
        .collect()
}

fn render(key: &CachedKey) -> String {
    let c = key.conn;
    let mut out = format!(
        "conn={}:{}-{}:{}|kc={}|ks={}|cs={}|ss={}",
        Ipv4Addr::from(c.src),
        c.sport,
        Ipv4Addr::from(c.dst),
        c.dport,
        hex(&key.key_c),
        hex(&key.key_s),
        key.cli_seq,
        key.srv_seq,
    );
    if !key.server.is_empty() {
        out.push_str(&format!("|srv={}", key.server));
    }
    out
}

/// Сохранить ключ. Обновляет запись того же соединения, ничего не вытесняет,
/// сливает старые копии в канонический файл. Без ограничения на число ключей.
pub fn save(key: &CachedKey) -> Result<(), String> {
    let canonical = path();
    let id = conn_id(&key.conn);
    if let Some(dir) = canonical.parent() {
        let _ = fs::create_dir_all(dir);
    }

    // КРОСС-ПРОЦЕССНАЯ защита: несколько окон pwtool + несколько игровых окон
    // пишут один keys.txt. Лок-файл + повторное чтение ВНУТРИ лока + атомарная
    // запись через rename => новые ключи не теряются и файл не бьётся.
    let _lock = acquire_lock(&canonical)?;

    // Сначала собрать всё, что есть (канонический файл читаем ЗАНОВО внутри лока
    // + старые копии), чтобы слить с тем, что уже записали другие процессы...
    let mut merged: Vec<CachedKey> = Vec::new();
    for p in all_paths() {
        if let Ok(text) = fs::read_to_string(&p) {
            for k in parse(&text) {
                if !merged.iter().any(|m| conn_id(&m.conn) == conn_id(&k.conn)) {
                    merged.push(k);
                }
            }
        }
    }
    // ...заменить/добавить запись этого соединения...
    if let Some(existing) = merged.iter_mut().find(|m| conn_id(&m.conn) == id) {
        *existing = key.clone();
    } else {
        merged.push(key.clone());
    }

    let mut body = String::new();
    body.push_str(HEADER);
    body.push('\n');
    for k in &merged {
        body.push_str(&render(k));
        body.push('\n');
    }
    write_atomic(&canonical, body.as_bytes()).map_err(|e| e.to_string())
}

/// Простой межпроцессный лок: файл `keys.txt.lock`, создание с `create_new`.
/// Ждём снятия, но не виснем (снимаем «зависший» лок по таймауту).
struct Lock(PathBuf);
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn acquire_lock(canonical: &Path) -> Result<Lock, String> {
    let lock = canonical.with_extension("txt.lock");
    let start = std::time::Instant::now();
    loop {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = writeln!(
                    f,
                    "pid={} time={}",
                    std::process::id(),
                    crate::time::now_unix()
                );
                return Ok(Lock(lock));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                // зависший лок старше 10 с — снимаем
                if start.elapsed() > std::time::Duration::from_secs(10) {
                    let _ = fs::remove_file(&lock);
                }
                if start.elapsed() > std::time::Duration::from_secs(15) {
                    return Err("не удалось получить лок keys.txt".into());
                }
                std::thread::sleep(std::time::Duration::from_millis(15));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// Атомарная запись: temp-файл в той же папке + rename.
fn write_atomic(target: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = target.with_extension(format!("txt.tmp.{}", std::process::id()));
    fs::write(&tmp, data)?;
    // Windows: rename поверх существующего; если не вышло — перезаписать.
    match fs::rename(&tmp, target) {
        Ok(()) => Ok(()),
        Err(_) => {
            fs::write(target, data)?;
            let _ = fs::remove_file(&tmp);
            Ok(())
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn hex16(s: &str, out: &mut [u8; 16]) -> Option<()> {
    if s.len() != 32 {
        return None;
    }
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> CachedKey {
        CachedKey {
            conn: ConnKey {
                src: u32::from(Ipv4Addr::new(10, 0, 0, 1)),
                sport: 5000,
                dst: u32::from(Ipv4Addr::new(10, 0, 0, 2)),
                dport: 29000,
            },
            key_c: [0xab; 16],
            key_s: [0xcd; 16],
            cli_seq: 7,
            srv_seq: 9,
            server: "10.0.0.2:29000".to_string(),
        }
    }

    #[test]
    fn server_fingerprint_is_parsed_and_kept() {
        let text = "conn=10.0.0.1:5000-10.0.0.2:29000|kc=abababababababababababababababab|\
                    ks=cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd|cs=1|ss=2|srv=10.0.0.2:29000\n";
        let keys = parse(text);
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].server, "10.0.0.2:29000");
        assert_eq!(keys[0].server_id(), "10.0.0.2:29000");
    }

    #[test]
    fn old_key_without_fingerprint_still_reads() {
        let text = "conn=10.0.0.1:5000-10.0.0.2:29000|kc=abababababababababababababababab|\
                    ks=cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd|cs=1|ss=2\n";
        let keys = parse(text);
        assert_eq!(keys.len(), 1);
        assert!(keys[0].server.is_empty());
        // Отпечаток неизвестен — берём адрес из соединения.
        assert_eq!(keys[0].server_id(), "10.0.0.2:29000");
    }

    #[test]
    fn render_includes_fingerprint() {
        let line = render(&key());
        assert!(line.contains("srv=10.0.0.2:29000"));
    }

    #[test]
    fn header_and_comments_are_ignored_when_parsing() {
        let text = format!("{}\n# просто комментарий\n\n{}\n", HEADER, render(&key()));
        let parsed = parse(&text);
        assert_eq!(parsed.len(), 1, "должна остаться одна запись");
        assert_eq!(parsed[0].cli_seq, 7);
        assert_eq!(parsed[0].srv_seq, 9);
        assert_eq!(parsed[0].key_c, [0xab; 16]);
    }

    #[test]
    fn round_trip_keeps_connection_and_keys() {
        let k = key();
        let parsed = parse(&render(&k));
        assert_eq!(parsed.len(), 1);
        assert_eq!(conn_id(&parsed[0].conn), conn_id(&k.conn));
        assert_eq!(parsed[0].key_s, [0xcd; 16]);
    }

    #[test]
    fn broken_lines_are_skipped_not_fatal() {
        let text = format!("{}\nерунда\nconn=|||\n{}\n", HEADER, render(&key()));
        let parsed = parse(&text);
        assert_eq!(
            parsed.len(),
            1,
            "битые строки пропускаются, хорошая читается"
        );
    }
}
