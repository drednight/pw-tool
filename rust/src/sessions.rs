// Единая модель записи: папка сессии и всё, что в ней лежит.
//
// Зачем этот модуль: раньше результаты разбросаны по разным папкам
// (`Записи`, `История гильдии`, `Разбор боя`, `Снимки`), а разные вкладки
// показывали разные источники. Теперь у каждой записи есть одна папка, а
// внутри неё — строго одинаковый набор файлов:
//
//   <корень>\PWtool\Записи\2026-11-27_18-30-00\
//     описание.txt        <- что это за запись (человеческий текст)
//     запись.pcap         <- исходный трафик (порт 29000)
//     live.log            <- журнал живого захвата (если был)
//     session.txt         <- ключи сеанса и статистика
//     s2c.bin / c2s.bin   <- расшифрованные потоки (основная сессия)
//     s2c_time.csv        <- привязка смещения потока ко времени
//     connections\        <- каждое TCP-соединение отдельно
//     таблицы\            <- CSV, собранные из этого потока
//     разборы\            <- отчёты по этой записи (MD/CSV/PDF)
//     dump\               <- полный дамп без потерь
//
// Модуль умеет три вещи:
//   1. найти все записи и показать, что в них есть;
//   2. привести старую папку к новому виду (миграция);
//   3. посчитать покрытие расшифровки в процентах по понятным категориям.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::workspace;

/// Имя исходной записи трафика внутри папки сессии.
pub const RAW_PCAP: &str = "запись.pcap";
/// Имя человеческого описания записи.
pub const DESCRIPTION: &str = "описание.txt";
/// Имя журнала живого захвата.
pub const LIVE_LOG: &str = "live.log";
/// Имя файла с ключами и статистикой сессии.
pub const SESSION_TXT: &str = "session.txt";
/// Имя расшифрованного потока от сервера к клиенту.
pub const S2C: &str = "s2c.bin";
/// Имя расшифрованного потока от клиента к серверу.
pub const C2S: &str = "c2s.bin";
/// Имя карты «смещение в s2c → секунды от начала записи».
pub const TIME_MAP: &str = "s2c_time.csv";
/// Найти исходную запись трафика в папке сессии.
///
/// Обычно это `запись.pcap`, но записи, сделанные другими программами или
/// переименованные вручную, лежат под другим именем — берём первый
/// подходящий `.pcap`/`.pcapng`, если канонического файла нет.
pub fn find_pcap(dir: &Path) -> Option<PathBuf> {
    let canonical = dir.join(RAW_PCAP);
    if canonical.is_file() {
        return Some(canonical);
    }
    let mut found: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if !p.is_file() {
                continue;
            }
            let ok = p
                .extension()
                .map(|x| {
                    let x = x.to_string_lossy().to_lowercase();
                    x == "pcap" || x == "pcapng"
                })
                .unwrap_or(false);
            if ok {
                found.push(p);
            }
        }
    }
    // Сначала самый свежий: он обычно и есть та запись, которую смотрели.
    found.sort_by_key(|p| {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    found.pop()
}

/// Папка с таблицами сессии.
pub const TABLES_DIR: &str = "таблицы";
/// Папка с отчётами по сессии.
pub const REPORTS_DIR: &str = "разборы";
/// Папка с полным дампом.
pub const DUMP_DIR: &str = "dump";
/// Папка с отдельными соединениями.
pub const CONNECTIONS_DIR: &str = "connections";
/// Имя файла со сводкой покрытия расшифровки.
pub const COVERAGE_MD: &str = "покрытие.md";

/// Что лежит в папке записи. Используется для описания и миграции.
#[derive(Clone, Debug, Default)]
pub struct Contents {
    /// Есть исходный pcap.
    pub pcap: bool,
    /// Есть расшифрованные потоки.
    pub streams: bool,
    /// Есть файл с ключами и статистикой.
    pub session_txt: bool,
    /// Есть журнал живого захвата.
    pub live_log: bool,
    /// Есть полный дамп.
    pub dump: bool,
    /// Есть отдельные соединения.
    pub connections: bool,
    /// Есть таблицы (в любом виде: в корне или в `таблицы\`).
    pub tables: bool,
    /// Есть отчёты (в `разборы\` или в корне).
    pub reports: bool,
    /// Есть описание.
    pub description: bool,
}

impl Contents {
    /// Собрать описание содержимого папки.
    pub fn scan(dir: &Path) -> Self {
        let file = |name: &str| dir.join(name).is_file();
        let dir_ok = |name: &str| dir.join(name).is_dir();
        let mut c = Contents {
            pcap: file(RAW_PCAP),
            streams: file(S2C),
            session_txt: file(SESSION_TXT),
            live_log: file(LIVE_LOG),
            dump: dir_ok(DUMP_DIR),
            connections: dir_ok(CONNECTIONS_DIR),
            description: file(DESCRIPTION),
            ..Default::default()
        };
        c.tables = dir_ok(TABLES_DIR) || has_csv(dir);
        c.reports = dir_ok(REPORTS_DIR) || has_md(dir);
        c
    }

    /// Главное, ради чего запись и делалась: расшифрованные потоки.
    pub fn is_decoded(&self) -> bool {
        self.streams
    }

    /// Короткое имя состояния для интерфейса.
    pub fn state(&self) -> &'static str {
        if self.is_decoded() {
            "расшифровано"
        } else if self.pcap {
            "только запись"
        } else {
            "пусто"
        }
    }
}

fn has_csv(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("csv"))
            .unwrap_or(false)
    })
}

fn has_md(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.path()
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("md"))
            .unwrap_or(false)
    })
}

/// Одна запись трафика: папка и её содержимое.
#[derive(Clone, Debug)]
pub struct Session {
    /// Папка записи.
    pub dir: PathBuf,
    /// Имя папки (дата и время записи).
    pub name: String,
    /// Что внутри.
    pub contents: Contents,
    /// Размер папки в байтах.
    pub size: u64,
}

impl Session {
    /// Короткое читаемое имя: дата и время записи.
    pub fn title(&self) -> String {
        let (y, mo, d, h, mi, _) = crate::time::parts(parse_stamp(&self.name).unwrap_or(0));
        format!("{:04}-{:02}-{:02} {:02}:{:02}", y, mo, d, h, mi)
    }

    /// Папка с таблицами этой записи.
    pub fn tables_dir(&self) -> PathBuf {
        self.dir.join(TABLES_DIR)
    }

    /// Папка с отчётами по этой записи.
    pub fn reports_dir(&self) -> PathBuf {
        self.dir.join(REPORTS_DIR)
    }

    /// Папка с полным дампом.
    pub fn dump_dir(&self) -> PathBuf {
        self.dir.join(DUMP_DIR)
    }

    /// Исходная запись трафика, если она есть.
    pub fn pcap(&self) -> Option<PathBuf> {
        let p = self.dir.join(RAW_PCAP);
        if p.is_file() {
            Some(p)
        } else {
            None
        }
    }
}

/// Разобрать имя папки вида `2026-11-27_18-30-00` в время (секунды с эпохи).
fn parse_stamp(name: &str) -> Option<i64> {
    let bytes: Vec<&str> = name.split('_').collect();
    if bytes.len() < 2 {
        return None;
    }
    let date: Vec<&str> = bytes[0].split('-').collect();
    let time: Vec<&str> = bytes[1].split('-').collect();
    if date.len() != 3 || time.len() != 3 {
        return None;
    }
    let y: i64 = date[0].parse().ok()?;
    let mo: i64 = date[1].parse().ok()?;
    let d: i64 = date[2].parse().ok()?;
    let h: i64 = time[0].parse().ok()?;
    let mi: i64 = time[1].parse().ok()?;
    let s: i64 = time[2].parse().ok()?;
    // Считаем время как UTC: для сортировки и подписей это не важно, а
    // календарные вычисления без chrono делать нечем.
    let days = days_from_civil(y, mo, d);
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

/// Дней с 1970-01-01 до указанной даты (алгоритм Howard Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Размер папки вместе с содержимым.
fn dir_size(dir: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    for e in rd.flatten() {
        let Ok(meta) = e.metadata() else {
            continue;
        };
        if meta.is_dir() {
            total += dir_size(&e.path());
        } else {
            total += meta.len();
        }
    }
    total
}

/// Найти все записи в папке `Записи`.
pub fn list() -> Vec<Session> {
    list_in(&workspace::recordings())
}

/// Найти все записи в указанной папке.
pub fn list_in(base: &Path) -> Vec<Session> {
    let Ok(rd) = fs::read_dir(base) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let name = e.file_name().to_string_lossy().into_owned();
        let contents = Contents::scan(&dir);
        if !contents.pcap && !contents.streams && !contents.live_log {
            // Папка без записи и без расшифровки — не запись (например,
            // пустая папка от прерванной операции).
            continue;
        }
        out.push(Session {
            size: dir_size(&dir),
            dir,
            name,
            contents,
        });
    }
    // Новые сверху: удобнее открывать последнюю запись.
    out.sort_by(|a, b| b.name.cmp(&a.name));
    out
}

/// Что изменилось при миграции.
#[derive(Clone, Debug, Default)]
pub struct Migration {
    /// Папки, которые приведены к новому виду.
    pub folders: Vec<String>,
    /// Файлы, перемещённые в подпапки.
    pub moved: Vec<String>,
    /// Замечания: что не удалось привести.
    pub notes: Vec<String>,
}

impl Migration {
    /// Есть ли что делать.
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.moved.is_empty() && self.notes.is_empty()
    }

    /// Короткое описание для журнала.
    pub fn summary(&self) -> String {
        format!(
            "приведено папок: {}, перемещено файлов: {}, замечаний: {}",
            self.folders.len(),
            self.moved.len(),
            self.notes.len()
        )
    }
}

/// Привести папки записей к единой структуре.
///
/// Что делается:
///   * `clan.csv`, `guilds.csv` и прочие CSV из корня → `таблицы\`;
///   * отчёты `*.md` / `*.pdf` из корня → `разборы\`;
///   * если папки `таблицы\` или `разборы\` нет — она создаётся;
///   * `описание.txt` дописывается, если его нет.
pub fn migrate_all() -> Migration {
    migrate_in(&workspace::recordings())
}

/// Миграция в указанной папке записей.
pub fn migrate_in(base: &Path) -> Migration {
    let mut m = Migration::default();
    let Ok(rd) = fs::read_dir(base) else {
        return m;
    };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let name = dir
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let before = Contents::scan(&dir);
        if before.pcap || before.streams || before.live_log {
            let changed = migrate_one(&dir, &mut m);
            if changed {
                m.folders.push(name);
            }
        }
    }
    m
}

/// Привести одну папку к новому виду. Возвращает true, если что-то изменилось.
fn migrate_one(dir: &Path, m: &mut Migration) -> bool {
    let mut changed = false;
    let tables = dir.join(TABLES_DIR);
    let reports = dir.join(REPORTS_DIR);

    // 1) CSV из корня → таблицы\
    let root_csv: Vec<PathBuf> = list_by_ext(dir, "csv");
    if !root_csv.is_empty() {
        let _ = fs::create_dir_all(&tables);
        for f in root_csv {
            // s2c_time.csv — карта времени, она остаётся в корне рядом с потоками.
            if f.file_name().and_then(|s| s.to_str()) == Some(TIME_MAP) {
                continue;
            }
            let name = match f.file_name() {
                Some(n) => n.to_string_lossy().into_owned(),
                None => continue,
            };
            let to = tables.join(&name);
            match fs::rename(&f, &to) {
                Ok(()) => {
                    changed = true;
                    m.moved.push(format!("{}/{}", dir_name(dir), name));
                }
                Err(e) => m.notes.push(format!("{}/{}: {}", dir_name(dir), name, e)),
            }
        }
    }

    // 2) отчёты из корня → разборы\
    let root_reports: Vec<PathBuf> = list_by_ext(dir, "md")
        .into_iter()
        .chain(list_by_ext(dir, "pdf"))
        .collect();
    if !root_reports.is_empty() {
        let _ = fs::create_dir_all(&reports);
        for f in root_reports {
            let name = match f.file_name() {
                Some(n) => n.to_string_lossy().into_owned(),
                None => continue,
            };
            let to = reports.join(&name);
            match fs::rename(&f, &to) {
                Ok(()) => {
                    changed = true;
                    m.moved.push(format!("{}/{}", dir_name(dir), name));
                }
                Err(e) => m.notes.push(format!("{}/{}: {}", dir_name(dir), name, e)),
            }
        }
    }

    // 3) пустые подпапки всё равно создаём — структура должна быть одинаковой.
    let _ = fs::create_dir_all(&tables);
    let _ = fs::create_dir_all(&reports);

    // 4) описание: если нет — пишем короткое.
    let desc = dir.join(DESCRIPTION);
    if !desc.is_file() {
        let body = format!(
            "PWtool — запись сессии\n=====================\n\nСоздано:   {}\nИсточник:  запись трафика (порт 29000)\n\nПапка приведена к единой структуре автоматически.\n",
            crate::time::format_stamp(crate::time::now_unix())
        );
        if let Err(e) = fs::write(&desc, body) {
            m.notes.push(format!("{}/{}: {}", dir_name(dir), DESCRIPTION, e));
        } else {
            changed = true;
        }
    }
    changed
}

fn dir_name(dir: &Path) -> String {
    dir.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn list_by_ext(dir: &Path, ext: &str) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .map(|s| s.eq_ignore_ascii_case(ext))
                    .unwrap_or(false)
        })
        .collect();
    out.sort();
    out
}

// ───────────────────────────── покрытие расшифровки ─────────────────────────────

/// Категории исходных байтов записи. Сумма `total` — это всё, что было в
/// потоке, поэтому проценты честные и складываются в 100.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Coverage {
    /// Всего байт в расшифрованных потоках.
    pub total: usize,
    /// Байт, разобранных как пакеты известного типа.
    pub known: usize,
    /// Байт пакетов с неизвестным типом (структура понятна, смысл — нет).
    pub unknown: usize,
    /// Байт, потерянных при разборе потока (пропуск синхронизации).
    pub lost: usize,
    /// Число пакетов известного типа.
    pub known_packets: usize,
    /// Число пакетов неизвестного типа.
    pub unknown_packets: usize,
    /// Число участков с потерей синхронизации.
    pub lost_spots: usize,
    /// Всего пакетов.
    pub packets: usize,
    /// Сколько разных типов пакетов встретилось.
    pub types: usize,
}

impl Coverage {
    /// Процент разобранных байт (известные + неизвестные типы — структура
    /// восстановлена, непонятно только содержимое).
    pub fn parsed_percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            (self.known + self.unknown) as f64 * 100.0 / self.total as f64
        }
    }

    /// Процент байт в известных типах пакетов.
    pub fn known_percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.known as f64 * 100.0 / self.total as f64
        }
    }

    /// Процент байт в неизвестных типах.
    pub fn unknown_percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.unknown as f64 * 100.0 / self.total as f64
        }
    }

    /// Процент потерянных байт.
    pub fn lost_percent(&self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.lost as f64 * 100.0 / self.total as f64
        }
    }

    /// Процент пакетов известного типа.
    pub fn packets_percent(&self) -> f64 {
        if self.packets == 0 {
            0.0
        } else {
            self.known_packets as f64 * 100.0 / self.packets as f64
        }
    }

    /// Главная строка для интерфейса.
    pub fn headline(&self) -> String {
        format!(
            "разобрано {:.1}% байт ({} из {}), пакетов известного типа {:.1}% ({} из {})",
            self.parsed_percent(),
            self.known + self.unknown,
            self.total,
            self.packets_percent(),
            self.known_packets,
            self.packets
        )
    }

    /// Подробный текстовый отчёт.
    pub fn report(&self) -> String {
        let mut s = String::new();
        s.push_str("# Покрытие расшифровки\n\n");
        s.push_str(&format!("Всего байт в потоках: {}\n", self.total));
        s.push_str(&format!("Всего пакетов: {}\n", self.packets));
        s.push_str(&format!("Разных типов пакетов: {}\n\n", self.types));
        s.push_str("## Что удалось разобрать\n\n");
        s.push_str(&format!(
            "- известные типы пакетов: {} байт ({:.1}%), пакетов {}\n",
            self.known,
            self.known_percent(),
            self.known_packets
        ));
        s.push_str(&format!(
            "- неизвестный тип пакета: {} байт ({:.1}%), пакетов {}\n",
            self.unknown,
            self.unknown_percent(),
            self.unknown_packets
        ));
        s.push_str(&format!(
            "- потеряно (пропуск синхронизации): {} байт ({:.1}%), участков {}\n\n",
            self.lost,
            self.lost_percent(),
            self.lost_spots
        ));
        s.push_str(&format!(
            "Итог: разобрано {:.1}% байт, {:.1}% пакетов известного типа.\n",
            self.parsed_percent(),
            self.packets_percent()
        ));
        s.push_str(
            "\nНеизвестный тип пакета — это не потеря: заголовок и длина восстановлены, \
             непонятен только смысл содержимого. Такие байты помечены в `dump\\gnet_types.csv` \
             колонкой «известен» = 0; их смысл можно разобрать позже, добавив описание типа.\n",
        );
        s
    }

    /// CSV с покрытием по каждому потоку.
    pub fn csv_rows(&self) -> (Vec<String>, Vec<Vec<String>>) {
        let header: Vec<String> = [
            "показатель",
            "байты",
            "процент",
            "пакеты",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let rows = vec![
            vec![
                "известный тип пакета".to_string(),
                self.known.to_string(),
                format!("{:.2}", self.known_percent()),
                self.known_packets.to_string(),
            ],
            vec![
                "неизвестный тип пакета".to_string(),
                self.unknown.to_string(),
                format!("{:.2}", self.unknown_percent()),
                self.unknown_packets.to_string(),
            ],
            vec![
                "потеряно".to_string(),
                self.lost.to_string(),
                format!("{:.2}", self.lost_percent()),
                self.lost_spots.to_string(),
            ],
            vec![
                "всего".to_string(),
                self.total.to_string(),
                "100.00".to_string(),
                self.packets.to_string(),
            ],
        ];
        (header, rows)
    }
}

/// Посчитать покрытие по расшифрованным потокам.
///
/// `known_type` отвечает, знаем ли мы смысл этого типа пакета; без него
/// неизвестные типы не отделить от известных.
pub fn coverage_of(s2c: &[u8], c2s: &[u8], known_type: impl Fn(u32) -> bool) -> Coverage {
    let mut c = Coverage::default();
    for buf in [s2c, c2s] {
        let scan = crate::gnet::scan(buf);
        c.total += buf.len();
        c.packets += scan.packets.len();
        c.known += scan.covered;
        c.lost += scan.lost();
        c.lost_spots += scan.gaps.len();
        let mut kinds: BTreeMap<u32, usize> = BTreeMap::new();
        for p in &scan.packets {
            *kinds.entry(p.kind).or_insert(0) += 1;
        }
        c.types += kinds.len();
        for (kind, count) in kinds {
            if known_type(kind) {
                c.known_packets += count;
            } else {
                c.unknown_packets += count;
            }
        }
    }
    // Байты пакетов неизвестных типов считаем отдельно: `covered` включает
    // и те, и другие, поэтому вычитаем известные.
    let known_bytes = known_bytes(s2c, c2s, known_type);
    c.unknown = c.known.saturating_sub(known_bytes);
    c.known = known_bytes;
    c
}

/// Сумма байт пакетов известных типов.
fn known_bytes(s2c: &[u8], c2s: &[u8], known_type: impl Fn(u32) -> bool) -> usize {
    let mut total = 0usize;
    for buf in [s2c, c2s] {
        let scan = crate::gnet::scan(buf);
        for p in &scan.packets {
            if known_type(p.kind) {
                total += p.len + (p.body - p.offset);
            }
        }
    }
    total
}

/// Покрытие по папке записи: читает s2c.bin/c2s.bin и считает.
pub fn coverage_in(dir: &Path) -> Option<Coverage> {
    let s2c = fs::read(dir.join(S2C)).ok()?;
    let c2s = fs::read(dir.join(C2S)).unwrap_or_default();
    Some(coverage_of(&s2c, &c2s, crate::dump::known_type))
}

/// Сохранить покрытие в папку записи: `покрытие.md` и `покрытие.csv`.
pub fn save_coverage(dir: &Path, c: &Coverage) -> Result<(PathBuf, PathBuf), String> {
    let _ = fs::create_dir_all(dir);
    let md = dir.join(COVERAGE_MD);
    fs::write(&md, c.report()).map_err(|e| e.to_string())?;
    let csv_path = dir.join("покрытие.csv");
    let (header, rows) = c.csv_rows();
    crate::csv::write(&csv_path, &header, &rows)?;
    Ok((md, csv_path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_parsed_to_days() {
        // 1970-01-01 = 0 дней.
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        // 2026-11-27 — проверяем, что разница положительная и ровная.
        assert_eq!(days_from_civil(2026, 11, 27) - days_from_civil(2026, 11, 26), 1);
        assert_eq!(days_from_civil(2026, 1, 1) - days_from_civil(2025, 12, 31), 1);
    }

    #[test]
    fn parse_stamp_reads_name() {
        let v = parse_stamp("2026-11-27_18-30-00").unwrap();
        let days = v / 86_400;
        assert_eq!(days_from_civil(2026, 11, 27), days);
        assert_eq!(v % 86_400, 18 * 3600 + 30 * 60);
        assert!(parse_stamp("не дата").is_none());
    }

    #[test]
    fn coverage_percentages() {
        let mut c = Coverage {
            total: 100,
            known: 60,
            unknown: 20,
            lost: 20,
            known_packets: 6,
            unknown_packets: 2,
            lost_spots: 1,
            packets: 8,
            types: 4,
        };
        assert!((c.parsed_percent() - 80.0).abs() < 0.01);
        assert!((c.known_percent() - 60.0).abs() < 0.01);
        assert!((c.unknown_percent() - 20.0).abs() < 0.01);
        assert!((c.lost_percent() - 20.0).abs() < 0.01);
        c.total = 0;
        assert_eq!(c.parsed_percent(), 0.0);
    }

    #[test]
    fn contents_scan_finds_nothing_in_empty_dir() {
        let dir = std::env::temp_dir().join(format!("pwtool_sess_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let c = Contents::scan(&dir);
        assert!(!c.pcap);
        assert!(!c.is_decoded());
        assert_eq!(c.state(), "пусто");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_moves_csv_into_tables() {
        let base = std::env::temp_dir().join(format!("pwtool_mig_test_{}", std::process::id()));
        let dir = base.join("2026-11-27_18-30-00");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("clan.csv"), "a;b\n1;2\n").unwrap();
        fs::write(dir.join(RAW_PCAP), "x").unwrap();
        let m = migrate_in(&base);
        assert!(!m.folders.is_empty());
        assert!(dir.join(TABLES_DIR).join("clan.csv").is_file());
        assert!(!dir.join("clan.csv").exists());
        assert!(dir.join(TABLES_DIR).is_dir());
        assert!(dir.join(REPORTS_DIR).is_dir());
        assert!(dir.join(DESCRIPTION).is_file());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn list_finds_sessions_only() {
        let base = std::env::temp_dir().join(format!("pwtool_list_test_{}", std::process::id()));
        let good = base.join("2026-11-27_18-30-00");
        let empty = base.join("2026-11-27_18-31-00");
        fs::create_dir_all(&good).unwrap();
        fs::create_dir_all(&empty).unwrap();
        fs::write(good.join(RAW_PCAP), "x").unwrap();
        let list = list_in(&base);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "2026-11-27_18-30-00");
        assert_eq!(list[0].contents.state(), "только запись");
        let _ = fs::remove_dir_all(&base);
    }
}
