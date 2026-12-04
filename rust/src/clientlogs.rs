// Логи игрового клиента elementclient — только чтение.
//
// Зачем: у клиента есть свои журналы (`logs\*.log`, `userdata\FightStat`).
// Они не заменяют захват трафика (серверных команд там нет), но дают
// полезные подтверждения: боевую статистику, задания, дамп чата.
//
// Важно:
//   * ничего не пишем в папку игры и не трогаем процесс;
//   * файлы открываются с FILE_SHARE_READ|WRITE|DELETE — клиент продолжает
//     писать, а мы читаем хвост;
//   * свои снимки складываем в `PWtool\Снимки\Логи клиента\`.
//
// Расположение клиента ищется так: переменная PWTOOL_CLIENT_DIR, сохранённый
// путь `PWtool\client_path.txt`, запущенный process elementclient*.exe,
// затем типовые папки установки на локальных дисках.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::workspace;

/// Магия файла FightStat.
pub const FIGHT_MAGIC: i64 = 324_157;

/// Сколько файлов FightStat показываем в списке.
const FIGHT_LIMIT: usize = 20;
/// Сколько логов показываем в списке.
const LOG_LIMIT: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Text,
    FightStat,
    Binary,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Text => "LOG",
            Kind::FightStat => "FIGHT",
            Kind::Binary => "BIN",
        }
    }
}

/// Один источник в списке: файл лога или бой клиента.
#[derive(Clone, Debug)]
pub struct Source {
    pub id: String,
    pub title: String,
    pub path: PathBuf,
    pub kind: Kind,
    pub size: u64,
    pub modified: i64,
}

/// Найденная папка клиента (`...\element`).
#[derive(Clone, Debug)]
pub struct ClientDir {
    pub element: PathBuf,
    /// Откуда узнали путь — показываем в интерфейсе.
    pub origin: String,
}

impl ClientDir {
    pub fn logs(&self) -> PathBuf {
        self.element.join("logs")
    }

    pub fn fightstat(&self) -> PathBuf {
        self.element.join("userdata").join("FightStat")
    }
}

/// Проверить конкретную папку (ручной ввод) и вернуть ClientDir.
pub fn detect_from_path(path: &Path) -> Option<ClientDir> {
    dir_from(path, "указан вручную")
}

/// Открыть папку клиента в проводнике.
pub fn open_in_explorer(dir: &ClientDir) -> Result<(), String> {
    crate::actions::open_folder(&dir.element)
}

/// Файл с путём, который пользователь выбрал или который нашли автоматически.
pub fn setting_path() -> PathBuf {
    workspace::data_file(
        &workspace::settings_dir(),
        "client_path.txt",
        &[workspace::root().join("client_path.txt")],
    )
}

/// Запомнить папку клиента, чтобы не искать её каждый раз.
pub fn remember(dir: &ClientDir) -> Result<(), String> {
    let path = setting_path();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(&path, format!("{}\n", dir.element.display())).map_err(|e| e.to_string())
}

fn modified_unix(meta: &fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Проверить, что папка похожа на `element`: есть `logs` или `userdata\FightStat`.
fn is_element_dir(p: &Path) -> bool {
    p.join("logs").is_dir() || p.join("userdata").join("FightStat").is_dir()
}

/// Из пути к exe/папке получить папку `element`.
fn dir_from(path: &Path, origin: &str) -> Option<ClientDir> {
    let mut start = path.to_path_buf();
    if start.is_file() {
        start = start.parent()?.to_path_buf();
    }
    // exe обычно лежит в element\x64 или element\bin — поднимаемся на пару уровней.
    for _ in 0..3 {
        if is_element_dir(&start) {
            return Some(ClientDir {
                element: start,
                origin: origin.to_string(),
            });
        }
        start = start.parent()?.to_path_buf();
    }
    None
}

/// Запущенный elementclient*.exe: полный путь через Toolhelp +
/// QueryFullProcessImageNameW. Не требует VM_READ, поэтому работает и для
/// защищённого 64-битного клиента.
#[cfg(windows)]
fn running_client_exe() -> Option<PathBuf> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut pid = None;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let exe = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
                if exe.starts_with("elementclient") {
                    pid = Some(entry.th32ProcessID);
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        let pid = pid?;
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }
}

#[cfg(not(windows))]
fn running_client_exe() -> Option<PathBuf> {
    None
}

/// Типовые места установки на локальных дисках. Без глубокого обхода:
/// проверяются только известные варианты на каждом существующем диске.
fn common_dirs() -> Vec<PathBuf> {
    const SUFFIXES: [&str; 6] = [
        r"PW\Perfect World\element",
        r"Perfect World\element",
        r"Games\Perfect World\element",
        r"Program Files\Perfect World\element",
        r"Program Files (x86)\Perfect World\element",
        r"PW\element",
    ];
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let root = PathBuf::from(format!("{}:\\", letter as char));
        if !root.exists() {
            continue;
        }
        for suffix in SUFFIXES {
            out.push(root.join(suffix));
        }
    }
    out
}

/// Найти клиент. Ничего не пишет на диск.
pub fn detect() -> Option<ClientDir> {
    if let Some(p) = std::env::var_os("PWTOOL_CLIENT_DIR") {
        if let Some(dir) = dir_from(Path::new(&p), "переменная PWTOOL_CLIENT_DIR") {
            return Some(dir);
        }
    }
    if let Ok(text) = fs::read_to_string(setting_path()) {
        if let Some(line) = text.lines().map(str::trim).find(|l| !l.is_empty()) {
            if let Some(dir) = dir_from(Path::new(line), "сохранённый путь") {
                return Some(dir);
            }
        }
    }
    if let Some(exe) = running_client_exe() {
        if let Some(dir) = dir_from(&exe, "запущенный клиент") {
            return Some(dir);
        }
    }
    for cand in common_dirs() {
        if let Some(dir) = dir_from(&cand, "типовая папка установки") {
            return Some(dir);
        }
    }
    None
}

/// Список источников: логи клиента и последние бои FightStat.
pub fn sources(dir: &ClientDir) -> Vec<Source> {
    let mut logs = Vec::new();
    if let Ok(entries) = fs::read_dir(dir.logs()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_lowercase();
            let kind = if lower.ends_with(".bin") {
                Kind::Binary
            } else if lower.ends_with(".log") {
                Kind::Text
            } else {
                continue;
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            logs.push(Source {
                id: name.clone(),
                title: name,
                path,
                kind,
                size: meta.len(),
                modified: modified_unix(&meta),
            });
        }
    }
    // Сначала важные журналы, внутри группы — свежие.
    let priority = |s: &Source| -> u8 {
        let n = s.title.to_lowercase();
        if n.starts_with("ec_64") {
            0
        } else if n.starts_with("tasks.log") {
            1
        } else if n.starts_with("debugchat") {
            2
        } else if n.starts_with("s2ccmd") {
            3
        } else {
            4
        }
    };
    logs.sort_by(|a, b| {
        priority(a)
            .cmp(&priority(b))
            .then_with(|| b.modified.cmp(&a.modified))
            .then_with(|| a.title.cmp(&b.title))
    });
    logs.truncate(LOG_LIMIT);

    let mut fights = Vec::new();
    if let Ok(entries) = fs::read_dir(dir.fightstat()) {
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_digit()) {
                continue;
            }
            fights.push(Source {
                id: format!("FightStat/{}", name),
                title: format!("Бой {}", name),
                path,
                kind: Kind::FightStat,
                size: meta.len(),
                modified: modified_unix(&meta),
            });
        }
    }
    fights.sort_by(|a, b| b.modified.cmp(&a.modified));
    fights.truncate(FIGHT_LIMIT);

    let mut out = logs;
    out.extend(fights);
    out
}

/// Открыть файл, не мешая клиенту писать: FILE_SHARE_READ|WRITE|DELETE.
fn open_shared(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        options.share_mode(0x1 | 0x2 | 0x4);
    }
    options.open(path)
}

/// Прочитанный хвост файла.
#[derive(Clone, Debug)]
pub struct Tail {
    pub text: String,
    /// Сырые байты: нужны для hex-дампа бинарных журналов.
    pub data: Vec<u8>,
    pub total: u64,
    pub shown: u64,
    /// Файл прочитан не с начала: показано только начало файла, а первая
    /// строка отброшена, потому что начиналась с середины.
    pub truncated: bool,
    pub modified: i64,
}

/// Прочитать последние `max` байт. Если файл разрезан посреди строки —
/// первая неполная строка отбрасывается.
pub fn tail(path: &Path, max: u64) -> Result<Tail, String> {
    let mut file = open_shared(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let total = meta.len();
    let start = total.saturating_sub(max);
    if start > 0 {
        file.seek(SeekFrom::Start(start))
            .map_err(|e| e.to_string())?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let shown = buf.len() as u64;
    let mut text = String::from_utf8_lossy(&buf).into_owned();
    if start > 0 {
        if let Some(pos) = text.find('\n') {
            text.drain(..=pos);
        }
    }
    Ok(Tail {
        text: text.trim_start_matches('\u{feff}').to_string(),
        data: buf,
        total,
        shown,
        truncated: start > 0,
        modified: modified_unix(&meta),
    })
}

/// Прочитать файл целиком (для FightStat; размер ограничен).
pub fn read_full(path: &Path, max: u64) -> Result<String, String> {
    let mut file = open_shared(path).map_err(|e| format!("{}: {}", path.display(), e))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if meta.len() > max {
        return Err(format!(
            "файл больше {} КБ — откройте его внешней программой",
            max / 1024
        ));
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&buf)
        .trim_start_matches('\u{feff}')
        .to_string())
}

/// Hex-дамп последних байт бинарного файла.
pub fn hexdump(data: &[u8], base: u64) -> String {
    let mut out = String::new();
    for (i, chunk) in data.chunks(16).enumerate() {
        let addr = base + (i * 16) as u64;
        out.push_str(&format!("{:08X}  ", addr));
        for b in chunk {
            out.push_str(&format!("{:02X} ", b));
        }
        for _ in chunk.len()..16 {
            out.push_str("   ");
        }
        out.push_str(" ");
        for b in chunk {
            out.push(if (0x20..0x7f).contains(b) {
                *b as char
            } else {
                '.'
            });
        }
        out.push('\n');
    }
    out
}

// ---------------------------- FightStat ----------------------------

#[derive(Clone, Debug, Default)]
pub struct FightSkill {
    /// Номер навыка — по нему навык опознаётся в таблице боя.
    pub id: i64,
    pub total: u64,
    pub max: u64,
    pub hits: u64,
}

#[derive(Clone, Debug, Default)]
pub struct FightMonster {
    pub id: u32,
    pub name: String,
    pub total: u64,
    pub max: u64,
    pub hits: u64,
    pub skills: Vec<FightSkill>,
}

#[derive(Clone, Debug, Default)]
pub struct FightRecord {
    pub time: i64,
    pub level: i64,
    pub location: String,
    pub monsters: Vec<FightMonster>,
    /// Сколько строк после блока боёв не разобрано (вклад других игроков и т.п.).
    pub extra_lines: usize,
}

#[derive(Clone, Debug, Default)]
pub struct FightLog {
    pub version: i64,
    pub records: Vec<FightRecord>,
    pub rest_lines: usize,
}

fn int(s: &str) -> Option<i64> {
    s.trim().parse::<i64>().ok()
}

fn pair(s: &str) -> Option<(i64, i64)> {
    let mut it = s.split_whitespace();
    let a = int(it.next()?)?;
    let b = int(it.next()?)?;
    if it.next().is_some() {
        return None;
    }
    Some((a, b))
}

fn stats_line(s: &str) -> Option<[i64; 7]> {
    let mut out = [0i64; 7];
    let mut n = 0;
    for part in s.split_whitespace() {
        if n == 7 {
            return None;
        }
        out[n] = int(part)?;
        n += 1;
    }
    (n == 7).then_some(out)
}

/// Строка начинает запись боя? timestamp + уровень, затем название локации
/// (не число) и количество монстров (число).
fn is_record_start(lines: &[&str], i: usize) -> bool {
    if i + 2 >= lines.len() {
        return false;
    }
    let Some((ts, level)) = pair(lines[i]) else {
        return false;
    };
    if !(1_000_000_000..=2_200_000_000).contains(&ts) || !(0..=1000).contains(&level) {
        return false;
    }
    let location = lines[i + 1].trim();
    !location.is_empty() && int(location).is_none() && int(lines[i + 2].trim()).is_some()
}

fn parse_record(lines: &[&str], start: usize) -> Option<(FightRecord, usize)> {
    let (ts, level) = pair(lines[start])?;
    let location = lines[start + 1].trim().to_string();
    let count = int(lines[start + 2].trim())?;
    if !(1..=50).contains(&count) {
        return None;
    }
    let mut i = start + 3;
    let mut rec = FightRecord {
        time: ts,
        level,
        location,
        ..Default::default()
    };
    for _ in 0..count {
        let head = lines.get(i)?.trim();
        let (id, _flag) = pair(head)?;
        if id <= 0 || id > u32::MAX as i64 {
            return None;
        }
        let name = lines.get(i + 1)?.trim().to_string();
        if name.is_empty() || int(&name).is_some() {
            return None;
        }
        let skills = int(lines.get(i + 2)?.trim())?;
        if !(1..=200).contains(&skills) {
            return None;
        }
        i += 3;
        let mut monster = FightMonster {
            id: id as u32,
            name,
            ..Default::default()
        };
        for _ in 0..skills {
            let sid = int(lines.get(i)?.trim())?;
            let st = stats_line(lines.get(i + 1)?)?;
            i += 2;
            let skill = FightSkill {
                id: sid,
                total: st[0].max(0) as u64,
                max: st[2].max(0) as u64,
                hits: st[3].max(0) as u64,
            };
            if sid == -1 {
                monster.total = skill.total;
                monster.max = skill.max;
                monster.hits = skill.hits;
            } else {
                monster.skills.push(skill);
            }
        }
        rec.monsters.push(monster);
    }
    Some((rec, i))
}

/// Разобрать текстовый FightStat. Понимает только проверенную часть формата:
/// записи боёв, локации, монстров и навыки. Вклад других игроков остаётся
/// в `extra_lines` и не приписывается игроку наугад.
pub fn parse_fightstat(text: &str) -> Result<FightLog, String> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    let mut first = lines.iter().position(|l| !l.trim().is_empty());
    let Some(magic_at) = first.take() else {
        return Err("пустой файл".into());
    };
    if int(lines[magic_at].trim()) != Some(FIGHT_MAGIC) {
        return Err(format!(
            "не FightStat: первая строка «{}», ожидалась {}",
            lines[magic_at].trim(),
            FIGHT_MAGIC
        ));
    }
    let version = int(lines.get(magic_at + 1).map(|s| s.trim()).unwrap_or(""))
        .ok_or_else(|| "нет версии формата".to_string())?;
    // Начало записи — timestamp + уровень. Идём по файлу и разбираем всё,
    // что получается; остальное честно считаем неразобранным.
    let starts: Vec<usize> = (magic_at + 3..lines.len())
        .filter(|&i| is_record_start(&lines, i))
        .collect();
    let mut log = FightLog {
        version,
        ..Default::default()
    };
    for (n, &start) in starts.iter().enumerate() {
        let end_hint = starts.get(n + 1).copied().unwrap_or(lines.len());
        match parse_record(&lines, start) {
            Some((rec, end)) => {
                let extra = end_hint.saturating_sub(end);
                let mut rec = rec;
                rec.extra_lines = extra;
                log.rest_lines += extra;
                log.records.push(rec);
            }
            None => {
                log.rest_lines += end_hint.saturating_sub(start);
            }
        }
    }
    if log.records.is_empty() {
        return Err("записи боёв не найдены".into());
    }
    Ok(log)
}

/// Снимок открытого лога в `PWtool\Снимки\Логи клиента\`.
pub fn save_snapshot(source: &Source, text: &str, dir: &ClientDir) -> Result<PathBuf, String> {
    let out_dir = workspace::ensure_dir(&workspace::snapshots().join("Логи клиента"));
    let stamp = crate::time::format_stamp(crate::time::now_unix())
        .replace(':', "-")
        .replace(' ', "_");
    let safe: String = source
        .id
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let path = out_dir.join(format!("{}_{}.md", safe, stamp));
    let body = format!(
        "# Логи клиента: {}\n\nИсточник: `{}`\nПапка клиента: `{}`\nСнято: {}\nРазмер файла: {} байт\n\n```\n{}\n```\n",
        source.title,
        source.path.display(),
        dir.element.display(),
        crate::time::format_stamp(crate::time::now_unix()),
        source.size,
        text.trim_end()
    );
    fs::write(&path, body).map_err(|e| e.to_string())?;
    Ok(path)
}

/// Состояние вкладки «Логи клиента»: что нашли, что открыто, что показано.
#[derive(Clone, Debug)]
pub struct Panel {
    pub dir: Option<ClientDir>,
    pub sources: Vec<Source>,
    pub sel: Option<usize>,
    /// Сырое содержимое открытого источника (хвост или файл FightStat).
    pub text: String,
    /// Путь, размер, время, сколько показано.
    pub info: String,
    pub filter: String,
    /// Следить за файлом и перечитывать при изменении.
    pub follow: bool,
    /// Сколько килобайт хвоста читать.
    pub limit_kb: u64,
    pub fight: Option<FightLog>,
    /// ID игрока из имени файла FightStat.
    pub player_id: Option<u32>,
    sig: Option<(u64, i64)>,
    tried: bool,
}

impl Default for Panel {
    fn default() -> Self {
        Self {
            dir: None,
            sources: Vec::new(),
            sel: None,
            text: String::new(),
            info: String::new(),
            filter: String::new(),
            follow: true,
            limit_kb: 256,
            fight: None,
            player_id: None,
            sig: None,
            tried: false,
        }
    }
}

impl Panel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Один раз при открытии вкладки: найти клиент и заполнить список.
    pub fn ensure(&mut self) {
        if self.tried {
            return;
        }
        self.tried = true;
        self.detect();
    }

    /// Найти клиент заново (кнопка «найти»).
    pub fn detect(&mut self) {
        self.dir = detect();
        self.sources.clear();
        self.sel = None;
        self.text.clear();
        self.fight = None;
        self.player_id = None;
        self.sig = None;
        if let Some(dir) = &self.dir {
            self.sources = sources(dir);
            if !self.sources.is_empty() {
                self.sel = Some(0);
                self.reload();
            } else {
                self.info = format!("в {} нет логов", dir.logs().display());
            }
        }
    }

    /// Выбрать папку вручную и запомнить её.
    pub fn set_dir(&mut self, dir: ClientDir) {
        let _ = remember(&dir);
        self.dir = Some(dir);
        self.sources.clear();
        self.sel = None;
        self.sig = None;
        self.refresh();
    }

    pub fn refresh(&mut self) {
        let Some(dir) = self.dir.clone() else {
            return;
        };
        let keep = self.selected().map(|s| s.id.clone());
        self.sources = sources(&dir);
        self.sel = keep
            .and_then(|id| self.sources.iter().position(|s| s.id == id))
            .or_else(|| (!self.sources.is_empty()).then_some(0));
        if self.sel.is_some() {
            self.reload();
        } else {
            self.text.clear();
            self.fight = None;
            self.info = "источники не найдены".into();
        }
    }

    pub fn selected(&self) -> Option<&Source> {
        self.sel.and_then(|i| self.sources.get(i))
    }

    pub fn select(&mut self, i: usize) {
        if i < self.sources.len() {
            self.sel = Some(i);
            self.reload();
        }
    }

    /// Перечитать выбранный источник.
    pub fn reload(&mut self) {
        let Some(src) = self.selected().cloned() else {
            self.text.clear();
            self.fight = None;
            self.info.clear();
            return;
        };
        let limit = self.limit_kb.max(1) * 1024;
        self.fight = None;
        self.player_id = None;
        match src.kind {
            Kind::FightStat => {
                self.player_id = src
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .and_then(|s| s.parse::<u32>().ok());
                match read_full(&src.path, 4 * 1024 * 1024) {
                    Ok(text) => {
                        self.text = text;
                        self.fight = parse_fightstat(&self.text).ok();
                        self.info = format!(
                            "{} · {} · изменён {}",
                            src.path.display(),
                            humans(src.size),
                            crate::time::format_datetime(src.modified)
                        );
                        if self.fight.is_none() {
                            self.info
                                .push_str(" · формат не распознан, показан как текст");
                        }
                        if let Ok(meta) = fs::metadata(&src.path) {
                            self.remember_sig(meta.len(), modified_unix(&meta));
                        }
                    }
                    Err(e) => {
                        self.text.clear();
                        self.info = e;
                    }
                }
            }
            Kind::Binary => match tail(&src.path, limit) {
                Ok(t) => {
                    let base = t.total.saturating_sub(t.shown);
                    self.text = hexdump(&t.data, base);
                    self.info = format!(
                        "{} · показано {} из {} · изменён {}",
                        src.path.display(),
                        humans(t.shown),
                        humans(t.total),
                        crate::time::format_datetime(t.modified)
                    );
                    if t.truncated {
                        self.info.push_str(" · начало файла не показано");
                    }
                    self.remember_sig(t.total, t.modified);
                }
                Err(e) => {
                    self.text.clear();
                    self.info = e;
                }
            },
            Kind::Text => match tail(&src.path, limit) {
                Ok(t) => {
                    self.text = t.text;
                    self.info = format!(
                        "{} · показано {} из {} · изменён {}",
                        src.path.display(),
                        humans(t.shown),
                        humans(t.total),
                        crate::time::format_datetime(t.modified)
                    );
                    if t.truncated {
                        // Хвост начинается с середины строки — первую строку
                        // пришлось отбросить, иначе в разборе был бы мусор.
                        self.info.push_str(" · начало обрезано по границе строки");
                    }
                    self.remember_sig(t.total, t.modified);
                }
                Err(e) => {
                    self.text.clear();
                    self.info = e;
                }
            },
        }
        // Обновить размер/время в списке, не пересобирая его.
        if let Some(i) = self.sel {
            if let Ok(meta) = fs::metadata(&src.path) {
                if let Some(s) = self.sources.get_mut(i) {
                    s.size = meta.len();
                    s.modified = modified_unix(&meta);
                }
            }
        }
    }

    fn remember_sig(&mut self, total: u64, modified: i64) {
        self.sig = Some((total, modified));
    }

    /// Перечитать, если файл изменился. Вызывается по таймеру.
    pub fn auto(&mut self) {
        if !self.follow {
            return;
        }
        let Some(src) = self.selected() else {
            return;
        };
        let Ok(meta) = fs::metadata(&src.path) else {
            return;
        };
        let sig = (meta.len(), modified_unix(&meta));
        if self.sig != Some(sig) {
            self.reload();
        }
    }

    /// Отфильтрованный текст для показа: последние `max_lines` строк.
    pub fn visible(&self, max_lines: usize) -> (String, usize, bool) {
        let needle = self.filter.trim().to_lowercase();
        let mut kept: Vec<&str> = Vec::new();
        for line in self.text.lines() {
            if needle.is_empty() || line.to_lowercase().contains(&needle) {
                kept.push(line);
            }
        }
        let total = kept.len();
        let cut = total.saturating_sub(max_lines);
        if cut > 0 {
            kept.drain(..cut);
        }
        (kept.join("\n"), total, cut > 0)
    }

    /// Сохранить открытый лог в `PWtool\Снимки\Логи клиента\`.
    pub fn snapshot(&self) -> Result<PathBuf, String> {
        let (Some(dir), Some(src)) = (self.dir.as_ref(), self.selected()) else {
            return Err("лог не выбран".into());
        };
        save_snapshot(src, &self.text, dir)
    }

    /// Выгрузить разобранные бои клиента в общий список разборов (CSV).
    pub fn export_fights(
        &self,
        monsters: &crate::monsters::Book,
        chars: &crate::characters::Book,
    ) -> Result<PathBuf, String> {
        let Some(log) = &self.fight else {
            return Err("в выбранном файле нет разобранных боёв".into());
        };
        let header: Vec<String> = [
            "ВРЕМЯ",
            "ИГРОК",
            "ЛОКАЦИЯ",
            "УРОВЕНЬ",
            "МОНСТР",
            "ID",
            "УРОН",
            "МАКС. УДАР",
            "УДАРОВ",
            "НАВЫКОВ",
            "ФАЙЛ",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let player = self
            .player_id
            .and_then(|id| chars.get(id).map(|c| format!("{} ({})", c.nickname, id)))
            .or_else(|| self.player_id.map(|id| format!("ID {}", id)))
            .unwrap_or_else(|| "—".into());
        let source = self
            .selected()
            .map(|s| s.path.display().to_string())
            .unwrap_or_default();
        let mut rows = Vec::new();
        for rec in &log.records {
            for m in &rec.monsters {
                let label = monsters
                    .by_id
                    .get(&m.id)
                    .map(|b| format!("{} ({} ур.)", m.name, b.level))
                    .unwrap_or_else(|| m.name.clone());
                rows.push(vec![
                    crate::time::format_datetime(rec.time),
                    player.clone(),
                    rec.location.clone(),
                    rec.level.to_string(),
                    label,
                    m.id.to_string(),
                    m.total.to_string(),
                    m.max.to_string(),
                    m.hits.to_string(),
                    m.skills.len().to_string(),
                    source.clone(),
                ]);
            }
        }
        crate::reports::save_table("бои_клиента", &header, &rows)
    }
}

/// 1 234 567 / 12 КБ / 3,4 МБ.
pub fn humans(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{} Б", bytes);
    }
    if bytes < 1024 * 1024 {
        return format!("{:.1} КБ", bytes as f64 / 1024.0);
    }
    format!("{:.1} МБ", bytes as f64 / (1024.0 * 1024.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> String {
        [
            "324157",
            "1",
            "1 0",
            "1794686814 185",
            "Башня выжженной земли",
            "1",
            "47872 0",
            "Стражник пламени",
            "3",
            "-1",
            "1000 0 500 10 9 8 20",
            "7933",
            "900 0 500 8 7 6 20",
            "8599",
            "100 0 100 2 2 2 0",
            "2",
            "0 100",
            "1",
            "5",
            "5 5 5 1 1 1 0",
        ]
        .join("\r\n")
    }

    #[test]
    fn parses_fightstat_record() {
        let log = parse_fightstat(&sample()).unwrap();
        assert_eq!(log.version, 1);
        assert_eq!(log.records.len(), 1);
        let r = &log.records[0];
        assert_eq!(r.time, 1794686814);
        assert_eq!(r.level, 185);
        assert_eq!(r.location, "Башня выжженной земли");
        let m = &r.monsters[0];
        assert_eq!(m.id, 47872);
        assert_eq!(m.name, "Стражник пламени");
        assert_eq!(m.total, 1000);
        assert_eq!(m.max, 500);
        assert_eq!(m.hits, 10);
        assert_eq!(m.skills.len(), 2);
        assert_eq!(m.skills[0].id, 7933);
        assert_eq!(m.skills[0].total, 900);
        assert!(r.extra_lines > 0);
        assert!(log.rest_lines > 0);
    }

    #[test]
    fn rejects_other_files() {
        assert!(parse_fightstat("привет\n1\n").is_err());
    }

    #[test]
    fn tail_reads_last_bytes_and_skips_partial_line() {
        let dir = std::env::temp_dir().join(format!("pwtool_tail_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("a.log");
        fs::write(&path, "first line\nsecond line\nthird line\n").unwrap();
        let t = tail(&path, 18).unwrap();
        assert!(t.truncated);
        assert!(t.text.ends_with("third line\n"));
        assert!(!t.text.contains("second line"));
        assert_eq!(t.total, 34);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn finds_element_dir_from_exe_path() {
        let base = std::env::temp_dir().join(format!("pwtool_client_{}", std::process::id()));
        let element = base.join("PW").join("Perfect World").join("element");
        fs::create_dir_all(element.join("logs")).unwrap();
        fs::create_dir_all(element.join("x64")).unwrap();
        let exe = element.join("x64").join("elementclient_64.exe");
        fs::write(&exe, b"MZ").unwrap();
        let dir = dir_from(&exe, "тест").unwrap();
        assert_eq!(dir.element, element);
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn sources_split_logs_and_fights() {
        let base = std::env::temp_dir().join(format!("pwtool_sources_{}", std::process::id()));
        let element = base.join("element");
        fs::create_dir_all(element.join("logs")).unwrap();
        fs::create_dir_all(element.join("userdata").join("FightStat")).unwrap();
        fs::write(element.join("logs").join("EC_64_1.log"), b"x").unwrap();
        fs::write(element.join("logs").join("s2ccmdlog.bin"), b"x").unwrap();
        fs::write(
            element.join("userdata").join("FightStat").join("123"),
            b"324157\r\n",
        )
        .unwrap();
        let dir = ClientDir {
            element: element.clone(),
            origin: "тест".into(),
        };
        let list = sources(&dir);
        assert!(list.iter().any(|s| s.title == "EC_64_1.log"));
        assert!(list
            .iter()
            .any(|s| s.kind == Kind::Binary && s.title == "s2ccmdlog.bin"));
        assert!(list
            .iter()
            .any(|s| s.kind == Kind::FightStat && s.id == "FightStat/123"));
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn hexdump_has_addresses() {
        let s = hexdump(b"abc", 0x10);
        assert!(s.starts_with("00000010  61 62 63"));
        assert!(s.contains("abc"));
    }
}
