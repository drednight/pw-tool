// `pwtool probe` — снимок структур локального клиента игры, ТОЛЬКО ЧТЕНИЕ.
//
// Зачем: сетевой поток даёт числовые ID целей и урон, но не даёт имён, типов,
// уровня и HP. Клиент игры держит это в памяти. Снимок связывает ID из пакетов
// с именем/типом/HP и позволяет проверить разбор боя по падению HP.
//
// Границы, которые не размываются:
//   * только `OpenProcess(PROCESS_VM_READ)` + `ReadProcessMemory`;
//   * никакой записи в память, никаких DLL, хуков и инъекций;
//   * адреса — из `PWtool\client_offsets.ini`, каждый помечен «подтверждено»
//     или «кандидат»; неподтверждённое не выдаётся за факт;
//   * если структура не читается, пишется ошибка, а не выдуманное значение.
//
// Адреса из присланного пресета относятся к конкретной 32-битной сборке
// клиента. На другой версии их нужно перепроверить.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs;
use std::path::PathBuf;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, HMODULE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModulesEx, GetModuleFileNameExW, GetModuleInformation, LIST_MODULES_ALL, MODULEINFO,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
};

use crate::{csv, workspace};

/// Сколько байт структуры сущности читать за один раз.
/// Хватает на все поля до `CountBuffs` (+0x340).
const ENTITY_SIZE: usize = 0x360;
/// Разумный предел числа записей в контейнере (0x300 по пресету + запас).
const MAX_ENTRIES: u32 = 0x400;
/// Больше этого числа сущностей в снимок не пишем: защита от мусорного count.
const MAX_SAVED: usize = 0x600;

/// Смещения и адреса из `PWtool\client_offsets.ini`.
#[derive(Clone, Debug)]
pub struct Offsets {
    /// Абсолютный адрес базы. 0 — взять базу модуля `module` + `module_offset`.
    pub base: u64,
    pub module: String,
    pub module_offset: u64,
    /// Размер указателя в процессе: 0 — определить автоматически.
    pub pointer_size: u32,
    /// Разрядность сборки, под которую написаны смещения пресета.
    pub preset_bits: u32,
    /// Цепочка указателей до контейнера игроков и мобов.
    pub players_chain: Vec<u64>,
    pub mobs_chain: Vec<u64>,
    pub count: u64,
    pub players_array: u64,
    pub players_entry_add: u64,
    pub mobs_array: u64,
    pub mobs_entry_add: u64,
    pub wid: u64,
    pub id: u64,
    pub level: u64,
    pub hp: u64,
    pub max_hp: u64,
    pub kind: u64,
    pub name: u64,
    pub x: u64,
    pub y: u64,
    pub z: u64,
    pub distance: u64,
    pub feature: u64,
    pub env: u64,
    pub flag_action: u64,
    pub mob_action: u64,
    pub mob_attack: u64,
    pub buffs: u64,
    pub count_buffs: u64,
}

impl Default for Offsets {
    fn default() -> Self {
        Self {
            base: 0x00C3_8B6C,
            module: "elementclient.exe".into(),
            module_offset: 0,
            pointer_size: 0,
            preset_bits: 32,
            players_chain: vec![0x1C, 0x1C, 0x20],
            mobs_chain: vec![0x1C, 0x1C, 0x24],
            count: 0x14,
            players_array: 0x94,
            players_entry_add: 0,
            mobs_array: 0x1C,
            mobs_entry_add: 4,
            wid: 0x120,
            id: 0x124,
            level: 0x128,
            hp: 0x130,
            max_hp: 0x178,
            kind: 0xB4,
            name: 0x274,
            x: 0x3C,
            y: 0x44,
            z: 0x40,
            distance: 0x298,
            feature: 0x268,
            env: 0x2CC,
            flag_action: 0x2D0,
            mob_action: 0x2DC,
            mob_attack: 0x2C8,
            buffs: 0x338,
            count_buffs: 0x340,
        }
    }
}

impl Offsets {
    pub fn path() -> PathBuf {
        workspace::data_file(
            &workspace::settings_dir(),
            "client_offsets.ini",
            &[workspace::root().join("client_offsets.ini")],
        )
    }

    /// Прочитать настройки. Если файла нет — создать с пресетом и пометками.
    pub fn load() -> Self {
        let path = Self::path();
        if !path.exists() {
            let _ = fs::write(&path, DEFAULT_INI);
        }
        match fs::read_to_string(&path) {
            Ok(text) => Self::parse(&text),
            Err(_) => Self::default(),
        }
    }

    /// Разобрать ini: `ключ = значение`. Неизвестные ключи игнорируются,
    /// отсутствующие берутся из пресета.
    pub fn parse(text: &str) -> Self {
        let mut o = Self::default();
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_lowercase();
            let value = value.trim();
            match key.as_str() {
                "base" => o.base = num(value).unwrap_or(o.base),
                "module" => o.module = value.to_string(),
                "module_offset" => o.module_offset = num(value).unwrap_or(o.module_offset),
                "pointer_size" => {
                    o.pointer_size = num(value).unwrap_or(o.pointer_size as u64) as u32
                }
                "preset_bits" => o.preset_bits = num(value).unwrap_or(o.preset_bits as u64) as u32,
                "players_chain" => {
                    if let Some(v) = chain(value) {
                        o.players_chain = v;
                    }
                }
                "mobs_chain" => {
                    if let Some(v) = chain(value) {
                        o.mobs_chain = v;
                    }
                }
                "count" => o.count = num(value).unwrap_or(o.count),
                "players_array" => o.players_array = num(value).unwrap_or(o.players_array),
                "players_entry_add" => {
                    o.players_entry_add = num(value).unwrap_or(o.players_entry_add)
                }
                "mobs_array" => o.mobs_array = num(value).unwrap_or(o.mobs_array),
                "mobs_entry_add" => o.mobs_entry_add = num(value).unwrap_or(o.mobs_entry_add),
                "wid" => o.wid = num(value).unwrap_or(o.wid),
                "id" => o.id = num(value).unwrap_or(o.id),
                "level" => o.level = num(value).unwrap_or(o.level),
                "hp" => o.hp = num(value).unwrap_or(o.hp),
                "max_hp" => o.max_hp = num(value).unwrap_or(o.max_hp),
                "kind" => o.kind = num(value).unwrap_or(o.kind),
                "name" => o.name = num(value).unwrap_or(o.name),
                "x" => o.x = num(value).unwrap_or(o.x),
                "y" => o.y = num(value).unwrap_or(o.y),
                "z" => o.z = num(value).unwrap_or(o.z),
                "distance" => o.distance = num(value).unwrap_or(o.distance),
                "feature" => o.feature = num(value).unwrap_or(o.feature),
                "env" => o.env = num(value).unwrap_or(o.env),
                "flag_action" => o.flag_action = num(value).unwrap_or(o.flag_action),
                "mob_action" => o.mob_action = num(value).unwrap_or(o.mob_action),
                "mob_attack" => o.mob_attack = num(value).unwrap_or(o.mob_attack),
                "buffs" => o.buffs = num(value).unwrap_or(o.buffs),
                "count_buffs" => o.count_buffs = num(value).unwrap_or(o.count_buffs),
                _ => {}
            }
        }
        o
    }
}

fn num(s: &str) -> Option<u64> {
    let s = s.trim();
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .map(|h| format!("0x{}", h))
        .unwrap_or_else(|| s.to_string());
    if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

fn chain(s: &str) -> Option<Vec<u64>> {
    let mut out = Vec::new();
    for part in s.split(',') {
        out.push(num(part)?);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Одна сущность из памяти клиента.
#[derive(Clone, Debug, Default)]
pub struct Entity {
    pub kind: &'static str,
    pub index: usize,
    pub addr: u64,
    pub wid: u32,
    pub id: u32,
    pub name: String,
    pub name_form: &'static str,
    pub type_: u32,
    pub level: u32,
    pub hp: u32,
    pub max_hp: u32,
    pub x: f32,
    pub y: f32,
    pub z: f32,
    pub distance: f32,
    pub feature: u32,
    pub env: u32,
    pub flag_action: u32,
    pub mob_action: u32,
    pub mob_attack: u32,
    pub buffs: u32,
    pub count_buffs: u32,
}

impl Entity {
    pub fn type_title(&self) -> &'static str {
        match self.type_ {
            6 => "моб",
            7 => "NPC",
            9 => "пет",
            0 => "—",
            _ => "другое",
        }
    }

    pub fn action_title(&self) -> &'static str {
        match self.mob_action {
            0 => "пассивен",
            2 => "физическая атака",
            3 => "магическая атака",
            4 => "умер",
            5 => "движется",
            _ => "—",
        }
    }
}

/// Итог одного снимка.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub process: String,
    pub pid: u32,
    pub base: u64,
    /// Откуда взята база: пресет, модуль + RVA, ...
    pub base_source: String,
    /// Разрядность процесса: 32 или 64.
    pub bits: u32,
    /// Размер указателя, которым читались цепочки.
    pub pointer_size: u32,
    pub warnings: Vec<String>,
    pub players: Vec<Entity>,
    pub mobs: Vec<Entity>,
    pub errors: Vec<String>,
    /// Какая схема цепочки сработала: `ptr` (все звенья — указатели)
    /// или `inline` (последнее смещение — внутри структуры).
    pub players_scheme: String,
    pub mobs_scheme: String,
    pub offsets: Offsets,
}

impl Snapshot {
    pub fn all(&self) -> impl Iterator<Item = &Entity> {
        self.players.iter().chain(self.mobs.iter())
    }

    pub fn summary(&self) -> String {
        let mut s = String::new();
        s.push_str(&format!(
            "процесс: {} (pid {}, {}-бит)\nбаза: 0x{:08X} ({}) , указатель {} байт\n",
            self.process, self.pid, self.bits, self.base, self.base_source, self.pointer_size
        ));
        for w in &self.warnings {
            s.push_str(&format!("ВНИМАНИЕ: {}\n", w));
        }
        s.push_str(&format!(
            "игроки: {} (схема {})\nмобы/NPC/петы: {} (схема {})\n",
            self.players.len(),
            self.players_scheme,
            self.mobs.len(),
            self.mobs_scheme
        ));
        let named = self.all().filter(|e| !e.name.is_empty()).count();
        let with_hp = self.all().filter(|e| e.max_hp > 0).count();
        s.push_str(&format!("с именем: {}\nс HP: {}\n", named, with_hp));
        for e in self.errors.iter() {
            s.push_str(&format!("ошибка: {}\n", e));
        }
        s
    }

    pub fn csv_rows(&self) -> (Vec<String>, Vec<Vec<String>>) {
        let header: Vec<String> = [
            "вид",
            "индекс",
            "адрес",
            "wid",
            "id",
            "имя",
            "форма_имени",
            "тип",
            "тип_текст",
            "уровень",
            "hp",
            "max_hp",
            "hp_%",
            "x",
            "y",
            "z",
            "дистанция",
            "feature",
            "среда",
            "flag_action",
            "mob_action",
            "действие",
            "mob_attack",
            "buffs",
            "count_buffs",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let mut rows = Vec::new();
        for e in self.all() {
            let hp_pct = if e.max_hp > 0 {
                format!("{:.1}", e.hp as f64 * 100.0 / e.max_hp as f64)
            } else {
                "—".into()
            };
            rows.push(vec![
                e.kind.to_string(),
                e.index.to_string(),
                format!("0x{:08X}", e.addr),
                e.wid.to_string(),
                e.id.to_string(),
                e.name.clone(),
                e.name_form.to_string(),
                e.type_.to_string(),
                e.type_title().to_string(),
                e.level.to_string(),
                e.hp.to_string(),
                e.max_hp.to_string(),
                hp_pct,
                fmt_f(e.x),
                fmt_f(e.y),
                fmt_f(e.z),
                fmt_f(e.distance),
                e.feature.to_string(),
                e.env.to_string(),
                e.flag_action.to_string(),
                e.mob_action.to_string(),
                e.action_title().to_string(),
                e.mob_attack.to_string(),
                e.buffs.to_string(),
                e.count_buffs.to_string(),
            ]);
        }
        (header, rows)
    }
}

fn fmt_f(v: f32) -> String {
    if v.is_finite() {
        format!("{:.2}", v)
    } else {
        "—".into()
    }
}

struct Process {
    handle: HANDLE,
    pid: u32,
    name: String,
}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle) };
    }
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn find_process(name: &str) -> Result<Process, String> {
    let want = name.trim().to_lowercase();
    let want = want.strip_suffix(".exe").unwrap_or(&want).to_string();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return Err("не удалось получить список процессов (CreateToolhelp32Snapshot)".into());
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut exact = None;
    let mut prefix = None;
    let mut candidates = Vec::new();
    unsafe {
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let exe = wide_to_string(&entry.szExeFile);
                let lower = exe.to_lowercase();
                let stem = lower.strip_suffix(".exe").unwrap_or(&lower).to_string();
                if stem == want {
                    exact = Some((entry.th32ProcessID, exe.clone()));
                } else if prefix.is_none() && stem.starts_with(&want) && !want.is_empty() {
                    // elementclient -> elementclient_64.exe
                    prefix = Some((entry.th32ProcessID, exe.clone()));
                }
                if !lower.starts_with("pwtool")
                    && (lower.contains("element")
                        || lower.contains("perfect")
                        || lower.contains("client"))
                {
                    candidates.push(format!("{} (pid {})", exe, entry.th32ProcessID));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    let Some((pid, found_name)) = exact.or(prefix) else {
        let hint = if candidates.is_empty() {
            String::new()
        } else {
            format!("\nпохожие процессы: {}", candidates.join(", "))
        };
        return Err(format!(
            "процесс «{}» не найден. Запустите игру и укажите имя процесса из диспетчера задач.{}",
            want, hint
        ));
    };
    let handle = unsafe { OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(format!(
            "не удалось открыть процесс {} (pid {}) только для чтения. \
             Запустите PWtool от имени администратора, если игра запущена от администратора.",
            found_name, pid
        ));
    }
    Ok(Process {
        handle,
        pid,
        name: found_name,
    })
}

/// База и размер модуля. Имя сравнивается точно, затем по префиксу:
/// `elementclient.exe` находит и `elementclient_64.exe`.
/// Имя файла модуля без пути и без расширения: `C:\game\elementclient_64.exe`
/// -> `elementclient_64`.
fn file_stem(path: &str) -> String {
    let name = path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .trim()
        .to_lowercase();
    name.strip_suffix(".exe").unwrap_or(&name).to_string()
}

/// Модули процесса с ПОЛНЫМИ базами адресов: (база, размер, путь).
///
/// Перечисление через ToolHelp даёт `MODULEENTRY32W`, где `modBaseAddr` —
/// 32-битный указатель: у 64-битного клиента база обрезается, и чтение по
/// ней падает с «код 5» (доступ запрещён). Поэтому базы берём из
/// `EnumProcessModulesEx` — там адрес 64-битный, а имя уточняем через
/// `GetModuleFileNameExW`.
fn process_modules(proc: &Process) -> Vec<(u64, u32, String)> {
    let mut need: u32 = 0;
    // Первый вызов спрашивает, сколько байт нужно на массив баз.
    let _ = unsafe {
        EnumProcessModulesEx(
            proc.handle,
            std::ptr::null_mut(),
            0,
            &mut need,
            LIST_MODULES_ALL,
        )
    };
    if need == 0 {
        return Vec::new();
    }
    let slot = std::mem::size_of::<HMODULE>() as u32;
    let mut bases: Vec<HMODULE> = vec![std::ptr::null_mut(); (need as usize) / slot as usize + 1];
    let ok = unsafe {
        EnumProcessModulesEx(
            proc.handle,
            bases.as_mut_ptr(),
            (bases.len() as u32) * slot,
            &mut need,
            LIST_MODULES_ALL,
        )
    };
    if ok == 0 {
        return Vec::new();
    }
    bases.truncate((need as usize) / slot as usize);
    let mut out = Vec::new();
    for base in bases {
        if base.is_null() {
            continue;
        }
        let mut buf = [0u16; 260];
        let len =
            unsafe { GetModuleFileNameExW(proc.handle, base, buf.as_mut_ptr(), buf.len() as u32) }
                as usize;
        if len == 0 || len >= buf.len() {
            continue;
        }
        let path = wide_to_string(&buf[..len]);
        let mut mi = MODULEINFO {
            lpBaseOfDll: std::ptr::null_mut(),
            SizeOfImage: 0,
            EntryPoint: std::ptr::null_mut(),
        };
        let ok = unsafe {
            GetModuleInformation(
                proc.handle,
                base,
                &mut mi,
                std::mem::size_of::<MODULEINFO>() as u32,
            )
        };
        let (addr, size) = if ok != 0 && !mi.lpBaseOfDll.is_null() {
            (mi.lpBaseOfDll as u64, mi.SizeOfImage)
        } else {
            (base as u64, 0)
        };
        out.push((addr, size, path));
    }
    out
}

fn module_info(proc: &Process, module: &str) -> Result<(u64, u32, String), String> {
    let want = module.trim().to_lowercase();
    let want = want.strip_suffix(".exe").unwrap_or(&want).to_string();
    // Сначала полные 64-битные базы: для 64-битного клиента это единственный
    // способ узнать настоящий адрес загрузки exe.
    let mods = process_modules(proc);
    let mut exact = None;
    let mut prefix = None;
    for (addr, size, path) in &mods {
        let stem = file_stem(path);
        if stem == want {
            exact = Some((*addr, *size, path.clone()));
        } else if prefix.is_none() && !want.is_empty() && stem.starts_with(&want) {
            prefix = Some((*addr, *size, path.clone()));
        }
    }
    if let Some(info) = exact.or(prefix) {
        return Ok(info);
    }
    // Запасной путь: перечисление ToolHelp. Имена там верные, но база
    // обрезана до 32 бит — годится только для 32-битного клиента.
    let snap =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, proc.pid) };
    if snap == INVALID_HANDLE_VALUE {
        return Err(format!(
            "не удалось получить список модулей процесса (код {})",
            unsafe { GetLastError() }
        ));
    }
    let mut entry = MODULEENTRY32W {
        dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32,
        ..Default::default()
    };
    let mut exact = None;
    let mut prefix = None;
    unsafe {
        if Module32FirstW(snap, &mut entry) != 0 {
            loop {
                let name = wide_to_string(&entry.szModule);
                let lower = name.to_lowercase();
                let stem = lower.strip_suffix(".exe").unwrap_or(&lower).to_string();
                let info = (entry.modBaseAddr as u64, entry.modBaseSize, name.clone());
                if stem == want {
                    exact = Some(info);
                } else if prefix.is_none() && stem.starts_with(&want) && !want.is_empty() {
                    prefix = Some(info);
                }
                if Module32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    let info = exact
        .or(prefix)
        .ok_or_else(|| format!("модуль «{}» не найден в процессе", module))?;
    if process_bits(proc.handle) == 64 {
        // База из ToolHelp обрезана до 32 бит — читать по ней бесполезно.
        return Err(format!(
            "не удалось получить 64-битную базу модуля «{}» (нужна полная \
             база загрузки exe, а перечисление ToolHelp её обрезает)",
            module
        ));
    }
    Ok(info)
}

/// Разрядность процесса: 32 для WOW64, иначе 64 (на 64-битной Windows).
fn process_bits(handle: HANDLE) -> u32 {
    use windows_sys::Win32::System::Threading::IsWow64Process;
    let mut wow64: i32 = 0;
    let ok = unsafe { IsWow64Process(handle, &mut wow64) };
    if ok != 0 && wow64 != 0 {
        32
    } else {
        64
    }
}

fn read_ptr(proc: &Process, addr: u64, size: u32) -> Result<u64, String> {
    if size == 4 {
        let b = read_bytes(proc, addr, 4)?;
        u32_at(&b, 0)
            .map(|v| v as u64)
            .ok_or_else(|| "короткое чтение указателя".to_string())
    } else {
        let b = read_bytes(proc, addr, 8)?;
        let p = b
            .get(0..8)
            .ok_or_else(|| "короткое чтение указателя".to_string())?;
        Ok(u64::from_le_bytes([
            p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7],
        ]))
    }
}

fn read_bytes(proc: &Process, addr: u64, len: usize) -> Result<Vec<u8>, String> {
    if addr == 0 {
        return Err("нулевой адрес".into());
    }
    let mut buf = vec![0u8; len];
    let mut got = 0usize;
    let ok = unsafe {
        ReadProcessMemory(
            proc.handle,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            len,
            &mut got,
        )
    };
    if ok == 0 || got == 0 {
        return Err(format!(
            "не читается память по адресу 0x{:08X} (код {})",
            addr,
            unsafe { GetLastError() }
        ));
    }
    buf.truncate(got);
    Ok(buf)
}

fn u32_at(buf: &[u8], off: u64) -> Option<u32> {
    let p = off as usize;
    let b = buf.get(p..p + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn f32_at(buf: &[u8], off: u64) -> f32 {
    u32_at(buf, off)
        .map(f32::from_bits)
        .filter(|v| v.is_finite())
        .unwrap_or(0.0)
}

/// Разобрать `UText`/`wchar` по адресу `name`.
/// В клиенте встречаются оба варианта, поэтому форма имени пишется в CSV:
/// `len32` (длина u32 + UTF-16), `len16` (длина u16 + UTF-16), `raw`
/// (UTF-16 с нулём) или `empty`.
fn decode_name(buf: &[u8], off: u64) -> (String, &'static str) {
    let start = off as usize;
    let Some(tail) = buf.get(start..) else {
        return (String::new(), "empty");
    };
    let tail = &tail[..tail.len().min(200)];

    let from_units = |units: &[u8]| -> Option<String> {
        if units.len() < 2 {
            return None;
        }
        let mut v = Vec::new();
        for chunk in units.chunks_exact(2) {
            v.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        let s = String::from_utf16_lossy(&v);
        let s = s.trim_end_matches('\0').trim().to_string();
        Some(s)
    };

    // Имя должно содержать хотя бы одну букву/цифру; иначе это мусор из
    // неинициализированной памяти (0xFF, 0xFFFF), а не строка.
    let printable = |s: &str| -> bool {
        let chars: Vec<char> = s.chars().collect();
        if chars.is_empty() || !chars.iter().any(|c| c.is_alphanumeric()) {
            return false;
        }
        let good = chars
            .iter()
            .filter(|c| c.is_alphanumeric() || " .,'’`·-_:;()[]{}<>/\\|+*!?\"«»".contains(**c))
            .count();
        good * 10 >= chars.len() * 7
    };

    // Длина u32, затем UTF-16.
    if tail.len() >= 6 {
        let len = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize;
        if (1..=80).contains(&len) && 4 + len * 2 <= tail.len() {
            if let Some(s) = from_units(&tail[4..4 + len * 2]) {
                if printable(&s) {
                    return (s, "len32");
                }
            }
        }
    }
    // Длина u16, затем UTF-16.
    if tail.len() >= 4 {
        let len = u16::from_le_bytes([tail[0], tail[1]]) as usize;
        if (1..=80).contains(&len) && 2 + len * 2 <= tail.len() {
            if let Some(s) = from_units(&tail[2..2 + len * 2]) {
                if printable(&s) {
                    return (s, "len16");
                }
            }
        }
    }
    // Обычная строка UTF-16 с нулём.
    if let Some(s) = from_units(tail) {
        if printable(&s) {
            return (s, "raw");
        }
    }
    (String::new(), "empty")
}

fn read_entity(
    proc: &Process,
    addr: u64,
    off: &Offsets,
    kind: &'static str,
    index: usize,
) -> Result<Entity, String> {
    let buf = read_bytes(proc, addr, ENTITY_SIZE)?;
    let (name, name_form) = decode_name(&buf, off.name);
    Ok(Entity {
        kind,
        index,
        addr,
        wid: u32_at(&buf, off.wid).unwrap_or(0),
        id: u32_at(&buf, off.id).unwrap_or(0),
        name,
        name_form,
        type_: u32_at(&buf, off.kind).unwrap_or(0),
        level: u32_at(&buf, off.level).unwrap_or(0),
        hp: u32_at(&buf, off.hp).unwrap_or(0),
        max_hp: u32_at(&buf, off.max_hp).unwrap_or(0),
        x: f32_at(&buf, off.x),
        y: f32_at(&buf, off.y),
        z: f32_at(&buf, off.z),
        distance: f32_at(&buf, off.distance),
        feature: u32_at(&buf, off.feature).unwrap_or(0),
        env: u32_at(&buf, off.env).unwrap_or(0),
        flag_action: u32_at(&buf, off.flag_action).unwrap_or(0),
        mob_action: u32_at(&buf, off.mob_action).unwrap_or(0),
        mob_attack: u32_at(&buf, off.mob_attack).unwrap_or(0),
        buffs: u32_at(&buf, off.buffs).unwrap_or(0),
        count_buffs: u32_at(&buf, off.count_buffs).unwrap_or(0),
    })
}

/// Насколько прочитанная запись похожа на настоящую сущность.
/// Нужно, чтобы отличить рабочую схему цепочки от мусорной.
fn score_entity(e: &Entity) -> i32 {
    let mut score = 0;
    if e.wid != 0 {
        score += 2;
    }
    if e.id != 0 {
        score += 2;
    }
    if (1..=20).contains(&e.type_) {
        score += 2;
    }
    if e.level <= 200 {
        score += 1;
    }
    if !e.name.is_empty() {
        score += 4;
    }
    if e.max_hp > 0 && e.hp <= e.max_hp.saturating_mul(2) {
        score += 3;
    }
    if e.x.abs() < 100_000.0 && e.y.abs() < 100_000.0 && e.z.abs() < 100_000.0 {
        score += 1;
    }
    score
}

struct Container {
    count: u32,
    array: u64,
    scheme: &'static str,
}

/// Пройти цепочку и проверить контейнер.
fn try_container(
    proc: &Process,
    base: u64,
    off: &Offsets,
    chain: &[u64],
    array_off: u64,
    entry_add: u64,
    inline_last: bool,
    ptr_size: u32,
) -> Option<(Container, i32)> {
    if chain.is_empty() {
        return None;
    }
    let mut p = base;
    let upto = if inline_last {
        chain.len() - 1
    } else {
        chain.len()
    };
    for o in &chain[..upto] {
        let ptr = read_ptr(proc, p.checked_add(*o)?, ptr_size).ok()?;
        if ptr == 0 || (ptr_size == 4 && ptr >= 0x1_0000_0000) {
            return None;
        }
        p = ptr;
    }
    if inline_last {
        p = p.checked_add(*chain.last()?)?;
    }
    let count = u32_at(&read_bytes(proc, p.checked_add(off.count)?, 4).ok()?, 0)?;
    if count > MAX_ENTRIES {
        return None;
    }
    let array = p.checked_add(array_off)?;
    let mut score = 0;
    let sample = count.min(3);
    for i in 0..sample {
        let slot = array.checked_add(i as u64 * ptr_size as u64)?;
        let Ok(ptr) = read_ptr(proc, slot, ptr_size) else {
            score -= 5;
            continue;
        };
        if ptr == 0 {
            continue;
        }
        let addr = ptr.checked_add(entry_add)?;
        match read_entity(proc, addr, off, "?", 0) {
            Ok(e) => score += score_entity(&e),
            Err(_) => score -= 5,
        }
    }
    if count == 0 {
        score += 1;
    }
    Some((
        Container {
            count,
            array,
            scheme: if inline_last { "inline" } else { "ptr" },
        },
        score,
    ))
}

fn resolve(
    proc: &Process,
    base: u64,
    off: &Offsets,
    chain: &[u64],
    array_off: u64,
    entry_add: u64,
    ptr_size: u32,
) -> Result<Container, String> {
    let mut best: Option<(Container, i32)> = None;
    for inline in [false, true] {
        if let Some((c, score)) = try_container(
            proc, base, off, chain, array_off, entry_add, inline, ptr_size,
        ) {
            if best.as_ref().map(|(_, s)| score > *s).unwrap_or(true) {
                best = Some((c, score));
            }
        }
    }
    match best {
        Some((c, score)) if score > 0 => Ok(c),
        Some((c, _)) => Err(format!(
            "контейнер найден, но записи не похожи на сущности (count {}, схема {}); проверьте смещения",
            c.count, c.scheme
        )),
        None => Err("не удалось пройти цепочку указателей; проверьте client_offsets.ini".into()),
    }
}

fn collect(
    proc: &Process,
    base: u64,
    off: &Offsets,
    chain: &[u64],
    array_off: u64,
    entry_add: u64,
    kind: &'static str,
    ptr_size: u32,
    errors: &mut Vec<String>,
) -> (Vec<Entity>, String) {
    // Сразу показать причину: закрытая память (код 5) — это не «неверные
    // смещения», а запрет доступа, и лечится он правами/защитой клиента.
    if let Err(e) = read_bytes(proc, base, 4) {
        errors.push(format!("{}: база 0x{:08X}: {}", kind, base, e));
        return (Vec::new(), "—".into());
    }
    let c = match resolve(proc, base, off, chain, array_off, entry_add, ptr_size) {
        Ok(c) => c,
        Err(e) => {
            errors.push(format!("{}: {}", kind, e));
            return (Vec::new(), "—".into());
        }
    };
    let n = c.count.min(MAX_SAVED as u32);
    let mut out = Vec::new();
    for i in 0..n {
        let slot = c.array + i as u64 * ptr_size as u64;
        let ptr = match read_ptr(proc, slot, ptr_size) {
            Ok(p) if p != 0 => p,
            _ => continue,
        };
        let addr = ptr + entry_add;
        match read_entity(proc, addr, off, kind, i as usize) {
            Ok(e) => out.push(e),
            Err(e) => errors.push(format!("{} #{}: {}", kind, i, e)),
        }
    }
    (out, c.scheme.to_string())
}

fn build(
    proc: &Process,
    off: &Offsets,
    base: u64,
    source: &str,
    bits: u32,
    pointer_size: u32,
    warnings: Vec<String>,
) -> Snapshot {
    let mut errors = Vec::new();
    let (players, players_scheme) = collect(
        proc,
        base,
        off,
        &off.players_chain,
        off.players_array,
        off.players_entry_add,
        "игрок",
        pointer_size,
        &mut errors,
    );
    let (mobs, mobs_scheme) = collect(
        proc,
        base,
        off,
        &off.mobs_chain,
        off.mobs_array,
        off.mobs_entry_add,
        "моб",
        pointer_size,
        &mut errors,
    );
    Snapshot {
        process: proc.name.clone(),
        pid: proc.pid,
        base,
        base_source: source.to_string(),
        bits,
        pointer_size,
        warnings,
        players,
        mobs,
        errors,
        players_scheme,
        mobs_scheme,
        offsets: off.clone(),
    }
}

/// Сделать один снимок. `process` — имя exe, например `elementclient.exe`.
///
/// Пресет адресов — 32-битный. Для 64-битного клиента пробуем тот же RVA от
/// базы модуля (32-битный клиент грузится по 0x00400000, поэтому RVA =
/// base - 0x00400000). Если ни один кандидат не дал сущностей, возвращаем
/// первый снимок с ошибками и предупреждениями, а не выдуманные данные.
pub fn snapshot(process: &str) -> Result<Snapshot, String> {
    let off = Offsets::load();
    let proc = find_process(process)?;
    let bits = process_bits(proc.handle);
    let pointer_size = match off.pointer_size {
        4 | 8 => off.pointer_size,
        _ if bits == 32 => 4,
        _ => 8,
    };
    let mut warnings = Vec::new();
    if bits != off.preset_bits {
        warnings.push(format!(
            "процесс {}-битный, а пресет client_offsets.ini — для {}-битного клиента. \
             Пробую пересчитать адрес от базы модуля; если структуры в 64-битной \
             сборке сдвинуты, нужны её собственные смещения.",
            bits, off.preset_bits
        ));
    }

    let mut candidates: Vec<(u64, String)> = Vec::new();
    // Абсолютный адрес из пресета имеет смысл только для той же разрядности:
    // в 64-битном процессе чтение по 32-битному адресу падает с «код 5»
    // (доступ запрещён), и такой кандидат только сбивает с толку.
    if off.base != 0 && bits == off.preset_bits {
        candidates.push((off.base, "пресет client_offsets.ini".into()));
    }
    match module_info(&proc, &off.module) {
        Ok((mb, _size, name)) => {
            if off.base >= 0x0040_0000 {
                candidates.push((
                    mb + (off.base - 0x0040_0000),
                    format!("{} + RVA 0x{:X}", name, off.base - 0x0040_0000),
                ));
            }
            if off.base != 0 {
                candidates.push((mb + off.base, format!("{} + 0x{:X}", name, off.base)));
            }
            candidates.push((
                mb + off.module_offset,
                format!("{} + 0x{:X}", name, off.module_offset),
            ));
        }
        Err(e) => {
            warnings.push(e);
            // Список модулей может быть закрыт защитой клиента. Пробуем
            // типовые базы загрузки: 64-битный exe часто грузится по
            // 0x140000000, 32-битный — по 0x00400000.
            if off.base >= 0x0040_0000 {
                for ib in [0x1_4000_0000u64, 0x0040_0000u64] {
                    candidates.push((
                        ib + (off.base - 0x0040_0000),
                        format!("предполагаемая база 0x{:X} + RVA", ib),
                    ));
                }
            }
        }
    }
    let mut seen = Vec::new();
    candidates.retain(|(b, _)| {
        if seen.contains(b) {
            false
        } else {
            seen.push(*b);
            true
        }
    });

    let mut fallback = None;
    let mut tried: Vec<String> = Vec::new();
    for (base, source) in candidates.iter().cloned() {
        tried.push(format!("{} (0x{:X})", source, base));
        let snap = build(
            &proc,
            &off,
            base,
            &source,
            bits,
            pointer_size,
            warnings.clone(),
        );
        if !snap.players.is_empty() || !snap.mobs.is_empty() {
            return Ok(snap);
        }
        if fallback.is_none() {
            fallback = Some(snap);
        }
    }
    let mut snap =
        fallback.ok_or_else(|| "не удалось определить базу структур клиента".to_string())?;
    // Ни одна база не дала сущностей — говорим, какие проверяли: иначе
    // непонятно, что именно искать в своём пресете смещений.
    snap.warnings.push(format!(
        "проверенные базы: {}. Для 64-битного клиента смещения структур \
         другие: нужны свои значения цепочек и полей.",
        tried.join("; ")
    ));
    Ok(snap)
}

/// Сохранить снимок в `PWtool\Снимки\<время>_client\`.
pub fn save(snap: &Snapshot) -> Result<PathBuf, String> {
    let base = workspace::snapshots();
    let stamp = workspace::session_stamp();
    let mut dir = base.join(format!("{}_client", stamp));
    let mut n = 1;
    while dir.exists() {
        dir = base.join(format!("{}_client_{}", stamp, n));
        n += 1;
    }
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let (header, rows) = snap.csv_rows();
    csv::write(&dir.join("entities.csv"), &header, &rows)?;

    let mut md = String::from("# Снимок клиента (только чтение)\n\n");
    md.push_str(&format!(
        "Снято: {}\n\n```\n{}```\n\n",
        crate::time::format_datetime(crate::time::now_unix()),
        snap.summary()
    ));
    md.push_str("## Смещения этого снимка\n\n```\n");
    md.push_str(&format!(
        "base = 0x{:08X}\nbits = {}\npointer_size = {}\nplayers_chain = {:?}\nmobs_chain = {:?}\ncount = 0x{:X}\nname = 0x{:X}\nhp = 0x{:X}\nmax_hp = 0x{:X}\n",
        snap.offsets.base,
        snap.bits,
        snap.pointer_size,
        snap.offsets.players_chain,
        snap.offsets.mobs_chain,
        snap.offsets.count,
        snap.offsets.name,
        snap.offsets.hp,
        snap.offsets.max_hp
    ));
    md.push_str("```\n\n## Что это\n\n");
    md.push_str(
        "Снимок читает память локального клиента игры и связывает сетевые ID \
         с именем, типом, уровнем и HP. Он не доказывает структуру пакетов и не \
         заменяет разбор трафика: это независимая проверка «кто есть кто».\n\n",
    );
    md.push_str("## Ограничения\n\n");
    md.push_str(
        "- адреса из `client_offsets.ini` относятся к конкретной 32-битной сборке клиента;\n\
         - неподтверждённые поля помечены как кандидаты, их нельзя считать фактом;\n\
         - чтение памяти может требовать прав администратора и может быть запрещено правилами сервера.\n",
    );
    fs::write(dir.join("client_snapshot.md"), md).map_err(|e| e.to_string())?;
    crate::db::absorb_probe_snapshot(&dir)?;
    Ok(dir)
}

/// CLI: `pwtool probe [процесс] [снимков]`.
pub fn run(process: &str, count: usize) -> Result<(), String> {
    let count = count.max(1);
    for i in 0..count {
        let snap = snapshot(process)?;
        let dir = save(&snap)?;
        println!("снимок {}: {}", i + 1, dir.display());
        print!("{}", snap.summary());
        if i + 1 < count {
            std::thread::sleep(std::time::Duration::from_millis(1000));
        }
    }
    Ok(())
}

/// Полный текст настроек по умолчанию: пользователь может править и видеть,
/// что подтверждено, а что нет.
pub const DEFAULT_INI: &str = "\
# Смещения структур локального клиента PW для `pwtool probe` (ТОЛЬКО ЧТЕНИЕ).
# Адреса ниже — пресет для 32-битной сборки клиента. На другой версии их
# нужно перепроверить; неподтверждённое помечено «кандидат».
#
# base = 0  -> взять базу модуля module + module_offset
# base = 0x00C38B6C -> абсолютный адрес (пресет ниже)
#
# Цепочка: base + смещения; последнее звено — указатель на контейнер.

base = 0x00C38B6C
module = elementclient.exe
module_offset = 0

# Размер указателя: 0 — определить по процессу (32-битный -> 4, 64-битный -> 8).
pointer_size = 0
# Разрядность сборки, под которую написаны смещения ниже.
preset_bits = 32

# Структуры игроков: BA+0x1C +0x1C +0x20
players_chain = 0x1C, 0x1C, 0x20
# Структуры мобов/NPC/петов: BA+0x1C +0x1C +0x24
mobs_chain = 0x1C, 0x1C, 0x24

count = 0x14
players_array = 0x94
players_entry_add = 0
mobs_array = 0x1C
mobs_entry_add = 4

# Поля сущности (подтверждены пресетом, кроме помеченных).
wid = 0x120
id = 0x124
level = 0x128
hp = 0x130
max_hp = 0x178
kind = 0xB4          # 6 моб, 7 NPC, 9 пет
name = 0x274         # UText / wchar: форма определяется при чтении
x = 0x3C
y = 0x44
z = 0x40
distance = 0x298
feature = 0x268
env = 0x2CC
flag_action = 0x2D0
mob_action = 0x2DC
mob_attack = 0x2C8
buffs = 0x338
count_buffs = 0x340
";

/// Разбор ini и имени проверяются без запущенной игры.
pub fn self_check() -> BTreeMap<&'static str, String> {
    let mut m = BTreeMap::new();
    let o = Offsets::parse(DEFAULT_INI);
    m.insert("base", format!("0x{:08X}", o.base));
    m.insert("players_chain", format!("{:?}", o.players_chain));
    m.insert("mobs_chain", format!("{:?}", o.mobs_chain));
    m.insert("count", format!("0x{:X}", o.count));
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_default_ini() {
        let o = Offsets::parse(DEFAULT_INI);
        assert_eq!(o.base, 0x00C3_8B6C);
        assert_eq!(o.players_chain, vec![0x1C, 0x1C, 0x20]);
        assert_eq!(o.mobs_chain, vec![0x1C, 0x1C, 0x24]);
        assert_eq!(o.count, 0x14);
        assert_eq!(o.players_array, 0x94);
        assert_eq!(o.mobs_entry_add, 4);
    }

    #[test]
    fn parse_comments_and_unknown_keys() {
        let o = Offsets::parse("base = 0\n# комментарий\nhp = 0x130\nнеизвестно = 1\n");
        assert_eq!(o.base, 0);
        assert_eq!(o.hp, 0x130);
        // Остальные значения остаются из пресета.
        assert_eq!(o.max_hp, 0x178);
    }

    #[test]
    fn name_len32() {
        let mut buf = vec![0u8; 64];
        buf[0..4].copy_from_slice(&6u32.to_le_bytes());
        for (i, ch) in "Дракон".encode_utf16().enumerate() {
            let p = 4 + i * 2;
            buf[p..p + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let (s, form) = decode_name(&buf, 0);
        assert_eq!(s, "Дракон");
        assert_eq!(form, "len32");
    }

    #[test]
    fn name_raw_utf16() {
        let mut buf = vec![0u8; 64];
        for (i, ch) in "Моб".encode_utf16().enumerate() {
            let p = i * 2;
            buf[p..p + 2].copy_from_slice(&ch.to_le_bytes());
        }
        let (s, form) = decode_name(&buf, 0);
        assert_eq!(s, "Моб");
        assert_eq!(form, "raw");
    }

    #[test]
    fn name_empty_when_garbage() {
        let buf = vec![0xFFu8; 64];
        let (s, form) = decode_name(&buf, 0);
        assert!(s.is_empty());
        assert_eq!(form, "empty");
    }

    #[test]
    fn type_and_action_titles() {
        let mut e = Entity::default();
        e.type_ = 6;
        assert_eq!(e.type_title(), "моб");
        e.mob_action = 4;
        assert_eq!(e.action_title(), "умер");
    }
}
