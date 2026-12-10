// Графический интерфейс: перехват, расшифровка, таблицы, история гильдии и разбор боя.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align2, Color32, FontId, RichText, Stroke, Vec2};

use crate::{
    actions, batch, chat, clientlogs, compare, csv, damage, datagrid, db, dictfit, events, export,
    faction, fmt, history, iconlists, inspect, monitor, monsters, reports, sessions, setup,
    sidebyside, skill_names, theme, time, workspace,
};

// Все краски, отступы и радиусы — из общей темы (theme.rs). Здесь только
// смысловые имена, чтобы не искать определения по всему файлу.
use theme::{
    mix, tint, ACCENT, ACCENT_2, BAD, CARD, CARD_BORDER, C_AMBER, C_GOLD, C_GREEN, C_NEUTRAL,
    C_ORANGE, C_PINK, C_RED, C_SKY, C_TEAL, C_VIOLET, FAINT, FS_BODY, FS_CARD_TITLE, FS_DOT,
    FS_EMPTY, FS_HUGE, FS_ICON, FS_MICRO, FS_SMALL, FS_TINY, FS_TITLE, FS_VALUE, FS_WARN, GAP,
    GOOD, HEADING, INFO, MUTED, NAV, PAD, R_CARD, R_CTRL, R_PILL, TEXT, TILE, TILE_HOVER, WARN,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    /// Стартовый экран: все возможности приложения сразу.
    Overview,
    /// Единый захват: пишет трафик и сразу расшифровывает.
    Capture,
    /// Расшифровка готового файла.
    Analyze,
    /// Универсальная страница разборов: выбрал запись — открыл любой разбор.
    Analysis,
    /// Логи игрового клиента: хвост журналов и бои FightStat (только чтение).
    ClientLogs,
    /// Постоянная база: накопленные данные и происхождение каждого значения.
    Base,
    /// Просмотр игровых атласов и справочников иконок.
    GameAssets,
    Settings,
}

/// Пункт бокового меню.
struct NavItem {
    /// Значок.
    icon: &'static str,
    /// Название.
    title: &'static str,
    /// Подсказка под названием.
    hint: &'static str,
    /// Куда ведёт.
    tab: Tab,
    /// Цвет значка.
    color: Color32,
}

/// Боковое меню — один список на всё приложение.
///
/// Меню и снимок интерфейса берут пункты отсюда: иначе они рано или поздно
/// разойдутся, и в снимке будут не те разделы, что на экране.
const NAV_GROUPS: &[(&str, &[NavItem])] = &[
    (
        "Работа",
        &[
            NavItem {
                icon: "⌂",
                title: "Обзор",
                hint: "Все возможности программы на одной странице",
                tab: Tab::Overview,
                color: ACCENT,
            },
            NavItem {
                icon: "◉",
                title: "Захват",
                hint: "запись порта 29000 сразу с разбором",
                tab: Tab::Capture,
                color: ACCENT,
            },
            NavItem {
                icon: "✧",
                title: "Расшифровка",
                hint: "ключи, RC4/MPPC, pcap/pcapng",
                tab: Tab::Analyze,
                color: ACCENT,
            },
            NavItem {
                icon: "▧",
                title: "Разборы",
                hint: "любой разбор выбранной записи",
                tab: Tab::Analysis,
                color: ACCENT_2,
            },
        ],
    ),
    (
        "Данные",
        &[
            NavItem {
                icon: "◈",
                title: "База",
                hint: "накопленное и происхождение каждого значения",
                tab: Tab::Base,
                color: ACCENT,
            },
            NavItem {
                icon: "▧",
                title: "Игровые ресурсы",
                hint: "поиск и просмотр атласов иконок из клиента",
                tab: Tab::GameAssets,
                color: ACCENT_2,
            },
            NavItem {
                icon: "▤",
                title: "Логи клиента",
                hint: "журналы elementclient и бои FightStat",
                tab: Tab::ClientLogs,
                color: INFO,
            },
            NavItem {
                icon: "⚙",
                title: "Настройки",
                hint: "трей, вид окна, масштаб интерфейса",
                tab: Tab::Settings,
                color: MUTED,
            },
        ],
    ),
];

/// Какой разбор открыт на универсальной странице.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AnalysisView {
    /// Вся статистика записи на одной странице: только то, что расшифровано.
    All,
    /// Сводка по записи: что расшифровано, какой процент разобран.
    Summary,
    /// Все файлы записи в одном окне: текст, таблицы и hex.
    Files,
    /// Таблицы, собранные из этой записи.
    Tables,
    /// Разбор боя по этой записи.
    Damage,
    /// Чат из этой записи.
    Chat,
    /// Отчёты по этой записи.
    Reports,
    /// Покрытие расшифровки: что разобрано, что потеряно.
    Coverage,
    /// История гильдии из файлов игры.
    History,
    /// Единая лента событий: удары и чат по времени.
    Events,
    /// Бои Арены Авроры: команды, участники, рейтинг.
    Arena,
    /// Что стоит посмотреть: повторы, всплески, потери.
    Anomalies,
    /// Сравнение двух записей.
    Compare,
    /// Поиск по всем записям сразу.
    Search,
}

impl Tab {
    /// Название раздела — для хлебных крошек в шапке.
    fn title(self) -> &'static str {
        match self {
            Tab::Overview => "Обзор",
            Tab::Capture => "Захват",
            Tab::Analyze => "Расшифровка",
            Tab::Analysis => "Разборы",
            Tab::ClientLogs => "Логи клиента",
            Tab::Base => "База",
            Tab::GameAssets => "Игровые ресурсы",
            Tab::Settings => "Настройки",
        }
    }
}

impl AnalysisView {
    fn title(self) -> &'static str {
        match self {
            AnalysisView::All => "Всё",
            AnalysisView::Summary => "Сводка",
            AnalysisView::Files => "Файлы",
            AnalysisView::Tables => "Таблицы",
            AnalysisView::Damage => "Бой",
            AnalysisView::Chat => "Чат",
            AnalysisView::Reports => "Отчёты",
            AnalysisView::Coverage => "Покрытие",
            AnalysisView::History => "История гильдии",
            AnalysisView::Events => "События",
            AnalysisView::Arena => "Арена",
            AnalysisView::Anomalies => "Стоит посмотреть",
            AnalysisView::Compare => "Сравнение",
            AnalysisView::Search => "Поиск",
        }
    }

    fn icon(self) -> &'static str {
        match self {
            AnalysisView::All => "⊞",
            AnalysisView::Summary => "◈",
            AnalysisView::Files => "▤",
            AnalysisView::Tables => "▦",
            AnalysisView::Damage => "⚔",
            AnalysisView::Chat => "☷",
            AnalysisView::Reports => "▧",
            AnalysisView::Coverage => "◐",
            AnalysisView::History => "♜",
            AnalysisView::Events => "≡",
            AnalysisView::Arena => "⚑",
            AnalysisView::Anomalies => "!",
            AnalysisView::Compare => "⇄",
            AnalysisView::Search => "⌕",
        }
    }
}

/// Все файлы папки записи, включая вложенные: `таблицы\`, `разборы\`, `dump\`.
/// Пути возвращаются относительно папки записи — так список читается.
fn session_files(dir: &Path) -> Vec<(String, PathBuf, u64)> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((path, prefix)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let rel = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{}\\{}", prefix, name)
            };
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if name == "__pycache__" || name.starts_with('.') {
                    continue;
                }
                stack.push((entry.path(), rel));
            } else if meta.is_file() {
                out.push((rel, entry.path(), meta.len()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn file_kind(path: &Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()) {
        Some("pcap") | Some("pcapng") => "исходный трафик",
        Some("bin") => "расшифрованный поток",
        Some("csv") => "таблица",
        Some("md") => "отчёт",
        Some("pdf") => "отчёт PDF",
        Some("log") => "журнал",
        Some("txt") => "текст",
        _ => "файл",
    }
}

fn table_layout_id(path: Option<&Path>) -> &'static str {
    match path
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or_default()
    {
        "clan.csv" => "grid_tables_clan",
        "guilds.csv" => "grid_tables_guilds",
        "entities.csv" => "grid_tables_entities",
        _ => "grid_tables_other",
    }
}

fn table_description(path: Option<&Path>) -> Option<&'static str> {
    match path
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or_default()
    {
        "clan.csv" => Some(
            "Одна строка на персонажа. ID — игровой ID персонажа; остальные поля описывают его профиль в клане.",
        ),
        "guilds.csv" => Some(
            "ID — ID гильдии. Рейтинг единства — недельное значение из пакета. Мастер — ID персонажа; ник показан отдельно, если найден в базе. «Сцена» — поле пакета 4815; точное назначение пока не подтверждено.",
        ),
        "entities.csv" => Some(
            "Время (МСК) показано как дата и время по Москве, преобразованные из Unix-секунд; в исходном CSV остаётся число. Цель — ID сущности из поля цели; 0 означает, что цель не указана или неизвестна.",
        ),
        _ => None,
    }
}

fn table_hints(path: Option<&Path>, header: &[String]) -> Vec<String> {
    let name = path
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    header
        .iter()
        .map(|column| match (name, column.as_str()) {
            ("clan.csv", "id") => "Игровой ID персонажа.",
            ("clan.csv", "Никнейм") => "Имя персонажа из пакета.",
            ("clan.csv", "Титул") => "Титул персонажа, если он передан.",
            ("clan.csv", "Уровень") => "Уровень персонажа.",
            ("clan.csv", "Класс") => "Класс персонажа.",
            ("clan.csv", "Должность") => "Роль персонажа в гильдии.",
            ("clan.csv", "Доблесть") => "Значение доблести из пакета.",
            ("guilds.csv", "Сцена") => {
                "Поле пакета типа 4815. В этом разборе одинаковое у всех строк; точное значение не установлено."
            }
            ("guilds.csv", "ID") => "ID гильдии.",
            ("guilds.csv", "Рейтинг единства") => {
                "Недельный рейтинг единства гильдии; для истории по датам откройте «База → Единство по неделям»."
            }
            ("guilds.csv", "Мастер") => "Игровой ID персонажа, который является мастером.",
            ("guilds.csv", "Ник мастера") => "Подстановка из базы персонажей по ID мастера; «не найден в базе» означает, что запись о персонаже отсутствует.",
            ("entities.csv", "id") => "Игровой ID сущности.",
            ("entities.csv", "Никнейм") => "Имя сущности, если оно есть в пакете.",
            ("entities.csv", "Пакет") => "Тип пакета GNET, из которого получена строка.",
            ("entities.csv", "Время") | ("entities.csv", "Время (МСК)") => {
                "Дата и время по Москве, преобразованные из Unix timestamp в секундах. В исходном CSV сохраняется число."
            }
            ("entities.csv", "Цель") => "ID сущности в поле цели; 0 — цель не указана или неизвестна.",
            _ => "",
        })
        .map(str::to_string)
        .collect()
}

fn format_entity_timestamps(path: &Path, header: &mut [String], rows: &mut [Vec<String>]) {
    if path.file_name().and_then(|name| name.to_str()) != Some("entities.csv") {
        return;
    }
    let Some(column) = header.iter().position(|name| name == "Время") else {
        return;
    };
    header[column] = "Время (МСК)".into();
    for row in rows {
        let Some(value) = row.get_mut(column) else {
            continue;
        };
        if let Ok(timestamp) = value.trim().parse::<i64>() {
            *value = crate::time::format_datetime(timestamp);
        }
    }
}

fn observation_display_value(observation: &crate::base::Observation) -> String {
    if observation.parser == "tables.entities" && observation.field == "Время" {
        if let Ok(timestamp) = observation.value.trim().parse::<i64>() {
            return crate::time::format_datetime(timestamp);
        }
    }
    observation.value.clone()
}

/// Значок файла по расширению: одинаковые типы выглядят одинаково.
fn file_icon(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "csv" => "▦",
        "md" | "txt" | "log" | "json" => "▤",
        "pcap" | "pcapng" => "◈",
        "bin" => "⚙",
        "pdf" => "▧",
        _ => "·",
    }
}

fn profile_latest(profile: &BTreeMap<String, Vec<String>>, fields: &[&str]) -> Option<String> {
    fields
        .iter()
        .find_map(|field| profile.get(*field).and_then(|values| values.last()))
        .cloned()
}

fn profile_history(
    profile: &BTreeMap<String, Vec<String>>,
    fields: &[&str],
    current: &str,
) -> String {
    let mut history = Vec::new();
    for field in fields {
        if let Some(values) = profile.get(*field) {
            for value in values {
                if value != current && !history.contains(value) {
                    history.push(value.clone());
                }
            }
        }
    }
    history.join(", ")
}

fn profile_metric(profile: &BTreeMap<String, Vec<String>>, fields: &[&str]) -> String {
    profile_latest(profile, fields)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "—".into())
}

fn profile_other_metrics(profile: &BTreeMap<String, Vec<String>>) -> String {
    const PROFILE_FIELDS: &[&str] = &[
        "id",
        "ID",
        "ID персонажа",
        "Имя",
        "Никнейм",
        "Титул",
        "Класс",
        "Клан",
        "Гильдия",
        "Гильдия ID",
        "ID гильдии",
        "Уровень",
        "Должность",
        "Доблесть",
        "HP",
        "Здоровье",
        "Макс. HP",
        "Макс HP",
        "Защита",
        "Физ. защита",
        "Физическая защита",
        "Маг. защита",
        "Магическая защита",
        "Маг.Защита",
        "ПА",
        "ПЗ",
    ];
    profile
        .iter()
        .filter(|(field, _)| !PROFILE_FIELDS.contains(&field.as_str()))
        .filter_map(|(field, values)| values.last().map(|value| format!("{field}: {value}")))
        .collect::<Vec<_>>()
        .join("; ")
}

enum Job {
    /// Захват завершён: папка сессии готова, можно запускать разбор.
    Capture {
        /// Итог единого захвата (статистика + результат пост-обработки).
        summary: actions::CaptureSummary,
        /// Папка записи.
        dir: PathBuf,
    },
    Analyze {
        lines: Vec<String>,
        info: String,
        dir: PathBuf,
        saved: Option<history::Saved>,
        saved_src: String,
        gnet_packets: usize,
        connections: usize,
        s2c_bytes: usize,
        c2s_bytes: usize,
        table_files: Vec<PathBuf>,
        damage: damage::Analysis,
        /// Покрытие расшифровки: что разобрано, что осталось неизвестным.
        coverage: Option<sessions::Coverage>,
    },
    History {
        files: Vec<faction::HistoryFile>,
        errors: Vec<String>,
    },
    Damage {
        analysis: damage::Analysis,
    },
    Live(actions::LiveEvent),
    Blocks {
        blocks: Vec<faction::Block>,
    },
    Probe {
        dir: PathBuf,
        summary: String,
        errors: Vec<String>,
    },
    Opcodes {
        summary: Vec<String>,
        report: PathBuf,
        dump: PathBuf,
    },
    /// Пакетный разбор всех записей.
    Batch {
        report: batch::BatchReport,
    },
    DatabaseMerge {
        result: Result<crate::dbmerge::MergeResult, String>,
    },
    /// Восстановление ключа для записи без рукопожатия.
    Recover {
        outcome: actions::RecoverOutcome,
    },
    Error(String),
}

const WINDOW_TITLE: &str = "PWtool — перехват и разбор Perfect World";

/// Один экземпляр GUI: второй запуск не создаёт новое окно, а поднимает
/// уже открытое. Именованный мьютекс живёт, пока работает процесс.
#[cfg(windows)]
struct SingleInstance {
    mutex: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl Drop for SingleInstance {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::ReleaseMutex;
        unsafe {
            ReleaseMutex(self.mutex);
            CloseHandle(self.mutex);
        }
    }
}

#[cfg(windows)]
fn acquire_single_instance() -> Option<SingleInstance> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    const NAME: &str = "Local\\PWtool_SingleInstance";
    let wide: Vec<u16> = NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let mutex: HANDLE = unsafe { CreateMutexW(std::ptr::null(), 1, wide.as_ptr()) };
    if mutex.is_null() {
        // Не смогли создать мьютекс — лучше запустить приложение, чем блокировать.
        return Some(SingleInstance { mutex });
    }
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        unsafe { CloseHandle(mutex) };
        return None;
    }
    Some(SingleInstance { mutex })
}

/// Поднять уже открытое окно, если запустили вторую копию.
#[cfg(windows)]
fn focus_existing_window() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        FindWindowW, SetForegroundWindow, ShowWindow, SW_RESTORE,
    };
    let wide: Vec<u16> = WINDOW_TITLE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        let hwnd = FindWindowW(std::ptr::null(), wide.as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
    }
}

/// Вне Windows отдельного процесса-«предшественника» нет: поднимать нечего.
#[cfg(not(windows))]
fn focus_existing_window() {}

/// Стартовый размер окна под железо пользователя: на 1366×768 и на 1920×1080
/// окно целиком помещается на экране, а на большом мониторе остаётся просторно.
fn viewport_size() -> [f32; 2] {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN,
        };
        unsafe {
            let w = GetSystemMetrics(SM_CXSCREEN) as f32;
            let h = GetSystemMetrics(SM_CYSCREEN) as f32;
            if w > 0.0 && h > 0.0 {
                return [
                    (w * 0.86).clamp(860.0, 1360.0),
                    (h * 0.84).clamp(560.0, 860.0),
                ];
            }
        }
    }
    [1200.0, 740.0]
}

/// Иконка окна: 64×64 RGBA из `assets\pwtool_64.rgba` (см. tools\make_icon.py).
/// Встраивается в бинарник — рядом с exe никаких файлов не требуется.
fn window_icon() -> egui::IconData {
    const RGBA: &[u8] = include_bytes!("../../assets/pwtool_64.rgba");
    egui::IconData {
        rgba: RGBA.to_vec(),
        width: 64,
        height: 64,
    }
}

pub fn run() -> Result<(), String> {
    #[cfg(windows)]
    let _single = match acquire_single_instance() {
        Some(guard) => guard,
        None => {
            // Если окно спрятано в трей, одного ShowWindow мало: eframe держит
            // viewport скрытым. Просим саму копию показать окно через общий путь.
            crate::tray::request_restore_external();
            focus_existing_window();
            return Ok(());
        }
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size(viewport_size())
            .with_min_inner_size([700.0, 480.0])
            .with_title(WINDOW_TITLE)
            .with_icon(window_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "PWtool",
        options,
        Box::new(|cc| {
            // Всю палитру, шрифты и отступы задаёт тема (theme.rs).
            theme::install(&cc.egui_ctx);
            Ok(Box::new(App::new()) as Box<dyn eframe::App>)
        }),
    )
    .map_err(|e| e.to_string())
}

/// Фоновая задача интерфейса: свой канал событий и, если задача умеет
/// отменяться, свой флаг остановки.
///
/// Раньше у всех задач был один общий канал `App::rx`, и вторая задача
/// отнимала его у первой: события первой терялись, а «Остановить» гасило
/// не ту задачу. Теперь у каждой задачи свой канал, поэтому запись трафика
/// и снимок клиента не мешают друг другу.
struct JobSlot {
    /// Канал событий задачи.
    rx: Receiver<Job>,
    /// Флаг отмены (только у записи трафика).
    stop: Option<Arc<AtomicBool>>,
    /// Задача прислала итог.
    done: bool,
    /// Канал закрыт — задача завершилась, слот можно убрать.
    closed: bool,
}

/// Событие, которым фоновая задача завершается.
fn is_final(job: &Job) -> bool {
    !matches!(job, Job::Live(_))
}

struct App {
    tab: Tab,
    devices: Vec<String>,
    /// Адаптер для записи: None = все локальные IPv4 (LAN + TUN).
    dev_idx: Option<usize>,
    /// Боковое меню свёрнуто — таблицы получают всю ширину окна.
    nav_collapsed: bool,
    /// Режим разработки (PWTOOL_DEV=1): показываем отметку в журнале.
    dev_mode: bool,
    capture_file: String,
    pcap_file: String,
    out_dir: String,
    /// Новая запись — тестовая: её данные не вносятся в общую базу.
    skip_base_capture: bool,
    stop: Option<Arc<AtomicBool>>,
    /// Когда началась текущая запись — для таймера на пульте.
    capture_started: Option<Instant>,
    jobs: Vec<JobSlot>,
    monitor_rx: Option<Receiver<Vec<monitor::DevStats>>>,
    dev_stats: Vec<monitor::DevStats>,
    monitor_stop: Arc<AtomicBool>,
    busy: bool,
    /// Масштаб интерфейса: пользователь может уменьшить, если экран небольшой.
    zoom: f32,
    log: Vec<String>,
    header: Vec<String>,
    rows: Vec<Vec<String>>,
    grid: datagrid::DataGrid,
    saved: Vec<history::Saved>,
    selected: Option<usize>,
    table_files: Vec<PathBuf>,
    table_idx: usize,
    table_path: Option<PathBuf>,
    // история гильдии
    hist_dir: String,
    hist_files: Vec<faction::HistoryFile>,
    hist_checked: Vec<bool>,
    hist_events: Vec<faction::Event>,
    // Сколько записей отброшено из-за сброса счётчика id.
    hist_dropped: usize,
    // Фильтр вида события в ленте (None — показывать все).
    events_filter: Option<events::Kind>,
    // Поисковый запрос внутри ленты событий.
    events_query: String,
    // Поисковый запрос по всем записям.
    search_query: String,
    // Поиск уже выполнялся (чтобы не искать на каждый кадр).
    search_done: bool,
    // Индексы записей для сравнения.
    compare_a: usize,
    compare_b: usize,
    // Путь для восстановления ключа.
    recover_path: String,
    // Результат последнего восстановления.
    recover_result: Vec<String>,
    hist_grid: datagrid::DataGrid,
    hist_action: String,
    // история, найденная прямо в трафике
    traffic_blocks: Vec<faction::Block>,
    // как трактовать каждый найденный блок (тип истории)
    traffic_kind: Vec<faction::Kind>,
    // состояние своего захвата (права администратора, адаптеры)
    pcap: actions::PcapStatus,
    // Мастер первой настройки и сводка «что нового».
    //
    // Обе собираются с диска: список записей считает размер каждой папки,
    // а сводка обходит всё рабочее пространство. Каждый кадр это слишком
    // дорого, поэтому данные обновляются раз в несколько секунд.
    wizard: setup::Wizard,
    digest: setup::Digest,
    setup_at: Instant,
    setup_dirty: bool,
    // разбор боя
    dmg_dir: String,
    dmg: Option<damage::Analysis>,
    session_summary: Option<SessionSummary>,
    dmg_grid: datagrid::DataGrid,
    dmg_view: DmgView,
    // универсальная страница разборов
    /// Все записи, найденные в папке `Записи`.
    sessions: Vec<sessions::Session>,
    /// Короткая статистика записей — параллельно `sessions`.
    session_stats: Vec<sessions::Stats>,
    /// Какая запись выбрана на странице разборов.
    session_sel: Option<usize>,
    /// Фильтр записей: часть даты, времени или пути.
    session_filter: String,
    /// Начало и конец периода записей (пусто — без границы).
    session_from: String,
    session_to: String,
    /// Показывать только реально расшифрованные записи.
    session_only_decoded: bool,
    /// Записей на странице таблицы (0 — все).
    session_page_size: usize,
    /// Текущая страница таблицы записей.
    session_page: usize,
    /// Таблица записей: сортировка, ширины колонок, выделение.
    records_grid: datagrid::DataGrid,
    /// Подробности выбранной записи для сводной страницы «Всё».
    session_detail: SessionDetail,
    /// Запись, ожидающая подтверждения удаления.
    delete_pending: Option<PathBuf>,
    /// Бои Арены, найденные в выбранной записи.
    arena_fights: Vec<crate::arena::Fight>,
    /// Для какой папки посчитаны бои (чтобы не читать потоки каждый кадр).
    arena_dir: Option<PathBuf>,
    /// Фильтр по названию команды.
    arena_query: String,
    /// Показывать только бои с нашей командой и известными противниками.
    arena_only_known: bool,
    /// Выбранный бой.
    arena_sel: Option<usize>,
    /// Таблица боёв.
    arena_grid: datagrid::DataGrid,
    /// Какой разбор открыт для выбранной записи.
    analysis_view: AnalysisView,
    /// Покрытие расшифровки выбранной записи.
    coverage: Option<sessions::Coverage>,
    /// Файлы отчётов выбранной записи.
    session_reports: Vec<PathBuf>,
    /// Таблицы выбранной записи.
    session_tables: Vec<PathBuf>,
    /// База персонажей и прочих сущностей.
    database: db::Database,
    /// Постоянная база SQLite: наблюдения с происхождением.
    base_store: Option<crate::base::Base>,
    /// Таблица наблюдений в базе.
    base_grid: datagrid::DataGrid,
    /// Что показывать в базе: наблюдения, персонажи, недельная доблесть и справочники.
    base_view: BaseView,
    /// Понедельник выбранной недели доблести (дней от Unix-эпохи).
    base_week_start_day: Option<i64>,
    /// Поиск значения в базе — откуда оно взялось.
    base_query: String,
    /// Ключи объектов по строкам таблицы наблюдений — нужны, чтобы
    /// показать историю выбранного объекта.
    base_keys: Vec<(String, String)>,
    /// Поиск уже выполнялся (чтобы не искать на каждый кадр).
    base_searched: bool,
    /// Персонаж, выбранный в перечне слева: его история показывается
    /// рядом с таблицей.
    base_character: Option<u32>,
    /// Фильтр перечня персонажей слева: имя или ID.
    base_character_filter: String,
    /// Вкладка карточки выбранного объекта: личность, клан, предметы, урон, чат.
    base_card_tab: usize,
    /// Список записей на «Разборах» таблицей (как в C), а не компактным списком (как в B).
    analysis_list_table: bool,
    /// Левая колонка списка записей свёрнута — разбору больше ширины.
    analysis_list_collapsed: bool,
    /// Период вида «Единство по неделям»: неделя или месяц.
    base_unity_period: UnityPeriod,
    /// Выбранный месяц в виде «Единство»: год и номер месяца.
    base_unity_month: Option<(i64, u32)>,
    /// Источники и каталог результата для пользовательского объединения баз.
    merge_database_files: Vec<PathBuf>,
    merge_record_dirs: Vec<PathBuf>,
    merge_output_parent: PathBuf,
    merge_result: Option<(PathBuf, String, String)>,
    /// Показывать ли подробный разбор байтов в «Покрытии».
    coverage_detail: bool,
    /// Подписи навыков: загружаются один раз из `PWtool\skills\`.
    skill_names: skill_names::Book,
    /// Выбранный каталог игровых атласов.
    icon_category: usize,
    /// Выбранный набор смайлов в «Игровых ресурсах».
    icon_smiley_set: u32,
    /// Фильтр имени из каталога атласа.
    icon_query: String,
    /// Страница результатов каталога.
    icon_page: usize,
    /// Ленивая загрузка DDS и кеш видимых тайлов.
    icon_textures: iconlists::DdsTextures,
    /// Только предварительные совпадения навыков с именами ресурсов atlas.
    skill_icon_candidates: HashMap<usize, Vec<iconlists::SkillCandidate>>,
    /// Справочник монстров и снимок WID → существо (только чтение).
    monsters: monsters::Book,
    wids: monsters::WidMap,
    // просмотр чата из готового разбора
    chat_path: String,
    chat: Option<chat::Log>,
    chat_aliases: Vec<chat::Alias>,
    chat_emotes: Vec<chat::Emote>,
    chat_faces: Vec<chat::Face>,
    chat_kind: String,
    chat_channel: String,
    chat_set: String,
    chat_show_markup: bool,
    chat_table: bool,
    chat_sel: Option<usize>,
    chat_grid: datagrid::DataGrid,
    // логи игрового клиента (только чтение)
    client: clientlogs::Panel,
    client_grid: datagrid::DataGrid,
    client_tick: usize,
    /// Введённый вручную путь к папке element (экран «клиент не найден»).
    client_missing: String,
    // единый список всех разборов
    reports: Vec<reports::Entry>,
    report_sel: Option<usize>,
    report_filter: String,
    report_kind: String,
    /// Открытый файл вместе с загруженным содержимым (или ошибкой чтения).
    report_preview: Option<(PathBuf, Result<reports::Preview, String>)>,
    report_grid: datagrid::DataGrid,
    /// Просмотр любых файлов записи в одном окне.
    file_filter: String,
    file_sel: Option<PathBuf>,
    file_preview: Option<(PathBuf, Result<crate::fileview::Content, String>)>,
    file_grid: datagrid::DataGrid,
    // снимок памяти клиента игры (только чтение)
    probe_process: String,
    probe_note: String,
    /// Панели настройки вида открываются независимо для каждой таблицы.
    grid_settings: bool,
    hist_grid_settings: bool,
    dmg_grid_settings: bool,
    chat_grid_settings: bool,
    client_grid_settings: bool,
    report_grid_settings: bool,
    /// Иконка в трее: приложение может оставаться в памяти после закрытия окна.
    tray: crate::tray::Tray,
    /// Закрытие окна сворачивает приложение в трей, а не завершает его.
    close_to_tray: bool,
    /// Окно сейчас скрыто в трее.
    hidden: bool,
    /// Выход запрошен из меню трея: закрытие окна не перехватывается.
    quitting: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DmgView {
    Skills,
    Targets,
    Hits,
    Timeline,
    IncomingSkills,
    IncomingSources,
}

/// Что показано на странице постоянной базы.
#[derive(Clone, Copy, PartialEq, Eq)]
enum BaseView {
    /// Наблюдения: каждое значение вместе с его происхождением.
    Observations,
    /// Канонические персонажи.
    Characters,
    /// Недельная история доблести персонажей.
    WeeklyMerit,
    /// Недельная история рейтинга единства гильдий.
    WeeklyUnity,
    /// Имена из чата/поля зрения без однозначного ID.
    Candidates,
    /// Канонические гильдии.
    Guilds,
    /// События гильдий (пакет 4505).
    GuildEvents,
    /// Дипломатия/атрибуты гильдий (пакет 851).
    Diplomacy,
    /// Канонические факты.
    Facts,
}

impl BaseView {
    fn title(self) -> &'static str {
        match self {
            BaseView::Observations => "Происхождение",
            BaseView::Characters => "Персонажи",
            BaseView::WeeklyMerit => "Доблесть по неделям",
            BaseView::WeeklyUnity => "Единство по неделям",
            BaseView::Candidates => "Имена-кандидаты",
            BaseView::Guilds => "Гильдии",
            BaseView::GuildEvents => "События гильдий",
            BaseView::Diplomacy => "Дипломатия",
            BaseView::Facts => "Факты",
        }
    }
}

fn week_start_day(day: i64) -> i64 {
    db::week_start_day(day)
}

fn week_label(start_day: i64) -> String {
    let (year, month, day) = crate::time::civil_from_days(start_day);
    let (end_year, end_month, end_day) = crate::time::civil_from_days(start_day + 6);
    format!(
        "{:02}.{:02}.{:04} — {:02}.{:02}.{:04}",
        day, month, year, end_day, end_month, end_year
    )
}

/// Период вида «Единство по неделям»: одна неделя или целый месяц.
#[derive(Clone, Copy, PartialEq, Eq)]
enum UnityPeriod {
    Week,
    Month,
}

impl UnityPeriod {
    fn title(self) -> &'static str {
        match self {
            UnityPeriod::Week => "Неделя",
            UnityPeriod::Month => "Месяц",
        }
    }
}

/// Название месяца с годом: «декабрь 2026».
fn month_label(year: i64, month: u32) -> String {
    const NAMES: [&str; 12] = [
        "январь",
        "февраль",
        "март",
        "апрель",
        "май",
        "июнь",
        "июль",
        "август",
        "сентябрь",
        "октябрь",
        "ноябрь",
        "декабрь",
    ];
    let index = month.clamp(1, 12) as usize - 1;
    format!("{} {}", NAMES[index], year)
}

/// Сдвиг месяца на шаг вперёд или назад.
fn shift_month(year: i64, month: u32, step: i64) -> (i64, u32) {
    let total = year * 12 + (month.clamp(1, 12) as i64 - 1) + step;
    (total.div_euclid(12), total.rem_euclid(12) as u32 + 1)
}

/// Как подтверждена связь персонажа с сущностями из таблиц записи.
fn match_link_text(link: &crate::base::CharacterLink) -> String {
    let mut parts = Vec::new();
    if link.by_id > 0 {
        parts.push(format!("игровой ID · {}", link.by_id));
    }
    if link.by_nickname > 0 {
        parts.push(format!("ник из состава · {}", link.by_nickname));
    }
    if link.conflicts > 0 {
        parts.push(format!("спорных · {}", link.conflicts));
    }
    if parts.is_empty() {
        "только по составу записи".to_string()
    } else {
        parts.join(", ")
    }
}

/// Последний день, за который есть рейтинг единства.
///
/// Нужен, чтобы месяц по умолчанию совпадал с месяцем наблюдений: запись,
/// начавшаяся в прошлой неделе, относится к тому месяцу, где были её дни.
fn latest_unity_day(rows: Option<&[db::WeeklyGuildUnityRow]>) -> Option<i64> {
    let rows = rows?;
    rows.iter()
        .filter_map(|row| {
            let weekday = row.daily.iter().rposition(|value| value.is_some())?;
            Some(row.week_start_day + weekday as i64)
        })
        .max()
}

#[derive(Clone)]
struct SessionSummary {
    pcap: PathBuf,
    dir: PathBuf,
    gnet_packets: usize,
    connections: usize,
    s2c_bytes: usize,
    c2s_bytes: usize,
    table_files: Vec<PathBuf>,
    damage: damage::Analysis,
    report: PathBuf,
}

/// Сводка выбранной записи для страницы «Всё».
///
/// Здесь только то, что реально расшифровано и разложено по папке: таблицы,
/// чат, бой и отчёты. Недостающие части просто не попадают в сводку — пустых
/// разделов на странице нет.
#[derive(Clone, Default)]
struct SessionDetail {
    /// Файлы таблиц: имя, строк, колонок, размер.
    tables: Vec<(String, usize, usize, u64)>,
    /// Заголовок чата.
    chat_header: Vec<String>,
    /// Все реплики чата (для показа берутся первые).
    chat_rows: Vec<Vec<String>>,
    /// Активность чата: счётчики по ровным интервалам времени.
    chat_buckets: Vec<u64>,
    /// Границы шкалы активности (секунды от начала записи).
    chat_span: (f64, f64),
    /// Заголовок и строки разбора боя (`dump\damage.csv`).
    damage_header: Vec<String>,
    damage: Vec<Vec<String>>,
    /// Топ навыков по урону: подпись и сумма.
    damage_top: Vec<(String, u64)>,
    /// Отчёты: имя и размер.
    reports: Vec<(String, u64)>,
}

impl SessionDetail {
    /// Прочитать подробности записи. Вызывается при выборе записи, не каждый кадр.
    fn scan(dir: &Path) -> Self {
        let mut d = Self::default();
        let csv_files = |dir: &Path| -> Vec<PathBuf> {
            let mut v: Vec<PathBuf> = fs::read_dir(dir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.extension()
                        .and_then(|x| x.to_str())
                        .map(|x| x.eq_ignore_ascii_case("csv"))
                        .unwrap_or(false)
                })
                .collect();
            v.sort();
            v
        };
        // Таблицы: строки и колонки каждой.
        for path in csv_files(&dir.join(sessions::TABLES_DIR)) {
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            let (header, rows) = actions::read_csv(&path).unwrap_or_default();
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            d.tables.push((name, rows.len(), header.len(), size));
        }
        // Чат: в корне записи или в папке таблиц.
        let chat = [dir.join(crate::chatextract::FILE_NAME), dir.join(sessions::TABLES_DIR).join(crate::chatextract::FILE_NAME)]
            .into_iter()
            .find(|p| p.is_file());
        if let Some(chat) = chat {
            if let Ok((header, rows)) = actions::read_csv(&chat) {
                // Активность по времени: ровные интервалы между первой и последней репликой.
                if let Some(k) = header.iter().position(|h| h == "время") {
                    let times: Vec<f64> = rows
                        .iter()
                        .filter_map(|r| r.get(k)?.trim().parse::<f64>().ok())
                        .collect();
                    if let (Some(first), Some(last)) =
                        (times.first().copied(), times.last().copied())
                    {
                        let span = (last - first).max(1.0);
                        let bins = 24;
                        let mut buckets = vec![0u64; bins];
                        for t in &times {
                            let idx =
                                (((t - first) / span * bins as f64) as usize).min(bins - 1);
                            buckets[idx] += 1;
                        }
                        d.chat_buckets = buckets;
                        d.chat_span = (first, last);
                    }
                }
                d.chat_header = header;
                d.chat_rows = rows;
            }
        }
        // Бой: сводка по навыкам из полного дампа.
        if let Ok((header, rows)) =
            actions::read_csv(&dir.join(sessions::DUMP_DIR).join("damage.csv"))
        {
            // Топ навыков по урону.
            if let (Some(name), Some(total)) = (
                header.iter().position(|h| h == "name"),
                header.iter().position(|h| h == "total"),
            ) {
                let mut sums: HashMap<String, u64> = HashMap::new();
                for row in &rows {
                    let key = row.get(name).cloned().unwrap_or_default();
                    let value = row
                        .get(total)
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .unwrap_or(0);
                    *sums.entry(key).or_insert(0) += value;
                }
                let mut top: Vec<(String, u64)> = sums.into_iter().collect();
                top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
                top.truncate(8);
                d.damage_top = top;
            }
            d.damage_header = header;
            d.damage = rows;
        }
        // Отчёты.
        if let Ok(rd) = fs::read_dir(dir.join(sessions::REPORTS_DIR)) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect();
            files.sort();
            for p in files {
                let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                d.reports.push((
                    p.file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    size,
                ));
            }
        }
        d
    }
}

impl App {
    fn new() -> Self {
        let (devices, log) = match actions::device_list() {
            Ok(d) => (d, Vec::new()),
            Err(e) => (Vec::new(), vec![format!("адаптеры: {}", e)]),
        };
        // По умолчанию пишем со ВСЕХ локальных IPv4 (LAN + TUN-адаптер прокси):
        // так не нужно угадывать, через какой адаптер пойдёт игровой трафик,
        // а копии одного кадра убираются по хэшу (см. actions::capture).
        let dev_idx: Option<usize> = None;
        let saved = history::list();
        let selected = if saved.is_empty() { None } else { Some(0) };
        let (header, rows) = saved
            .first()
            .map(|s| (s.header.clone(), s.data.clone()))
            .unwrap_or_default();
        let first_dir = saved.first().map(|s| s.dir.clone());
        let reports = reports::discover();
        let report_sel = if reports.is_empty() { None } else { Some(0) };
        // Записи и их статистика: список и числа считаются с диска один раз,
        // а страница разборов только показывает их.
        let sessions = sessions::list();
        let session_stats = sessions
            .iter()
            .map(|s| sessions::Stats::scan(&s.dir))
            .collect();
        let mut app = Self {
            tab: Tab::Overview,
            devices,
            dev_idx,
            nav_collapsed: false,
            dev_mode: std::env::var("PWTOOL_DEV").is_ok(),
            capture_file: workspace::planned_capture_path()
                .to_string_lossy()
                .into_owned(),
            pcap_file: String::new(),
            out_dir: workspace::planned_session().to_string_lossy().into_owned(),
            skip_base_capture: workspace::read_setting("capture", "skip_base", false),
            stop: None,
            capture_started: None,
            jobs: Vec::new(),
            monitor_rx: None,
            dev_stats: Vec::new(),
            monitor_stop: Arc::new(AtomicBool::new(true)),
            busy: false,
            zoom: 1.0,
            log,
            grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            header,
            rows,
            saved,
            selected,
            table_files: Vec::new(),
            table_idx: 0,
            table_path: None,
            hist_dir: String::new(),
            hist_files: Vec::new(),
            hist_checked: Vec::new(),
            hist_events: Vec::new(),
            hist_dropped: 0,
            events_filter: None,
            events_query: String::new(),
            search_query: String::new(),
            search_done: false,
            compare_a: 0,
            compare_b: 1,
            recover_path: String::new(),
            recover_result: Vec::new(),
            hist_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            hist_action: "все".into(),
            traffic_blocks: Vec::new(),
            traffic_kind: Vec::new(),
            pcap: actions::pcap_status(),
            dmg_dir: String::new(),
            dmg: None,
            session_summary: None,
            dmg_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            dmg_view: DmgView::Skills,
            sessions,
            session_stats,
            session_sel: None,
            session_filter: String::new(),
            session_from: String::new(),
            session_to: String::new(),
            session_only_decoded: true,
            session_page_size: 20,
            session_page: 0,
            records_grid: {
                // Таблица записей выше сводки: хватит нескольких строк,
                // а остальная высота нужна разбору выбранной записи.
                let mut grid = datagrid::DataGrid::new(Vec::new(), Vec::new());
                grid.prefs.height = 320.0;
                grid
            },
            session_detail: SessionDetail::default(),
            delete_pending: None,
            arena_fights: Vec::new(),
            arena_dir: None,
            arena_query: String::new(),
            arena_only_known: true,
            arena_sel: None,
            arena_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            analysis_view: AnalysisView::All,
            coverage: None,
            session_reports: Vec::new(),
            session_tables: Vec::new(),
            database: db::Database::load(),
            base_store: crate::base::Base::open(&db::ensure_dir()).ok(),
            base_grid: {
                // Таблица базы шире и выше остальных: в ней много колонок.
                let mut grid = datagrid::DataGrid::new(Vec::new(), Vec::new());
                grid.prefs.height = 560.0;
                grid
            },
            base_view: BaseView::Characters,
            base_week_start_day: None,
            base_query: String::new(),
            base_keys: Vec::new(),
            base_searched: false,
            base_character: None,
            base_character_filter: String::new(),
            base_card_tab: 0,
            analysis_list_table: false,
            analysis_list_collapsed: false,
            base_unity_period: UnityPeriod::Week,
            base_unity_month: None,
            merge_database_files: Vec::new(),
            merge_record_dirs: Vec::new(),
            merge_output_parent: db::ensure_dir().join("Объединённые"),
            merge_result: None,
            coverage_detail: false,
            skill_names: skill_names::Book::load_from_base(),
            icon_category: 0,
            icon_smiley_set: 0,
            icon_query: String::new(),
            icon_page: 0,
            icon_textures: iconlists::DdsTextures::default(),
            skill_icon_candidates: HashMap::new(),
            monsters: monsters::Book::load_from_base(),
            wids: monsters::WidMap::load_latest(),
            chat_path: chat::default_path().to_string_lossy().into_owned(),
            chat: None,
            chat_aliases: chat::load_aliases(),
            chat_emotes: chat::load_emotes(),
            chat_faces: chat::load_faces(),
            chat_kind: "все".into(),
            chat_channel: "все".into(),
            chat_set: "все".into(),
            chat_show_markup: false,
            chat_table: true,
            chat_sel: None,
            chat_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            client: clientlogs::Panel::new(),
            client_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            client_tick: 0,
            client_missing: String::new(),
            reports,
            report_sel,
            report_filter: String::new(),
            report_kind: "все".into(),
            report_preview: None,
            report_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            file_filter: String::new(),
            file_sel: None,
            file_preview: None,
            file_grid: datagrid::DataGrid::new(Vec::new(), Vec::new()),
            probe_process: "elementclient.exe".into(),
            probe_note: String::new(),
            grid_settings: false,
            hist_grid_settings: false,
            dmg_grid_settings: false,
            chat_grid_settings: false,
            client_grid_settings: false,
            report_grid_settings: false,
            tray: crate::tray::Tray::new(),
            wizard: setup::build(),
            digest: setup::digest(),
            setup_at: Instant::now(),
            setup_dirty: false,
            close_to_tray: workspace::read_setting("window", "close_to_tray", true),
            hidden: false,
            quitting: false,
        };
        // Кандидаты строятся один раз из локального каталога skills.db; они
        // остаются явно помеченными как строковые эвристики в интерфейсе.
        let skill_refs = app
            .base_store
            .as_ref()
            .and_then(|base| base.skill_icon_refs().ok())
            .unwrap_or_default();
        if let Some(skill_category) = iconlists::categories().iter().find(|c| c.key == "skill") {
            for entry in &skill_category.entries {
                let candidates = skill_category.skill_candidates(entry.index, &skill_refs);
                if !candidates.is_empty() {
                    app.skill_icon_candidates.insert(entry.index, candidates);
                }
            }
        }
        // Высота по умолчанию под каждый экран; ini-файл пользователя перекроет её.
        app.grid.prefs.height = 460.0;
        app.hist_grid.prefs.height = 460.0;
        if let Some(dir) = first_dir {
            app.load_table_files(&dir, "clan.csv");
        }
        let layout = workspace::table_layout_file();
        app.hist_grid.load_layout(&layout, "grid_history");
        app.dmg_grid.load_layout(&layout, "grid_damage");
        app.chat_grid.load_layout(&layout, "grid_chat");
        app.base_grid.load_layout(&layout, "base_grid");
        app.client_grid.load_layout(&layout, "grid_clientlogs");
        app.client_grid.prefs.height = 420.0;
        app.report_grid.load_layout(&layout, "grid_reports");
        app.report_grid.prefs.height = 380.0;
        app.file_grid.load_layout(&layout, "grid_files");
        app.file_grid.prefs.height = 460.0;
        // Чат грузится из записей: файл `чат_весь.csv` извлекается рядом
        // с `s2c.bin`. Старый путь из «Разбора боя» тоже учитывается.
        for candidate in [chat::default_path(), chat::find_in_sessions()] {
            if candidate.exists() {
                app.load_chat(&candidate);
                break;
            }
        }
        app.start_monitor();
        app
    }

    /// Обновить мастер и сводку: они собираются с диска, поэтому не каждый
    /// кадр. Обычно хватает обновления раз в несколько секунд, а после
    /// захвата данные нужны сразу — тогда просим обновить принудительно.
    fn refresh_setup(&mut self, force: bool) {
        let due = self.setup_dirty || self.setup_at.elapsed() >= Duration::from_secs(3);
        if !force && !due {
            return;
        }
        self.wizard = setup::build();
        self.digest = setup::digest();
        self.setup_at = Instant::now();
        self.setup_dirty = false;
    }

    fn start_monitor(&mut self) {
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(true));
        if let Ok(devs) = actions::raw_devices() {
            monitor::spawn(devs, tx, stop.clone());
            self.monitor_rx = Some(rx);
            self.monitor_stop = stop;
        }
    }

    fn say(&mut self, s: impl Into<String>) {
        self.log.push(s.into());
        if self.log.len() > 200 {
            self.log.remove(0);
        }
    }

    /// Снимок текущего состояния окна.
    ///
    /// Нужен, когда вёрстка «поехала»: по снимку видно, что программа
    /// считает своим состоянием — размеры, колонки, фильтры, что выбрано.
    /// Это точнее скриншота: тут нет ничего лишнего, зато есть числа.
    fn build_snapshot(&self, ctx: &egui::Context) -> inspect::Snapshot {
        let mut s = inspect::Snapshot::new();
        let rect = ctx.content_rect();
        s.put(
            "окно",
            format!("{:.0} × {:.0}", rect.width(), rect.height()),
        );
        s.put("масштаб", format!("{:.0}%", self.zoom * 100.0));
        s.put(
            "меню",
            if self.nav_collapsed {
                "свёрнуто"
            } else {
                "развёрнуто"
            },
        );
        s.put(
            "плотный вид",
            if rect.width() < 1180.0 || rect.height() < 780.0 {
                "да"
            } else {
                "нет"
            },
        );
        s.place("раздел", self.tab.title());
        if self.tab == Tab::Analysis {
            s.place("подраздел", self.analysis_view.title());
        }
        s.note(
            "режим",
            if self.dev_mode {
                "разработка"
            } else {
                "обычный"
            },
        );
        s.note(
            "прав администратора",
            if self.pcap.admin {
                "есть"
            } else {
                "нет"
            },
        );
        s.note(
            "адаптеров",
            self.pcap
                .devices
                .as_ref()
                .map(|d| d.len())
                .unwrap_or(0)
                .to_string(),
        );
        s.note("записей", self.sessions.len().to_string());
        s.note(
            "персонажей в базе",
            self.database.characters.len().to_string(),
        );
        s.note(
            "последняя запись",
            self.sessions
                .last()
                .map(|x| x.title())
                .unwrap_or_else(|| "нет".into()),
        );
        s.grids.push(Self::grid_info(
            table_layout_id(self.table_path.as_deref()),
            "Таблицы записи",
            &self.grid,
        ));
        s.grids.push(Self::grid_info(
            "grid_history",
            "История гильдии",
            &self.hist_grid,
        ));
        s.grids
            .push(Self::grid_info("grid_damage", "Разбор боя", &self.dmg_grid));
        s.grids
            .push(Self::grid_info("grid_chat", "Чат", &self.chat_grid));
        s.grids.push(Self::grid_info(
            "grid_clientlogs",
            "Логи клиента",
            &self.client_grid,
        ));
        s.grids
            .push(Self::grid_info("grid_reports", "Отчёты", &self.report_grid));
        s.log = self.log.iter().rev().take(20).rev().cloned().collect();
        s.tree = self.layout_tree(ctx);
        // Исходник текущего раздела: пользователь присылает снимок и сразу
        // видно, какой код эту страницу рисует.
        if let Some(code) = inspect::source_of(self.section_fn()) {
            s.code.push((self.section_fn().to_string(), code));
        }
        s
    }

    /// Пункты бокового меню — единый источник для отрисовки и снимка.
    fn nav_groups() -> &'static [(&'static str, &'static [NavItem])] {
        NAV_GROUPS
    }

    /// Имя функции, которая рисует текущий раздел.
    fn section_fn(&self) -> &'static str {
        match self.tab {
            Tab::Overview => "overview_ui",
            Tab::Capture => "capture_ui",
            Tab::Analyze => "analyze_ui",
            Tab::Analysis => match self.analysis_view {
                AnalysisView::All => "analysis_all",
                AnalysisView::Summary => "analysis_summary",
                AnalysisView::Files => "analysis_files",
                AnalysisView::Tables => "analysis_tables",
                AnalysisView::Damage => "analysis_damage",
                AnalysisView::Chat => "analysis_chat",
                AnalysisView::Reports => "analysis_reports",
                AnalysisView::Coverage => "analysis_coverage",
                AnalysisView::History => "history_ui",
                AnalysisView::Events => "analysis_events",
                AnalysisView::Arena => "analysis_arena",
                AnalysisView::Anomalies => "analysis_anomalies",
                AnalysisView::Compare => "analysis_compare",
                AnalysisView::Search => "analysis_search",
            },
            Tab::ClientLogs => "client_logs_ui",
            Tab::Base => "base_ui",
            Tab::GameAssets => "game_assets_ui",
            Tab::Settings => "settings_ui",
        }
    }

    /// Дерево вёрстки текущей страницы.
    ///
    /// Собирается из того, что программа сама знает о своих размерах:
    /// ширина окна, ширина меню, площадь каждой таблицы и её колонки.
    /// Пустые и обрезанные узлы видно сразу — это и есть «поехавшая»
    /// вёрстка.
    fn layout_tree(&self, ctx: &egui::Context) -> Vec<inspect::LayoutNode> {
        let rect = ctx.content_rect();
        let nav_w = if self.nav_collapsed {
            58.0
        } else if rect.width() < 1180.0 || rect.height() < 780.0 {
            210.0
        } else {
            238.0
        };
        let mut root = inspect::LayoutNode::new("окно", "PWtool");
        root.size(rect.width(), rect.height());
        root.detail("масштаб", format!("{:.0}%", self.zoom * 100.0));

        let mut nav = inspect::LayoutNode::new("меню", "боковая панель");
        nav.size(nav_w, rect.height());
        nav.detail(
            "состояние",
            if self.nav_collapsed {
                "свёрнуто"
            } else {
                "развёрнуто"
            },
        );
        nav.detail(
            "пунктов",
            Self::nav_groups()
                .iter()
                .map(|(_, items)| items.len())
                .sum::<usize>()
                .to_string(),
        );
        root.child(nav);

        let mut main = inspect::LayoutNode::new("раздел", self.tab.title());
        main.size(rect.width() - nav_w, rect.height());
        if self.tab == Tab::Analysis {
            main.detail("подраздел", self.analysis_view.title());
        }
        main.detail("масштаб", format!("{:.0}%", self.zoom * 100.0));

        // Таблицы, которые видны на этой странице.
        let grids: [(&str, &str, &datagrid::DataGrid); 7] = [
            (
                table_layout_id(self.table_path.as_deref()),
                "Таблицы записи",
                &self.grid,
            ),
            ("grid_history", "История гильдии", &self.hist_grid),
            ("grid_damage", "Разбор боя", &self.dmg_grid),
            ("grid_chat", "Чат", &self.chat_grid),
            ("grid_clientlogs", "Логи клиента", &self.client_grid),
            ("grid_reports", "Отчёты", &self.report_grid),
            ("base_grid", "База", &self.base_grid),
        ];
        for (id, title, g) in grids {
            if g.rows.is_empty() && g.last_widths.is_empty() {
                continue;
            }
            let plan = g.plan();
            let mut node = inspect::LayoutNode::new("таблица", title);
            let width: f32 = g.last_widths.iter().sum();
            node.size(width, plan.area_h);
            node.detail("id", id);
            node.detail("строк", format!("{} из {}", plan.rows.len(), g.rows.len()));
            if !g.filter.trim().is_empty() {
                node.detail("фильтр", g.filter.trim().to_string());
            }
            if let Some(col) = g.sort_col {
                node.detail(
                    "сортировка",
                    format!(
                        "{} {}",
                        g.header.get(col).cloned().unwrap_or_default(),
                        if g.sort_desc { "↓" } else { "↑" }
                    ),
                );
            }
            node.detail(
                "колонок",
                format!(
                    "{} (скрыто {})",
                    g.prefs.visible().len(),
                    g.prefs.hidden.len()
                ),
            );
            main.child(node);
        }
        root.child(main);
        vec![root]
    }

    /// Сведения о таблице для снимка.
    fn grid_info(id: &str, title: &str, g: &datagrid::DataGrid) -> inspect::GridInfo {
        let mut info = inspect::GridInfo::new(id, title);
        let plan = g.plan();
        let hidden: Vec<usize> = (0..g.header.len())
            .filter(|i| g.prefs.hidden.get(*i).copied().unwrap_or(false))
            .collect();
        info.set_columns(&g.header, &plan.cols, &hidden, &g.last_widths);
        info.rows_total = g.rows.len();
        info.rows_shown = plan.rows.len();
        info.filter = g.filter.clone();
        info.sort = g
            .sort_col
            .map(|c| (g.header.get(c).cloned().unwrap_or_default(), g.sort_desc));
        info.area_h = plan.area_h;
        info.content_h = plan.content_h;
        info.row_h = g.prefs.row_h;
        info.selected = g.selected_row_text();
        // Первые строки того, что реально видно: в HTML-снимке по ним
        // сразу понятно, не поехали ли колонки.
        info.set_sample(&g.rows, &plan.cols, 8);
        info
    }

    /// Сделать снимок окна и сохранить его в `PWtool\Снимки`.
    ///
    /// Пишутся три файла — по одному и тому же содержимому:
    ///   * `.txt`  — читаемый текст: окно, таблицы, фильтры, журнал;
    ///   * `.json` — то же в виде дерева (для разбора программой);
    ///   * `.html` — вид вёрстки в браузере (можно распечатать в PDF).
    ///
    /// Кроме файлов со временем в имени всегда пишется `последний.*` —
    /// чтобы прислать можно было одни и те же файлы, не разбираясь в датах.
    /// Текст снимка попадает в буфер обмена.
    /// Снимок интерфейса сразу в PDF.
    ///
    /// PDF делает внешний скрипт `tools/md_to_pdf.py`: он умеет только
    /// Markdown, поэтому снимок сначала пишется как `.md`, а потом
    /// превращается в PDF тем же путём, что и обычные отчёты.
    fn snapshot_pdf(&mut self, ctx: &egui::Context) {
        let snap = self.build_snapshot(ctx);
        let dir = workspace::snapshots();
        let _ = fs::create_dir_all(&dir);
        let md = dir.join("последний.md");
        if fs::write(&md, snap.markdown()).is_err() {
            self.say("не удалось сохранить снимок интерфейса");
            return;
        }
        match reports::export_pdf(&md) {
            Ok(p) => self.say(format!("PDF: {}", p.display())),
            Err(e) => self.say(format!("PDF не сделан: {}", e)),
        }
    }

    fn take_snapshot(&mut self, ctx: &egui::Context) {
        let snap = self.build_snapshot(ctx);
        let text = snap.text();
        ctx.copy_text(text.clone());
        let dir = workspace::snapshots();
        let _ = fs::create_dir_all(&dir);
        let stamp = workspace::session_stamp();
        let mut written: Vec<String> = Vec::new();
        let mut ok = true;
        for (ext, body) in [
            ("txt", text.clone()),
            ("json", snap.json()),
            ("html", snap.html()),
            ("md", snap.markdown()),
        ] {
            let name = format!("последний.{}", ext);
            let path = dir.join(&name);
            if fs::write(&path, &body).is_ok() {
                let dated = dir.join(format!("снимок-{}.{}", stamp, ext));
                if fs::write(&dated, &body).is_ok() {
                    written.push(name);
                }
            } else {
                ok = false;
            }
        }
        if ok && !written.is_empty() {
            self.say(format!(
                "снимок интерфейса сохранён: {} (текст в буфере обмена)",
                written.join(", ")
            ));
        } else {
            self.say("не удалось сохранить снимок интерфейса");
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.monitor_rx {
            match rx.try_recv() {
                Ok(stats) => {
                    self.dev_stats = stats;
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
                Err(TryRecvError::Disconnected) => self.monitor_rx = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        // Разбираем накопившиеся очереди за кадр: итог не должен застревать
        // за сотнями событий, иначе кнопка «Остановить» кажется неработающей.
        // У каждой фоновой задачи свой канал, поэтому события одной задачи
        // не пропадают из-за другой.
        let mut events: Vec<Job> = Vec::new();
        let mut slots = std::mem::take(&mut self.jobs);
        let mut keep: Vec<JobSlot> = Vec::with_capacity(slots.len());
        for mut slot in slots.drain(..) {
            while events.len() < 4096 {
                match slot.rx.try_recv() {
                    Ok(job) => {
                        if is_final(&job) {
                            slot.done = true;
                        }
                        events.push(job);
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        slot.done = true;
                        slot.closed = true;
                        break;
                    }
                }
            }
            if !slot.closed {
                keep.push(slot);
            }
        }
        self.jobs = keep;
        let had_events = !events.is_empty();
        for job in events {
            self.handle_job(job);
        }
        if !had_events {
            ctx.request_repaint_after(Duration::from_millis(120));
        }
        // «Занято» — значит жива хоть одна фоновая задача. Итог одной задачи
        // не должен снимать занятость другой.
        self.busy = self.jobs.iter().any(|s| !s.done);
        // Флаг остановки берём из живых задач, а не храним отдельно:
        // ошибка посторонней задачи не должна убирать кнопку «Остановить»
        // у идущей записи трафика.
        self.stop = self
            .jobs
            .iter()
            .filter(|s| !s.done)
            .filter_map(|s| s.stop.clone())
            .next();
        // Таймер пульта живёт, пока идёт запись; после неё сбрасывается.
        if self.stop.is_none() {
            self.capture_started = None;
        } else {
            ctx.request_repaint_after(Duration::from_millis(250));
        }
    }

    fn handle_job(&mut self, job: Job) {
        match job {
            Job::Capture { summary, dir } => {
                self.busy = false;
                let live = &summary.live;
                let verdict = if live.syn > 0 {
                    "SYN есть — рукопожатие поймано"
                } else {
                    "SYN нет — нужен ключ из keys.txt"
                };
                // Объём — реальный размер файла записи на диске, а не оценка
                // по числу пакетов: в pcap попадают и заголовки, и Ethernet.
                let pcap_path = dir.join(sessions::RAW_PCAP);
                let bytes = fs::metadata(&pcap_path).map(|m| m.len()).unwrap_or(0);
                self.say(format!(
                    "готово: {} пакетов (GNET {}, SYN {}, {} КБ) -> {}. {}",
                    live.packets,
                    live.gnet,
                    live.syn,
                    bytes / 1024,
                    dir.display(),
                    verdict
                ));
                // Описание папки: чтобы было понятно, что к чему относится.
                workspace::describe(
                    &dir,
                    &format!("запись трафика ({})", dir.display()),
                    &format!(
                        "пакетов: {}, GNET: {}, рукопожатие: {}",
                        live.packets,
                        live.gnet,
                        if live.syn > 0 {
                            "поймано"
                        } else {
                            "нет"
                        }
                    ),
                );
                let pcap = dir.join(sessions::RAW_PCAP);
                self.pcap_file = pcap.to_string_lossy().into_owned();
                // Путь записи должен указывать на ИМЕННО этот файл: следующая
                // сессия получит свою папку, а эта — уже записанный pcap.
                self.capture_file = self.pcap_file.clone();
                self.out_dir = dir.to_string_lossy().into_owned();
                // Пост-обработка уже выполнена внутри захвата: расшифровка,
                // таблицы, покрытие, сводка и общая база. Сообщаем итог.
                for l in &summary.post.lines {
                    self.say(l.clone());
                }
                self.say(summary.post.status.clone());
                self.coverage = summary.post.coverage.clone();
                // Общая база пополнилась — перечитываем.
                self.database = db::Database::load();
                // Сводка записи после захвата — те же цифры, что и при ручном
                // разборе: пакеты, соединения, потоки, таблицы, урон.
                let report = dir.join(sessions::REPORTS_DIR).join("разбор_записи.md");
                self.session_summary = Some(SessionSummary {
                    pcap: pcap.clone(),
                    dir: dir.clone(),
                    gnet_packets: summary.post.gnet_packets,
                    connections: summary.post.connections,
                    s2c_bytes: summary.post.s2c_bytes,
                    c2s_bytes: summary.post.c2s_bytes,
                    table_files: summary.post.table_files.clone(),
                    damage: summary.post.damage.clone().unwrap_or_default(),
                    report,
                });
                // Запись готова — сразу показываем её сводку.
                self.reload_sessions();
                // Мастер и сводка на обзоре теперь неверны: обновим их сразу.
                self.setup_dirty = true;
                self.select_session_by_dir(&dir);
                self.tab = Tab::Analysis;
                self.analysis_view = AnalysisView::Summary;
            }
            Job::Analyze {
                lines,
                info,
                dir,
                saved,
                saved_src,
                gnet_packets,
                connections,
                s2c_bytes,
                c2s_bytes,
                table_files,
                damage: analysis,
                coverage,
            } => {
                self.busy = false;
                let lines_text = lines.join("\n");
                for l in lines {
                    self.say(l);
                }
                self.say("--- ключи и статистика ---");
                for l in info.lines() {
                    self.say(l.to_string());
                }
                let mut s_dir = String::new();
                if let Some(s) = saved {
                    self.say(format!("сохранено: {} ({})", s.dir.display(), s.saved));
                    s_dir = s.dir.to_string_lossy().into_owned();
                    self.saved.insert(0, s);
                    self.selected = Some(0);
                }
                self.load_table_files(&dir, "clan.csv");
                self.dmg_dir = dir.to_string_lossy().into_owned();
                workspace::describe(
                    &dir,
                    &format!("расшифровка {}", saved_src),
                    &format!("снимок таблицы: {}", s_dir),
                );
                // Отчёты по записи лежат в её же папке — `разборы\`.
                let rdir = dir.join(sessions::REPORTS_DIR);
                let _ = fs::create_dir_all(&rdir);
                let body = format!(
                    "Источник: `{}`\nПапка результата: `{}`\nСнимок таблицы: {}\n\n## Таблицы\n\n```\n{}\n```\n\n## Ключи и статистика\n\n```\n{}\n```\n",
                    saved_src,
                    dir.display(),
                    if s_dir.is_empty() { "—".into() } else { s_dir.clone() },
                    lines_text,
                    info
                );
                match reports::save_text_in(&rdir, "расшифровка", &body) {
                    Ok(p) => self.saved_report(&p, "разбор расшифровки"),
                    Err(e) => self.say(format!("не удалось сохранить разбор расшифровки: {}", e)),
                }
                self.handle_job(Job::Damage {
                    analysis: analysis.clone(),
                });
                let report = rdir.join("разбор_записи.md");
                let table_list = if table_files.is_empty() {
                    "- CSV-таблицы не найдены.".to_string()
                } else {
                    table_files
                        .iter()
                        .map(|p| {
                            format!(
                                "- `{}`",
                                p.file_name().unwrap_or_default().to_string_lossy()
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                };
                let cov_text = match coverage.as_ref() {
                    Some(c) => format!(
                        "Разобрано байт: {:.1}% (известные типы {:.1}%, неизвестные {:.1}%, потеряно {:.1}%)\n",
                        c.parsed_percent(),
                        c.known_percent(),
                        c.unknown_percent(),
                        c.lost_percent()
                    ),
                    None => String::new(),
                };
                let session_text = format!(
                    "# Разбор записи\n\nИсточник: `{}`\n\nПакетов GNET: {}\nСоединений: {}\ns2c: {} байт\nc2s: {} байт\n{}Ударов: {} (входящих {}, исходящих {})\nИсходящий урон: {}\nВходящий урон: {}\n\n## Таблицы\n\n{}\n\n## Полный дамп\n\n`dump\\NOTES.md`, `dump\\gnet_packets.csv`, `dump\\gnet_types.csv`, `dump\\markers.csv` и исходные строки находятся в папке `dump`.\n\n## Покрытие\n\n`покрытие.md` и `покрытие.csv` показывают, какая доля байтов разобрана и что осталось неизвестным.\n\n## Чат\n\nТекстовые сообщения чата в этой записи автоматически не извлечены: для этого формата пока нет подтверждённого сетевого декодера.\n",
                    saved_src,
                    gnet_packets,
                    connections,
                    s2c_bytes,
                    c2s_bytes,
                    cov_text,
                    analysis.hits.len(),
                    analysis.incoming_hits(),
                    analysis.outgoing_hits(),
                    fmt::num(analysis.outgoing_total),
                    fmt::num(analysis.incoming_total),
                    table_list,
                );
                if let Err(e) = fs::write(&report, session_text) {
                    self.say(format!("не удалось сохранить сводку записи: {}", e));
                }
                // База пополнилась — перечитываем, чтобы цифры в «Общей базе»
                // были свежими.
                self.database = db::Database::load();
                self.session_summary = Some(SessionSummary {
                    pcap: PathBuf::from(saved_src),
                    dir: dir.clone(),
                    gnet_packets,
                    connections,
                    s2c_bytes,
                    c2s_bytes,
                    table_files,
                    damage: analysis,
                    report: report.clone(),
                });
                self.coverage = coverage;
                self.refresh_reports(Some(&report));
                // Запись готова — сразу показываем её сводку.
                self.reload_sessions();
                // Мастер и сводка на обзоре теперь неверны: обновим их сразу.
                self.setup_dirty = true;
                self.select_session_by_dir(&dir);
                self.tab = Tab::Analysis;
                self.analysis_view = AnalysisView::Summary;
            }
            Job::History { files, errors } => {
                self.busy = false;
                let count = files.len();
                self.hist_files = files;
                self.hist_checked = vec![true; self.hist_files.len()];
                for e in &errors {
                    self.say(format!("история: {}", e));
                }
                self.say(format!("прочитано файлов истории: {}", count));
                self.rebuild_history();
                let header = faction::merged_header();
                let rows: Vec<Vec<String>> =
                    self.hist_events.iter().map(faction::merged_row).collect();
                let sources = self
                    .hist_files
                    .iter()
                    .map(|f| format!("- `{}`", f.path.display()))
                    .collect::<Vec<_>>()
                    .join("\n");
                let dropped = self.hist_dropped;
                match reports::save_table("история_гильдии", &header, &rows) {
                    Ok(p) => self.saved_report(&p, "разбор истории гильдии"),
                    Err(e) => self.say(format!("не удалось сохранить историю гильдии: {}", e)),
                }
                let body = format!(
                    "Файлов источника: {}\nЗаписей после объединения: {}\nОтброшено при сбросе id: {}\n\n### Источники\n\n{}\n",
                    count,
                    rows.len(),
                    dropped,
                    sources
                );
                match reports::save_text("история_гильдии", &body) {
                    Ok(p) => self.saved_report(&p, "сводка истории гильдии"),
                    Err(e) => self.say(format!("не удалось сохранить сводку истории: {}", e)),
                }
            }
            Job::Damage { analysis } => {
                self.busy = false;
                let out_hits = analysis.outgoing_hits();
                let in_hits = analysis.incoming_hits();
                self.say(format!(
                    "разбор боя: {} ударов (исходящих {}, входящих {}), исходящий урон {}, входящий {}",
                    analysis.hits.len(),
                    out_hits,
                    in_hits,
                    fmt::num(analysis.outgoing_total),
                    fmt::num(analysis.incoming_total)
                ));
                self.fill_damage_grid(&analysis);
                let header = damage::hits_header();
                let rows: Vec<Vec<String>> = analysis
                    .hits
                    .iter()
                    .map(|h| damage::hits_row(h, &self.skill_names, &self.wids, &self.monsters))
                    .collect();
                let skill_rows: Vec<String> = analysis
                    .skills
                    .iter()
                    .map(|s| {
                        damage::skills_row(s, analysis.outgoing_total, &self.skill_names)
                            .join(" | ")
                    })
                    .collect();
                let target_rows: Vec<String> = analysis
                    .targets
                    .iter()
                    .map(|t| {
                        damage::targets_row(
                            t,
                            analysis.outgoing_total,
                            &self.skill_names,
                            &self.wids,
                            &self.monsters,
                        )
                        .join(" | ")
                    })
                    .collect();
                let in_skill_rows: Vec<String> = analysis
                    .incoming_skills
                    .iter()
                    .map(|s| {
                        damage::skills_row(s, analysis.incoming_total, &self.skill_names)
                            .join(" | ")
                    })
                    .collect();
                let source_rows: Vec<String> = analysis
                    .incoming_sources
                    .iter()
                    .map(|s| {
                        damage::sources_row(
                            s,
                            analysis.incoming_total,
                            &self.skill_names,
                            &self.wids,
                            &self.monsters,
                        )
                        .join(" | ")
                    })
                    .collect();
                let source = self.dmg_dir.clone();
                match reports::save_table("удары", &header, &rows) {
                    Ok(p) => self.saved_report(&p, "разбор боя"),
                    Err(e) => self.say(format!("не удалось сохранить разбор боя: {}", e)),
                }
                let buckets = analysis.buckets(damage::BUCKET_SECS);
                let bucket_header = damage::buckets_header();
                let bucket_rows: Vec<Vec<String>> = buckets
                    .iter()
                    .map(|b| damage::bucket_row(b, &self.skill_names))
                    .collect();
                if let Err(e) = reports::save_table("динамика_боя", &bucket_header, &bucket_rows)
                {
                    self.say(format!("не удалось сохранить динамику боя: {}", e));
                }
                if let Err(e) = reports::save_table(
                    "цели_боя",
                    &damage::targets_header(),
                    &analysis
                        .targets
                        .iter()
                        .map(|t| {
                            damage::targets_row(
                                t,
                                analysis.outgoing_total,
                                &self.skill_names,
                                &self.wids,
                                &self.monsters,
                            )
                        })
                        .collect::<Vec<_>>(),
                ) {
                    self.say(format!("не удалось сохранить цели боя: {}", e));
                }
                if let Err(e) = reports::save_table(
                    "входящий_урон_по_навыкам",
                    &damage::skills_header(),
                    &analysis
                        .incoming_skills
                        .iter()
                        .map(|s| damage::skills_row(s, analysis.incoming_total, &self.skill_names))
                        .collect::<Vec<_>>(),
                ) {
                    self.say(format!(
                        "не удалось сохранить входящий урон по навыкам: {}",
                        e
                    ));
                }
                if let Err(e) = reports::save_table(
                    "входящий_урон_по_источникам",
                    &damage::sources_header(),
                    &analysis
                        .incoming_sources
                        .iter()
                        .map(|s| {
                            damage::sources_row(
                                s,
                                analysis.incoming_total,
                                &self.skill_names,
                                &self.wids,
                                &self.monsters,
                            )
                        })
                        .collect::<Vec<_>>(),
                ) {
                    self.say(format!(
                        "не удалось сохранить входящий урон по источникам: {}",
                        e
                    ));
                }
                let time_line = match (analysis.time_start, analysis.time_end) {
                    (Some(t0), Some(t1)) => format!(
                        "{} — {} ({})",
                        fmt::time_short(t0),
                        fmt::time_short(t1),
                        analysis.time_source
                    ),
                    _ => format!("нет привязки к pcap ({})", analysis.time_source),
                };
                let dps_line = match analysis.duration() {
                    Some(d) => format!(
                        "{}/с / {}/с за {}",
                        fmt::num(analysis.outgoing_dps().round() as u64),
                        fmt::num(analysis.incoming_dps().round() as u64),
                        fmt::time_short(d)
                    ),
                    None => "—".into(),
                };
                let body = format!(
                    "Источник: `{}`\n\n## Сводка\n\n| Показатель | Значение |\n|---|---:|\n| Ударов | {} (исходящих {}, входящих {}) |\n| Исходящий урон | {} |\n| Входящий урон | {} |\n| DPS (исх. / вх.) | {} |\n| Навыков | {} |\n| Целей | {} |\n| Применений навыков | {} |\n| Время боя | {} |\n| Диапазон смещений | {} — {} |\n| Покрытие s2c | {:.2}% ({} из {} байт) |\n| Пакетов / потерь | {} / {} |\n\n## Исходящий урон по навыкам\n\n{}\n\n## Исходящий урон по целям\n\n{}\n\n## Входящий урон по навыкам\n\n{}\n\n## Входящий урон по источникам\n\n{}\n\n## Динамика урона по времени ({} с)\n\n{}\n",
                    source,
                    analysis.hits.len(),
                    out_hits,
                    in_hits,
                    analysis.outgoing_total,
                    analysis.incoming_total,
                    dps_line,
                    analysis.skills.len(),
                    analysis.targets.len(),
                    analysis.skill_uses,
                    time_line,
                    analysis.first_offset,
                    analysis.last_offset,
                    analysis.coverage(),
                    analysis.s2c_covered,
                    analysis.s2c_len,
                    analysis.s2c_packets,
                    analysis.s2c_lost,
                    skill_rows.join("\n"),
                    target_rows.join("\n"),
                    in_skill_rows.join("\n"),
                    source_rows.join("\n"),
                    damage::BUCKET_SECS,
                    bucket_rows
                        .iter()
                        .map(|r| r.join(" | "))
                        .collect::<Vec<_>>()
                        .join("\n")
                );
                match reports::save_text("разбор_боя", &body) {
                    Ok(p) => {
                        self.saved_report(&p, "сводка боя");
                        match reports::export_pdf(&p) {
                            Ok(pdf) => self.say(format!("PDF: {}", pdf.display())),
                            Err(e) => self.say(format!("PDF не сделан: {}", e)),
                        }
                    }
                    Err(e) => self.say(format!("не удалось сохранить сводку боя: {}", e)),
                }
                self.dmg = Some(analysis);
            }
            Job::Live(ev) => {
                let line = live_event_line(&ev);
                if !line.is_empty() {
                    self.say(line);
                }
                if let actions::LiveEvent::Done(summary) = ev {
                    // Запись закончилась. Полный разбор (расшифровка, таблицы,
                    // покрытие, сводка, общая база) делает `post_process`
                    // сразу после захвата — итог придёт отдельным
                    // `Job::Capture`. Здесь только запоминаем пути.
                    let pcap = PathBuf::from(summary.raw_pcap);
                    let dir = PathBuf::from(summary.session_dir);
                    self.pcap_file = pcap.to_string_lossy().into_owned();
                    self.out_dir = dir.to_string_lossy().into_owned();
                }
            }
            Job::Blocks { blocks } => {
                self.busy = false;
                let count = blocks.len();
                let header: Vec<String> = ["смещение", "записей", "период", "тип"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect();
                let rows: Vec<Vec<String>> = blocks
                    .iter()
                    .map(|b| {
                        let period = match (b.records.first(), b.records.last()) {
                            (Some(a), Some(z)) => {
                                time::period(a.timestamp as i64, z.timestamp as i64)
                            }
                            _ => "—".into(),
                        };
                        vec![
                            b.offset.to_string(),
                            b.count.to_string(),
                            period,
                            b.kind.title().to_string(),
                        ]
                    })
                    .collect();
                self.traffic_kind = blocks.iter().map(|b| b.kind).collect();
                self.traffic_blocks = blocks;
                if count == 0 {
                    self.say("в трафике записей истории не найдено");
                } else {
                    self.say(format!("в трафике найдено блоков истории: {}", count));
                    match reports::save_table("история_в_трафике", &header, &rows) {
                        Ok(p) => self.saved_report(&p, "разбор истории в трафике"),
                        Err(e) => {
                            self.say(format!("не удалось сохранить историю из трафика: {}", e))
                        }
                    }
                }
            }
            Job::Probe {
                dir,
                summary,
                errors,
            } => {
                self.busy = false;
                for line in summary.lines() {
                    self.say(line.to_string());
                }
                for e in &errors {
                    self.say(format!("probe: {}", e));
                }
                self.probe_note = format!("снимок: {}", dir.display());
                self.saved_report(&dir.join("client_snapshot.md"), "снимок клиента");
            }
            Job::Opcodes {
                summary,
                report,
                dump,
            } => {
                self.busy = false;
                for line in &summary {
                    self.say(line.clone());
                }
                self.say(format!("подробности: {}", dump.display()));
                self.saved_report(&report, "каталог типов пакетов");
            }
            Job::Recover { outcome } => {
                self.busy = false;
                self.recover_result = outcome.lines.clone();
                for line in &outcome.lines {
                    self.say(line.clone());
                }
                if outcome.found {
                    self.say(format!(
                        "ключ восстановлен, оценка {} из 100",
                        outcome.score
                    ));
                } else {
                    self.say("ключ восстановить не удалось");
                }
            }
            Job::Batch { report } => {
                self.busy = false;
                for line in report.summary() {
                    self.say(line);
                }
                // Сводка сохраняется отдельным отчётом.
                let out =
                    workspace::ensure_dir(&workspace::reports_dir()).join("пакетная_обработка.md");
                if let Err(e) = std::fs::write(&out, report.markdown()) {
                    self.say(format!("отчёт не сохранён: {}", e));
                } else {
                    self.say(format!("отчёт: {}", out.display()));
                }
                self.reload_sessions();
                self.database = db::Database::load();
            }
            Job::DatabaseMerge { result } => {
                self.busy = false;
                match result {
                    Ok(result) => {
                        self.say(format!(
                            "объединённая база: {}\n{}",
                            result.output_dir.display(),
                            result.summary
                        ));
                        self.merge_result = Some((
                            result.output_dir,
                            result.report_path.to_string_lossy().into_owned(),
                            result.summary,
                        ));
                    }
                    Err(error) => self.say(format!("объединение баз: {}", error)),
                }
            }
            Job::Error(e) => {
                self.busy = false;
                self.say(format!("ошибка: {}", e));
            }
        }
    }

    /// Открыть упрощённое окно сбора записи для участников.
    fn open_recorder(&mut self) {
        let exe = match std::env::current_exe() {
            Ok(path) => path,
            Err(e) => {
                self.say(format!("не удалось найти PWtool.exe: {}", e));
                return;
            }
        };
        match std::process::Command::new(exe).arg("recorder").spawn() {
            Ok(_) => self.say("открыт сборщик для участников в отдельном окне"),
            Err(e) => self.say(format!("не удалось открыть сборщик: {}", e)),
        }
    }

    /// Единый захват: пишет трафик, попутно расшифровывает, а после
    /// остановки сам раскладывает результаты по папке записи.
    fn start_capture(&mut self) {
        // Каждая запись — своя папка с датой и временем.
        let session = workspace::new_session();
        // Тестовая запись сразу помечается: её данные не попадут в общую
        // базу — ни при разборе после остановки, ни при пересборке.
        if self.skip_base_capture {
            let _ = db::set_marked_no_base(&session, true);
        }
        let pcap = session.join(sessions::RAW_PCAP);
        let flag = Arc::new(AtomicBool::new(true));
        let stop = flag.clone();
        let (jobtx, jobrx) = mpsc::channel::<Job>();
        self.stop = Some(flag);
        self.capture_started = Some(Instant::now());
        self.jobs.push(JobSlot {
            rx: jobrx,
            stop: Some(stop.clone()),
            done: false,
            closed: false,
        });
        self.busy = true;
        // Показываем реальный путь файла записи сразу, а не «планируемый»:
        // папка уже создана и имя у неё окончательное.
        self.capture_file = pcap.to_string_lossy().into_owned();
        self.pcap_file = self.capture_file.clone();
        self.out_dir = session.to_string_lossy().into_owned();
        self.say(format!("запись в {} ...", session.display()));
        let (etx, erx) = mpsc::channel();
        let dev = self.dev_idx;
        let session2 = session.clone();
        let pcap2 = pcap.clone();
        let flag2 = stop.clone();
        let jobtx_err = jobtx.clone();
        let jobtx_cap = jobtx.clone();
        std::thread::spawn(move || {
            match actions::capture_session(&pcap2, &session2, dev, flag2, etx) {
                Ok(summary) => {
                    let _ = jobtx_cap.send(Job::Capture {
                        summary,
                        dir: session2,
                    });
                }
                Err(e) => {
                    let _ = jobtx_err.send(Job::Error(e));
                }
            }
        });
        std::thread::spawn(move || {
            while let Ok(ev) = erx.recv() {
                if jobtx.send(Job::Live(ev)).is_err() {
                    break;
                }
            }
        });
    }

    /// Запустить восстановление ключа в фоне.
    fn start_recover(&mut self) {
        let raw = self.recover_path.trim().to_string();
        if raw.is_empty() {
            self.say("укажите запись: папку или файл .pcap");
            return;
        }
        let path = PathBuf::from(&raw);
        // Папка записи: ищем внутри исходный pcap.
        let (pcap, dir) = if path.is_dir() {
            // Запись может лежать под другим именем — ищем любую .pcap.
            match crate::sessions::find_pcap(&path) {
                Some(pcap) => (pcap, path),
                None => {
                    self.say(format!("в папке {} нет исходной записи", path.display()));
                    return;
                }
            }
        } else {
            let dir = path.parent().map(|p| p.to_path_buf()).unwrap_or_default();
            (path, dir)
        };

        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.recover_result.clear();
        self.say("восстановление ключа ...");
        std::thread::spawn(move || {
            let outcome =
                actions::recover_key(&pcap, &dir).unwrap_or_else(|e| actions::RecoverOutcome {
                    lines: vec![format!("ошибка: {}", e)],
                    ..Default::default()
                });
            let _ = tx.send(Job::Recover { outcome });
        });
    }

    /// Запустить пакетный разбор всех записей в фоне.
    fn start_batch(&mut self) {
        let base = workspace::recordings();
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say("пакетный разбор записей ...");
        std::thread::spawn(move || {
            let report = batch::batch_in(&base);
            let _ = tx.send(Job::Batch { report });
        });
    }

    fn start_database_merge(&mut self) {
        let database_files = self.merge_database_files.clone();
        let record_dirs = self.merge_record_dirs.clone();
        let output_parent = self.merge_output_parent.clone();
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.merge_result = None;
        self.say("объединение баз и записей в отдельную базу ...");
        std::thread::spawn(move || {
            let result =
                crate::dbmerge::merge_sources(&database_files, &record_dirs, &output_parent);
            let _ = tx.send(Job::DatabaseMerge { result });
        });
    }

    fn start_analyze(&mut self) {
        let pcap = PathBuf::from(&self.pcap_file);
        let dir = PathBuf::from(&self.out_dir);
        self.start_analyze_file(pcap, dir);
    }

    fn start_analyze_file(&mut self, pcap: PathBuf, dir: PathBuf) {
        let cfg = actions::config_path();
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say(format!("разбор {} ...", pcap.display()));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                let (dec, seen, count) = actions::decode_file(&pcap, &dir)?;
                let mut lines = vec![format!("пакетов GNET: {} в {} соединениях", seen, count)];
                lines.extend(actions::make_tables(&dir, &cfg, &dec)?);
                let analysis = damage::analyze_dir(&dir)?;
                // Общая база накапливает персонажей, гильдии и боевые факты
                // МЕЖДУ записями: ручной разбор тоже должен её пополнять,
                // иначе база зависела бы только от автоматического захвата.
                match db::absorb(&dir, Some(&analysis)) {
                    Ok(m) => lines.push(m.summary()),
                    Err(e) => lines.push(format!("общая база: {}", e)),
                }
                // Покрытие расшифровки: что удалось разобрать, а что осталось
                // неизвестным. Считаем по самой папке записи.
                let coverage = sessions::coverage_in(&dir);
                if let Some(c) = coverage.as_ref() {
                    lines.push(c.headline());
                    match sessions::save_coverage(&dir, c) {
                        Ok((md, csv)) => {
                            lines.push(format!("покрытие: {}", md.display()));
                            lines.push(format!("покрытие (таблица): {}", csv.display()));
                        }
                        Err(e) => lines.push(format!("покрытие: {}", e)),
                    }
                }
                // Таблицы лежат в подпапке `таблицы\`.
                let tdir = dir.join(sessions::TABLES_DIR);
                let mut table_files = Vec::new();
                for entry in fs::read_dir(&tdir)
                    .map_err(|e| format!("не удалось прочитать {}: {}", tdir.display(), e))?
                {
                    let path = entry.map_err(|e| e.to_string())?.path();
                    if path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .map_or(false, |ext| ext.eq_ignore_ascii_case("csv"))
                    {
                        table_files.push(path);
                    }
                }
                table_files.sort();
                let saved = history::save_dir(&pcap, &dir).ok().flatten();
                let saved_src = pcap.to_string_lossy().into_owned();
                Ok(Job::Analyze {
                    lines,
                    info: dec.info,
                    dir,
                    saved,
                    saved_src,
                    gnet_packets: seen,
                    connections: count,
                    s2c_bytes: dec.s2c.len(),
                    c2s_bytes: dec.c2s.len(),
                    table_files,
                    damage: analysis,
                    coverage,
                })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    /// Прочитать файлы истории гильдии.
    fn start_history(&mut self) {
        let dir = PathBuf::from(&self.hist_dir);
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say(format!("чтение истории из {} ...", dir.display()));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                let (files, errors) = faction::read_dir(&dir);
                if files.is_empty() && errors.is_empty() {
                    return Err(format!("в папке {} нет файлов истории", dir.display()));
                }
                Ok(Job::History { files, errors })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    /// Разобрать бой по расшифрованным потокам.
    fn start_damage(&mut self) {
        let dir = PathBuf::from(&self.dmg_dir);
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say(format!("разбор боя из {} ...", dir.display()));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                Ok(Job::Damage {
                    analysis: damage::analyze_dir(&dir)?,
                })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    /// Поискать записи истории прямо в расшифрованном трафике.
    fn start_scan(&mut self) {
        let dir = PathBuf::from(&self.dmg_dir);
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say(format!("поиск истории в трафике {} ...", dir.display()));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                let (s2c, _c2s) = damage::find_streams(&dir)
                    .ok_or_else(|| format!("в папке {} нет s2c.bin", dir.display()))?;
                let blocks = faction::find_blocks(&s2c, time::now_unix() as u32);
                Ok(Job::Blocks { blocks })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    /// Каталог типов пакетов и привязка маркеров к пакетам.
    fn start_opcodes(&mut self) {
        let dir = PathBuf::from(&self.dmg_dir);
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say(format!("каталог типов пакетов {} ...", dir.display()));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                let out = crate::opcodes::run(&dir)?;
                Ok(Job::Opcodes {
                    summary: out.summary,
                    report: out.report_md,
                    dump: out.dump_dir,
                })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    /// Снять структуры локального клиента игры. Только чтение.
    fn start_probe(&mut self) {
        let process = self.probe_process.trim().to_string();
        if process.is_empty() {
            self.say("укажите имя процесса игры, например elementclient.exe");
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.jobs.push(JobSlot {
            rx,
            stop: None,
            done: false,
            closed: false,
        });
        self.busy = true;
        self.say(format!(
            "снимок клиента {} (только чтение памяти) ...",
            process
        ));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                let snap = crate::probe::snapshot(&process)?;
                let summary = snap.summary();
                let errors = snap.errors.clone();
                let dir = crate::probe::save(&snap)?;
                Ok(Job::Probe {
                    dir,
                    summary,
                    errors,
                })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    /// Добавить найденный в трафике блок в общую таблицу.
    fn add_block(&mut self, idx: usize) {
        let Some(block) = self.traffic_blocks.get(idx).cloned() else {
            return;
        };
        let mut file = faction::HistoryFile::from_block(&block);
        // Пользователь может переопределить вид истории: по одним и тем же
        // кодам действий FactionBoard, DeivdeHistory и StorageHistory
        // неразличимы.
        if let Some(k) = self.traffic_kind.get(idx) {
            file.kind = *k;
        }
        let name = format!(
            "трафик @ {} ({} записей, {})",
            block.offset,
            block.count,
            file.kind.title()
        );
        self.say(format!("добавлен блок из трафика: {}", name));
        self.hist_files.push(file);
        self.hist_checked.push(true);
        self.rebuild_history();
    }

    /// Пересобрать объединённую таблицу истории.
    fn rebuild_history(&mut self) {
        let picked: Vec<faction::HistoryFile> = self
            .hist_files
            .iter()
            .enumerate()
            .filter(|(i, _)| self.hist_checked.get(*i).copied().unwrap_or(false))
            .map(|(_, f)| f.clone())
            .collect();
        let merged = faction::merge(&picked);
        self.hist_events = merged.events;
        self.hist_dropped = merged.dropped;
        if merged.duplicates > 0 {
            self.say(format!(
                "объединение: дубликатов записей — {}",
                merged.duplicates
            ));
        }
        self.apply_history_filter();
    }

    /// Пересобрать таблицу истории с учётом фильтра по действию.
    fn apply_history_filter(&mut self) {
        let filter = self.hist_action.clone();
        let events: Vec<faction::Event> = self
            .hist_events
            .iter()
            .filter(|e| filter == "все" || e.action == filter)
            .cloned()
            .collect();
        let header = faction::merged_header();
        let rows: Vec<Vec<String>> = events.iter().map(faction::merged_row).collect();
        let accent: Vec<Option<Color32>> = events.iter().map(|e| action_color(&e.code)).collect();
        self.hist_grid.set_rows(header, rows);
        self.hist_grid.accent = accent;
    }

    /// Пересобрать таблицу боя под выбранный раздел.
    /// Пересканировать PWtool\ после сохранения нового разбора.
    /// Если путь известен — сразу выбираем его в общем списке.
    fn refresh_reports(&mut self, select: Option<&Path>) {
        self.reports = reports::discover();
        self.report_sel = select
            .and_then(|want| self.reports.iter().position(|r| r.path == want))
            .or_else(|| {
                if self.reports.is_empty() {
                    None
                } else {
                    Some(0)
                }
            });
        self.report_preview = None;
    }

    /// Перейти в общий список, обновив его перед показом.
    fn goto_reports(&mut self) {
        self.refresh_reports(None);
        self.tab = Tab::Analysis;
        self.analysis_view = AnalysisView::Reports;
    }

    fn open_report_path(&mut self, path: &Path) {
        self.refresh_reports(Some(path));
        self.tab = Tab::Analysis;
        self.analysis_view = AnalysisView::Reports;
    }

    /// Сообщить в журнал, что разбор сохранён и появился в общем списке.
    fn saved_report(&mut self, path: &Path, what: &str) {
        let shown = path
            .strip_prefix(workspace::root())
            .unwrap_or(path)
            .to_string_lossy()
            .into_owned();
        self.say(format!("{} сохранён: {}", what, shown));
        self.refresh_reports(Some(path));
    }

    fn fill_damage_grid(&mut self, a: &damage::Analysis) {
        let (header, rows) = match self.dmg_view {
            DmgView::Skills => (
                damage::skills_header(),
                a.skills
                    .iter()
                    .map(|s| damage::skills_row(s, a.outgoing_total, &self.skill_names))
                    .collect(),
            ),
            DmgView::Targets => (
                damage::targets_header(),
                a.targets
                    .iter()
                    .map(|t| {
                        damage::targets_row(
                            t,
                            a.outgoing_total,
                            &self.skill_names,
                            &self.wids,
                            &self.monsters,
                        )
                    })
                    .collect(),
            ),
            DmgView::IncomingSkills => (
                damage::skills_header(),
                a.incoming_skills
                    .iter()
                    .map(|s| damage::skills_row(s, a.incoming_total, &self.skill_names))
                    .collect(),
            ),
            DmgView::IncomingSources => (
                damage::sources_header(),
                a.incoming_sources
                    .iter()
                    .map(|s| {
                        damage::sources_row(
                            s,
                            a.incoming_total,
                            &self.skill_names,
                            &self.wids,
                            &self.monsters,
                        )
                    })
                    .collect(),
            ),
            DmgView::Hits => (
                damage::hits_header(),
                a.hits
                    .iter()
                    .map(|h| damage::hits_row(h, &self.skill_names, &self.wids, &self.monsters))
                    .collect(),
            ),
            DmgView::Timeline => (
                damage::buckets_header(),
                a.buckets(damage::BUCKET_SECS)
                    .iter()
                    .map(|b| damage::bucket_row(b, &self.skill_names))
                    .collect(),
            ),
        };
        self.dmg_grid.set_rows(header, rows);
    }

    /// Загрузить готовый отчёт чата. Парсится быстро, без фоновой задачи.
    fn load_chat(&mut self, path: &Path) {
        match chat::Log::load(path) {
            Ok(log) => {
                let n = log.messages.len();
                let loaded_from = log.path.display().to_string();
                self.chat_path = path.to_string_lossy().into_owned();
                self.chat_aliases = chat::load_aliases();
                self.chat_emotes = chat::load_emotes();
                self.chat_faces = chat::load_faces();
                self.chat = Some(log);
                self.chat_kind = "все".into();
                self.chat_channel = "все".into();
                self.chat_set = "все".into();
                self.chat_sel = None;
                self.fill_chat_grid();
                self.say(format!(
                    "чат загружен: {} записей из {} (действий: {}, смайлов: {})",
                    n,
                    loaded_from,
                    self.chat_emotes.len(),
                    self.chat_faces.len()
                ));
            }
            Err(e) => self.say(format!("ошибка чата: {}", e)),
        }
    }

    /// Индексы сообщений после фильтра по типу, каналу, набору и поиску.
    fn chat_indices(&self) -> Vec<usize> {
        let Some(log) = &self.chat else {
            return Vec::new();
        };
        let q = self.chat_grid.filter.trim().to_lowercase();
        log.messages
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                if self.chat_kind != "все" && m.kind != self.chat_kind {
                    return false;
                }
                if self.chat_channel != "все" && chat::channel_key(m) != self.chat_channel {
                    return false;
                }
                if self.chat_set != "все" && m.emotion != self.chat_set {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                let label = chat::channel_label(&m.kind, &m.channel, &self.chat_aliases);
                m.time.to_lowercase().contains(&q)
                    || m.author.to_lowercase().contains(&q)
                    || m.text.to_lowercase().contains(&q)
                    || label.to_lowercase().contains(&q)
                    || chat::set_label(&m.emotion).to_lowercase().contains(&q)
                    || m.offset.to_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    fn fill_chat_grid(&mut self) {
        let start = chat::session_start(Path::new(&self.chat_path));
        let rows = if let Some(log) = &self.chat {
            let indices = self.chat_indices();
            log.rows_for(
                &indices,
                &self.chat_emotes,
                &self.chat_faces,
                &self.chat_aliases,
                self.chat_show_markup,
                start,
            )
        } else {
            Vec::new()
        };
        let header: Vec<String> = chat::HEADER.iter().map(|s| s.to_string()).collect();
        self.chat_grid.set_rows(header, rows);
        self.chat_grid.set_hints(
            [
                "дата и время сообщения по Москве (из времени старта записи и секунд пакета); в чат_весь.csv хранятся секунды",
                "реплика игрока — с ником; короткая — только ID автора, ник подставляется из таблиц записи; системное — от сервера",
                "поле channel из пакета: 1 — мир, 12 — торговля (наблюдение), 11 — система",
                "набор смайлов (emotion); он же <set:index> в тексте",
                "ID автора сообщения (133 и 4803); у системных его нет",
                "ник автора (у коротких и системных его нет)",
                "текст в таблице/CSV — компактная текстовая подпись смайлов; игровые кадры с анимацией показываются в ленте ниже",
                "смещение пакета в s2c.bin — по нему ищется место в потоке",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
        );
    }

    /// Экспорт того, что сейчас видно в ленте.
    /// `remember` — сохранить копию с меткой времени в общем списке разборов.
    fn export_chat(&mut self, path: &Path, remember: bool) {
        let start = chat::session_start(Path::new(&self.chat_path));
        let rows = if let Some(log) = &self.chat {
            let indices = self.chat_indices();
            log.rows_for(
                &indices,
                &self.chat_emotes,
                &self.chat_faces,
                &self.chat_aliases,
                self.chat_show_markup,
                start,
            )
        } else {
            return;
        };
        let header: Vec<String> = chat::HEADER.iter().map(|s| s.to_string()).collect();
        match csv::write(path, &header, &rows) {
            Ok(()) => {
                self.say(format!(
                    "чат выгружен: {} ({} строк)",
                    path.display(),
                    rows.len()
                ));
                if remember {
                    match reports::save_table("чат", &header, &rows) {
                        Ok(p) => self.saved_report(&p, "выгрузка чата"),
                        Err(e) => {
                            self.say(format!("не удалось добавить чат в список разборов: {}", e))
                        }
                    }
                }
            }
            Err(e) => self.say(format!("ошибка выгрузки чата: {}", e)),
        }
    }

    /// Загрузить список CSV-таблиц: сначала подпапка `таблицы\`, потом
    /// корень папки (старые записи, где таблицы лежали рядом с pcap).
    fn load_table_files(&mut self, dir: &Path, prefer: &str) {
        let mut files: Vec<PathBuf> = Vec::new();
        for sub in [dir.join(sessions::TABLES_DIR), dir.to_path_buf()] {
            let mut v: Vec<PathBuf> = fs::read_dir(&sub)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("csv"))
                .collect();
            v.sort();
            files.extend(v);
        }
        files.sort();
        files.dedup();
        if let Some(i) = files
            .iter()
            .position(|p| p.file_name().and_then(|x| x.to_str()) == Some(prefer))
        {
            let p = files.remove(i);
            files.insert(0, p);
        }
        self.table_files = files;
        self.show_table(0);
    }

    /// Перечитать список записей с диска.
    fn reload_sessions(&mut self) {
        self.sessions = sessions::list();
        self.session_stats = self
            .sessions
            .iter()
            .map(|s| sessions::Stats::scan(&s.dir))
            .collect();
        if self.session_sel.is_some_and(|i| i >= self.sessions.len()) {
            self.session_sel = None;
        }
    }

    /// Выбрать запись по индексу и загрузить её содержимое.
    fn select_session(&mut self, idx: usize) {
        if idx >= self.sessions.len() {
            return;
        }
        self.session_sel = Some(idx);
        let session = self.sessions[idx].clone();
        // Таблицы записи — из подпапки `таблицы\`.
        let tdir = session.tables_dir();
        self.session_tables = if tdir.is_dir() {
            let mut v: Vec<PathBuf> = fs::read_dir(&tdir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("csv"))
                .collect();
            v.sort();
            v
        } else {
            Vec::new()
        };
        // Отчёты записи — из подпапки `разборы\`.
        let rdir = session.reports_dir();
        self.session_reports = if rdir.is_dir() {
            let mut v: Vec<PathBuf> = fs::read_dir(&rdir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| {
                    p.extension()
                        .and_then(|x| x.to_str())
                        .map(|x| matches!(x.to_ascii_lowercase().as_str(), "md" | "csv" | "pdf"))
                        .unwrap_or(false)
                })
                .collect();
            v.sort();
            v
        } else {
            Vec::new()
        };
        // Покрытие считаем по этой записи.
        self.coverage = sessions::coverage_in(&session.dir);
        // Подробности для сводной страницы «Всё» — только по выбранной записи.
        self.session_detail = SessionDetail::scan(&session.dir);
        // Таблица для просмотра — первая из найденных.
        if let Some(first) = self.session_tables.first().cloned() {
            self.table_files = self.session_tables.clone();
            if let Some(i) = self.table_files.iter().position(|p| *p == first) {
                self.show_table(i);
            }
        } else {
            self.table_files.clear();
            self.header.clear();
            self.rows.clear();
            self.grid.set_rows(Vec::new(), Vec::new());
            self.table_path = None;
        }
        // Разбор боя — по этой же записи.
        self.dmg_dir = session.dir.to_string_lossy().into_owned();
        self.dmg = None;
    }

    /// Выбрать запись по пути к её папке (после только что сделанного разбора).
    fn select_session_by_dir(&mut self, dir: &Path) {
        self.reload_sessions();
        if let Some(i) = self.sessions.iter().position(|s| s.dir == dir) {
            self.select_session(i);
        }
    }

    /// Открыть таблицу из произвольного пути в общей сетке.
    fn open_table_in(&mut self, path: PathBuf) {
        match actions::read_csv(&path) {
            Ok((header, rows)) => {
                self.set_table_data(&path, header, rows);
                self.say(format!("таблица загружена: {}", path.display()));
            }
            Err(e) => self.say(format!("ошибка чтения {}: {}", path.display(), e)),
        }
    }

    fn show_table(&mut self, idx: usize) {
        self.table_idx = idx;
        self.table_path = None;
        self.header.clear();
        self.rows.clear();
        if let Some(p) = self.table_files.get(idx).cloned() {
            match actions::read_csv(&p) {
                Ok((header, rows)) => {
                    self.set_table_data(&p, header, rows);
                }
                Err(e) => self.say(format!("ошибка чтения {}: {}", p.display(), e)),
            }
        }
    }

    fn set_table_data(&mut self, path: &Path, header: Vec<String>, rows: Vec<Vec<String>>) {
        self.header = header.clone();
        self.rows = rows.clone();
        let (mut display_header, mut display_rows) =
            if path.file_name().and_then(|n| n.to_str()) == Some("guilds.csv") {
                let mut display_header = header;
                let mut display_rows = rows;
                for column in &mut display_header {
                    if column == "Фонд" {
                        *column = "Рейтинг единства".into();
                    }
                }
                if let Some(master_col) = display_header.iter().position(|name| name == "Мастер")
                {
                    display_header.push("Ник мастера".into());
                    for row in &mut display_rows {
                        let master_id = row
                            .get(master_col)
                            .and_then(|id| id.trim().parse::<u32>().ok());
                        let nickname = master_id
                            .and_then(|id| self.database.characters.by_id.get(&id))
                            .map(|character| character.nickname.clone())
                            .filter(|nickname| !nickname.is_empty())
                            .unwrap_or_else(|| "не найден в базе".into());
                        row.push(nickname);
                    }
                }
                (display_header, display_rows)
            } else {
                (header, rows)
            };
        format_entity_timestamps(path, &mut display_header, &mut display_rows);
        self.table_path = Some(path.to_path_buf());
        self.grid.set_rows(display_header.clone(), display_rows);
        self.grid.filter.clear();
        self.grid.sort_col = None;
        self.grid.selected = None;
        self.grid.selected_cell = None;
        self.grid.reset_layout();
        let layout = workspace::table_layout_file();
        let id = table_layout_id(Some(path));
        if !self.grid.load_layout(&layout, id) && id == "grid_tables_clan" {
            self.grid.load_layout(&layout, "grid_tables");
        }
        self.grid
            .set_hints(table_hints(Some(path), &display_header));
    }

    fn open_table_file(&mut self) {
        let Some(path) = self.table_path.clone() else {
            self.say("нет файла таблицы");
            return;
        };
        #[cfg(windows)]
        let result = std::process::Command::new("explorer").arg(&path).spawn();
        #[cfg(not(windows))]
        let result = std::process::Command::new("xdg-open").arg(&path).spawn();
        match result {
            Ok(_) => self.say(format!("открыт файл: {}", path.display())),
            Err(e) => self.say(format!("не удалось открыть: {}", e)),
        }
    }
}

/// Цвет полоски слева по типу действия.
fn live_event_line(ev: &actions::LiveEvent) -> String {
    match ev {
        actions::LiveEvent::Packet {
            conn,
            to_server,
            len,
            syn,
            total,
        } => {
            if *syn {
                format!("[syn] {}", conn)
            } else {
                format!(
                    "[pkt #{}] {} {} {}B",
                    total,
                    conn,
                    if *to_server { "->" } else { "<-" },
                    len
                )
            }
        }
        // Служебная сводка для простого сборщика; не засоряем основной live.log.
        actions::LiveEvent::Stats { .. } => String::new(),
        actions::LiveEvent::NewConn { conn } => format!("[conn] {}", conn),
        actions::LiveEvent::Handshake {
            conn,
            ident,
            key_c,
            key_s,
        } => format!(
            "[handshake] {} ident={} ключ клиента={} ключ сервера={}",
            conn, ident, key_c, key_s
        ),
        actions::LiveEvent::KeyLearned { conn, source } => format!("[key] {} <- {}", conn, source),
        actions::LiveEvent::Decoded {
            conn,
            s2c,
            c2s,
            blocks,
            bad,
            pending,
            matched_known,
        } => format!(
            "[decoded] {} s2c={} c2s={} blk={} bad={} tail={} known={}",
            conn, s2c, c2s, blocks, bad, pending, matched_known
        ),
        actions::LiveEvent::LiveLog(s) => s.clone(),
        actions::LiveEvent::Done(s) => format!(
            "[done] conns={} handshakes={} keys={} decoded={} raw={}",
            s.connections, s.handshakes, s.keys_known, s.decoded, s.raw_pcap
        ),
        actions::LiveEvent::Error(e) => format!("[error] {}", e),
    }
}

fn action_color(code: &str) -> Option<Color32> {
    let c = match code {
        "board:0" => C_VIOLET,
        "board:1" => C_GOLD,
        "board:2" => C_AMBER,
        "board:5" => ACCENT,
        "board:6" => C_GREEN,
        "board:7" => C_ORANGE,
        "board:8" => C_RED,
        "board:9" => C_SKY,
        "board:10" => C_PINK,
        c if c.starts_with("deivde") => C_TEAL,
        c if c.starts_with("storage") => C_ORANGE,
        _ => C_NEUTRAL,
    };
    Some(c)
}

impl App {
    /// Разобрать то, что бросили в окно.
    ///
    /// Поддерживаются:
    ///   * `.pcap` / `.pcapng` — сразу ставится в очередь на расшифровку;
    ///   * папка записи — открывается в списке записей;
    ///   * `.csv` / `.md` / `.txt` — показываются как отчёт.
    fn handle_dropped(&mut self, ctx: &egui::Context) {
        // В egui 0.37 брошенные файлы — трейт-объекты: путь берём у них.
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .collect()
        });
        if dropped.is_empty() {
            return;
        }
        for path in dropped {
            let name = path
                .file_name()
                .map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_default();
            let ext = path
                .extension()
                .map(|x| x.to_string_lossy().to_lowercase())
                .unwrap_or_default();

            // Запись (.pcap) — сразу на разбор.
            if matches!(ext.as_str(), "pcap" | "pcapng") {
                self.pcap_file = path.to_string_lossy().into_owned();
                self.tab = Tab::Analyze;
                self.say(format!("файл принят: {}", path.display()));
                continue;
            }

            // Папка: если это запись — открываем её в списке.
            if path.is_dir() {
                self.look_session_dir(&path);
                continue;
            }

            // Таблица или отчёт — открываем в просмотре.
            if matches!(ext.as_str(), "csv" | "md" | "txt") {
                self.say(format!("файл принят: {}", path.display()));
                self.open_report_preview(&path);
                continue;
            }

            self.say(format!("не понимаю файл: {}", name));
        }
        ctx.request_repaint();
    }

    /// Открыть папку записи в списке записей.
    fn look_session_dir(&mut self, dir: &Path) {
        let list = sessions::list();
        if let Some(i) = list.iter().position(|s| s.dir == dir) {
            self.session_sel = Some(i);
            self.tab = Tab::Analysis;
            self.say(format!("открыта запись: {}", dir.display()));
        } else {
            // Не запись из списка — покажем содержимое папки.
            self.say(format!(
                "папка не найдена в списке записей: {}",
                dir.display()
            ));
        }
    }

    /// Показать содержимое файла-отчёта.
    fn open_report_preview(&mut self, path: &Path) {
        let preview = reports::preview(path);
        let ok = preview.is_ok();
        self.report_preview = Some((path.to_path_buf(), preview));
        self.tab = Tab::Analysis;
        self.analysis_view = AnalysisView::Reports;
        if ok {
            self.say(format!("открыт файл: {}", path.display()));
        } else {
            self.say(format!("не удалось открыть: {}", path.display()));
        }
    }
}

impl eframe::App for App {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tray.set_context(ctx.clone());
        // Журнал и результаты потоков разбираются и когда окно скрыто:
        // запись в трее продолжает работать, а не замирает до восстановления.
        self.poll(ctx);

        // Пока открыта вкладка логов клиента — перечитываем изменённые файлы
        // дважды в секунду, даже если окно неактивно (это только чтение).
        if self.tab == Tab::ClientLogs {
            self.client_tick = self.client_tick.saturating_add(1);
            if self.client_tick % 30 == 0 {
                self.client.auto();
                if self.client.follow {
                    ctx.request_repaint_after(Duration::from_millis(500));
                }
            }
        }

        // Перетаскивание файлов в окно: бросил .pcap — сразу разбор,
        // бросил папку записи — открылась она. Раньше это работало только
        // для папки истории гильдии.
        self.handle_dropped(ctx);

        if self.tray.quit_requested() {
            self.quitting = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.tray.take_restore() {
            self.hidden = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            focus_existing_window();
            ctx.request_repaint();
        }

        if ctx.input(|i| i.viewport().close_requested()) {
            if self.quitting {
                self.hidden = false;
            } else if self.close_to_tray {
                // Отменяем выход: окно скрываем, а приложение продолжает работать.
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                // Держать логику живой, пока окно скрыто: иначе клик по иконке
                // в трее не сможет вернуть окно.
                ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
                if !self.hidden {
                    self.hidden = true;
                    self.tray.notify(&format!(
                        "PWtool в трее. {} — открыть окно. Если значок не виден, \
                         он может быть за кнопкой «^» на панели задач.",
                        self.tray.hotkey_text()
                    ));
                }
            } else {
                self.hidden = false;
            }
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        // Узкое окно: часть шапки и боковой панели в него не влезает.
        // Считаем сразу — от этого зависит, что показывать.
        let rect = ctx.content_rect();
        let compact = rect.width() < 1180.0 || rect.height() < 780.0;

        // Шапка: бренд, хлебные крошки «где мы сейчас» и быстрый переход.
        //
        // Раньше здесь стояли три большие кнопки-раздела, и они повторяли
        // боковую панель: человек видел одно и то же дважды, а где именно
        // он находится — не было видно. Теперь слева бренд и крошки,
        // справа — короткие ссылки и состояние.
        egui::Panel::top("head")
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(14, 7)),
            )
            .show(ui, |ui| {
            ui.horizontal(|ui| {
                // Метка сигнала связывает оформление с захватом и анализом трафика.
                let (mark, _) =
                    ui.allocate_exact_size(Vec2::splat(20.0), egui::Sense::hover());
                let center = mark.center();
                let mark_stroke = Stroke::new(1.4, ACCENT);
                ui.painter().line_segment(
                    [egui::pos2(mark.left(), center.y), egui::pos2(center.x - 6.0, center.y)],
                    mark_stroke,
                );
                ui.painter().line_segment(
                    [egui::pos2(center.x + 6.0, center.y), egui::pos2(mark.right(), center.y)],
                    mark_stroke,
                );
                ui.painter().circle_stroke(center, 5.0, mark_stroke);
                ui.painter().circle_filled(center, 1.8, ACCENT);
                ui.add_space(7.0);
                ui.label(
                    RichText::new("PWtool")
                        .size(FS_CARD_TITLE)
                        .strong()
                        .color(HEADING),
                );
                ui.add_space(10.0);
                // Разделитель.
                let (sep, _) = ui.allocate_exact_size(Vec2::new(1.0, 18.0), egui::Sense::hover());
                ui.painter().rect_filled(sep, 0.0, CARD_BORDER);
                ui.add_space(10.0);

                // Крошки: раздел и, если есть, подраздел.
                ui.label(RichText::new(self.tab.title()).small().color(MUTED));
                if self.tab == Tab::Analysis {
                    ui.label(RichText::new("/").small().color(FAINT));
                    ui.label(
                        RichText::new(self.analysis_view.title())
                            .small()
                            .strong()
                            .color(TEXT),
                    );
                }

                // Запись видна с любой страницы: точка, таймер и остановка.
                ui.add_space(14.0);
                if self.stop.is_some() {
                    let (dot, _) =
                        ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 4.0, BAD);
                    ui.label(
                        RichText::new(Self::clock(self.capture_seconds()))
                            .monospace()
                            .strong()
                            .color(HEADING),
                    );
                    if ui
                        .small_button("■ стоп")
                        .on_hover_text("Остановить запись и запустить разбор")
                        .clicked()
                    {
                        if let Some(f) = &self.stop {
                            f.store(false, Ordering::SeqCst);
                        }
                        self.say("остановка записи ... разбор запустится автоматически");
                    }
                } else if ui
                    .button(RichText::new("●  Запись").strong())
                    .on_hover_text("Начать запись трафика порта 29000")
                    .clicked()
                    && !self.busy
                {
                    self.start_capture();
                }

                // В right_to_left виджеты появляются справа налево в порядке
                // добавления. Поэтому перечисляем их от правого края к
                // левому: точка, масштаб, ссылки.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    // Точка состояния — как в макете: сразу видно, работает
                    // ли программа.
                    let (dot, _) = ui.allocate_exact_size(Vec2::new(9.0, 9.0), egui::Sense::hover());
                    ui.painter()
                        .circle_filled(dot.center(), 4.0, if self.busy { WARN } else { GOOD });
                    ui.add_space(8.0);

                    // Масштаб: окно может не помещаться на экране.
                    if ui.small_button("+").on_hover_text("Крупнее").clicked() {
                        self.zoom = (self.zoom + 0.1).min(1.3);
                        ctx.set_zoom_factor(self.zoom);
                    }
                    if ui
                        .small_button(format!("{}%", (self.zoom * 100.0).round() as i32))
                        .on_hover_text("Вернуть масштаб 100%")
                        .clicked()
                    {
                        self.zoom = 1.0;
                        ctx.set_zoom_factor(1.0);
                    }
                    if ui
                        .small_button("−")
                        .on_hover_text("Мельче — если окно не помещается")
                        .clicked()
                    {
                        self.zoom = (self.zoom - 0.1).max(0.7);
                        ctx.set_zoom_factor(self.zoom);
                    }
                    ui.add_space(8.0);

                    // Снимок экрана: состояние окна — в буфер обмена и в
                    // файл. Нужен, чтобы разобрать, где именно вёрстка
                    // «поехала».
                    if ui
                        .small_button("⤓ инспект")
                        .on_hover_text(
                            "Снимок состояния окна: текст в буфер обмена и файлы (txt, json, html, md) в PWtool\\Снимки",
                        )
                        .clicked()
                    {
                        self.take_snapshot(&ctx);
                    }
                    // Снимок сразу в PDF: снимок пишется и в Markdown, а
                    // PDF делает внешний скрипт — тот же путь, что у отчётов.
                    if ui
                        .small_button("⤓ PDF")
                        .on_hover_text(
                            "Снимок интерфейса сразу в PDF (PWtool\\Снимки\\последний.pdf)",
                        )
                        .clicked()
                    {
                        self.snapshot_pdf(&ctx);
                    }
                    ui.add_space(8.0);
                });
            });
        });

        // Боковая панель: разделы. Свёрнутая — только значки, чтобы
        // таблицы и просмотр файлов получали всю ширину окна.
        let nav_w = if self.nav_collapsed {
            58.0
        } else if compact {
            210.0
        } else {
            238.0
        };
        egui::Panel::left("nav")
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(8, 8)),
            )
            .exact_size(nav_w)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.nav_collapsed {
                        if ui
                            .small_button("»")
                            .on_hover_text("Развернуть меню")
                            .clicked()
                        {
                            self.nav_collapsed = false;
                        }
                    } else {
                        ui.label(RichText::new("Разделы").size(FS_MICRO).color(FAINT));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("«")
                                .on_hover_text("Свернуть меню — таблицы станут шире")
                                .clicked()
                            {
                                self.nav_collapsed = true;
                            }
                        });
                    }
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("nav_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let item_w = ui.available_width();
                        // Пункты берутся из одного списка (nav_groups) — иначе
                        // меню и снимок интерфейса рано или поздно разойдутся.
                        for (gi, (group, items)) in Self::nav_groups().iter().enumerate() {
                            if gi > 0 {
                                ui.add_space(12.0);
                            }
                            Self::nav_group_if(ui, group, self.nav_collapsed);
                            for it in items.iter() {
                                if Self::nav_item(
                                    ui,
                                    it.icon,
                                    it.title,
                                    it.hint,
                                    self.tab == it.tab,
                                    item_w,
                                    38.0,
                                    it.color,
                                ) {
                                    self.tab = it.tab;
                                }
                            }
                        }

                        ui.add_space(10.0);
                        if !self.nav_collapsed {
                            ui.separator();
                            ui.add_space(5.0);
                            Self::nav_group(ui, "Для участников");
                        }
                        let recorder_label = if self.nav_collapsed {
                            "◉"
                        } else {
                            "↗  Сборщик для участников"
                        };
                        let recorder_button = egui::Button::new(
                            RichText::new(recorder_label).strong().color(ACCENT),
                        )
                        .fill(mix(CARD, ACCENT, 0.16))
                        .stroke(Stroke::new(1.0, CARD_BORDER))
                        .corner_radius(R_CTRL);
                        if ui
                            .add_sized(Vec2::new(item_w, 38.0), recorder_button)
                            .on_hover_text("Открыть простое окно записи и выдачи файлов участнику")
                            .clicked()
                        {
                            self.open_recorder();
                        }

                        // Состояние — коротко, без длинных подсказок.
                        if !self.nav_collapsed {
                            ui.add_space(14.0);
                            ui.separator();
                            ui.add_space(8.0);
                            Self::nav_group(ui, "Состояние");
                            let admin = self.pcap.admin;
                            let adapters = self.pcap.devices.as_ref().map(|d| d.len()).unwrap_or(0);
                            Self::status_row(
                                ui,
                                "администратор",
                                if admin { "есть" } else { "нет" },
                                if admin { GOOD } else { WARN },
                            );
                            Self::status_row(
                                ui,
                                "адаптеры",
                                &adapters.to_string(),
                                if adapters > 0 { GOOD } else { WARN },
                            );
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(format!("PWtool {}", env!("CARGO_PKG_VERSION")))
                                    .size(FS_TINY)
                                    .color(FAINT),
                            );
                        }
                    });
            });

        // Разборы: список записей отдельной левой панелью, как в макете B.
        // Сворачивается кнопкой в содержимом, чтобы таблицы получили ширину.
        if self.tab == Tab::Analysis
            && self.analysis_view != AnalysisView::Files
            && !self.analysis_list_collapsed
        {
            egui::Panel::left("analysis_who")
                .resizable(true)
                .default_size(300.0)
                .frame(
                    egui::Frame::new()
                        .fill(NAV)
                        .inner_margin(egui::Margin::symmetric(8, 8)),
                )
                .show(ui, |ui| {
                    egui::ScrollArea::vertical()
                        .id_salt("analysis_who_scroll")
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            self.session_picker_ui(ui);
                            self.session_actions_ui(ui);
                        });
                });
        }

        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(14, 3)),
            )
            .show(ui, |ui| {
                // Одна строка, как в пульте: подсказка слева, состояние справа.
                ui.horizontal(|ui| {
                    let last = self
                        .log
                        .last()
                        .map(String::as_str)
                        .unwrap_or("готов к работе");
                    let (dot, _) =
                        ui.allocate_exact_size(Vec2::new(9.0, 9.0), egui::Sense::hover());
                    ui.painter().circle_filled(
                        dot.center(),
                        4.0,
                        if self.busy { WARN } else { GOOD },
                    );
                    ui.add(
                        egui::Label::new(RichText::new(last).small().color(MUTED)).truncate(),
                    )
                    .on_hover_text(last);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        Self::pill(
                            ui,
                            if self.busy { "работает" } else { "готов" },
                            if self.busy { WARN } else { GOOD },
                        );
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "{} записей · {} персонажей",
                                self.sessions.len(),
                                self.database.characters.len()
                            ))
                            .small()
                            .color(FAINT),
                        );
                    });
                });
            });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.spacing_mut().scroll.bar_width = 12.0;
            // Просмотр файлов занимает всю высоту окна: внешняя прокрутка
            // здесь только мешала бы — у него своя, внутри просмотрщика.
            if self.tab == Tab::Analysis && self.analysis_view == AnalysisView::Files {
                ui.add_space(12.0);
                self.analysis_ui(ui);
                ui.add_space(12.0);
                return;
            }
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .scroll_bar_visibility(
                    egui::containers::scroll_area::ScrollBarVisibility::AlwaysHidden,
                )
                .show(ui, |ui| {
                    ui.add_space(12.0);
                    match self.tab {
                        Tab::Overview => self.overview_ui(ui),
                        Tab::Capture => self.capture_ui(ui),
                        Tab::Analyze => self.analyze_ui(ui),
                        Tab::Analysis => self.analysis_ui(ui),
                        Tab::ClientLogs => self.client_logs_ui(ui),
                        Tab::Base => self.base_ui(ui),
                        Tab::GameAssets => self.game_assets_ui(ui),
                        Tab::Settings => self.settings_ui(ui),
                    }
                    ui.add_space(16.0);
                });
        });
    }
}

impl App {
    /// Заголовок экрана: крупный смысл + одна строка пояснения.
    fn screen_header(ui: &mut egui::Ui, icon: &str, title: &str, subtitle: &str) {
        ui.horizontal(|ui| {
            egui::Frame::new()
                .fill(TILE)
                .corner_radius(R_CTRL)
                .inner_margin(egui::Margin::symmetric(8, 5))
                .stroke(Stroke::new(1.0, CARD_BORDER))
                .show(ui, |ui| {
                    ui.label(RichText::new(icon).size(FS_ICON + 2.0).color(ACCENT));
                });
            ui.add_space(3.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(FS_VALUE)
                        .strong()
                        .color(HEADING),
                );
                // Подзаголовок переносится: в узком окне длинная строка
                // вылезала за край.
                ui.add(egui::Label::new(RichText::new(subtitle).small().color(MUTED)).wrap());
            });
        });
        ui.add_space(7.0);
        ui.separator();
        ui.add_space(4.0);
    }

    /// Плашка статуса: цветная точка и подпись на подложке цвета состояния.
    fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
        egui::Frame::new()
            .fill(tint(color, 26))
            .corner_radius(R_PILL)
            .inner_margin(egui::Margin::symmetric(10, 4))
            .stroke(Stroke::new(1.0, tint(color, 110)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("●").size(FS_DOT).color(color));
                    ui.label(RichText::new(text).small().strong().color(color));
                });
            });
    }

    /// Маленький чип-значок: короткая подпись на подложке.
    fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
        egui::Frame::new()
            .fill(tint(color, 30))
            .corner_radius(R_PILL)
            .inner_margin(egui::Margin::symmetric(8, 2))
            .show(ui, |ui| {
                ui.label(RichText::new(text).size(FS_TINY).strong().color(color));
            });
    }

    /// Строка «параметр — значение» для боковой панели.
    fn status_row(ui: &mut egui::Ui, name: &str, value: &str, color: Color32) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(name).small().color(MUTED));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Значение может быть длинным (например, путь) — в
                // горизонтальном ряду текст не переносится сам.
                ui.add(egui::Label::new(RichText::new(value).small().strong().color(color)).wrap());
            });
        });
        ui.add_space(2.0);
    }

    /// Полоса прогресса с цветом по доле: зелёный — почти всё, красный — почти ничего.
    fn progress(ui: &mut egui::Ui, fraction: f32, color: Color32) {
        let f = fraction.clamp(0.0, 1.0);
        ui.add(
            egui::ProgressBar::new(f)
                .desired_width(ui.available_width())
                .desired_height(7.0)
                .fill(color)
                // Процент по умолчанию не показывается: в egui 0.37
                // show_percentage() без аргументов, а чтобы его убрать,
                // достаточно не вызывать её вовсе.
                .animate(false),
        );
    }

    /// Пустое состояние: иконка, заголовок и подсказка, что делать дальше.
    fn empty_state(ui: &mut egui::Ui, icon: &str, title: &str, hint: &str) {
        egui::Frame::new()
            .fill(TILE)
            .corner_radius(R_CARD)
            .inner_margin(egui::Margin::symmetric(18, 24))
            .stroke(Stroke::new(1.0, CARD_BORDER))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(icon).size(FS_EMPTY).color(tint(ACCENT, 150)));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(title)
                            .size(FS_CARD_TITLE)
                            .strong()
                            .color(HEADING),
                    );
                    ui.add_space(4.0);
                    ui.label(RichText::new(hint).color(MUTED));
                });
            });
    }

    /// Пункт боковой навигации: свой прямоугольник, чтобы видеть наведение
    /// и выбранный раздел. Рисуем вручную — стандартная кнопка не умеет
    /// «плоский» фон с подсветкой выбора.
    ///
    /// Подсказка видна сразу, а не только при наведении: по одному названию
    /// «Разборы» непонятно, что там происходит. Текст обрезается по ширине
    /// панели — иначе длинная подсказка вылезала за её край и ложилась
    /// поверх содержимого. В свёрнутом виде остаётся только значок.
    fn nav_item(
        ui: &mut egui::Ui,
        icon: &str,
        title: &str,
        hint: &str,
        active: bool,
        width: f32,
        height: f32,
        color: Color32,
    ) -> bool {
        // Цвет пункта больше не красит меню: в стиле пульта все разделы
        // одного цвета, а активный выделяется акцентом. Параметр оставлен,
        // чтобы не менять общий список NAV_GROUPS.
        let _ = color;
        let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::click());
        let fill = if active {
            TILE
        } else if resp.hovered() {
            TILE_HOVER
        } else {
            Color32::TRANSPARENT
        };
        ui.painter().rect_filled(rect, R_CTRL, fill);
        if active {
            let bar = egui::Rect::from_min_size(
                rect.min + Vec2::new(0.0, 6.0),
                Vec2::new(3.0, (height - 12.0).max(4.0)),
            );
            ui.painter().rect_filled(bar, 2.0, ACCENT);
        }
        let icon_color = if active { ACCENT } else { FAINT };
        let title_color = if active { HEADING } else { TEXT };
        // on_hover_text забирает Response целиком, поэтому клик считаем
        // заранее: после подсказки response уже не использовать.
        let clicked = resp.clicked();

        // Свёрнутое меню: только значок, название — во всплывающей подсказке.
        if width < 90.0 {
            ui.painter().text(
                rect.center(),
                Align2::CENTER_CENTER,
                icon,
                FontId::proportional(FS_ICON + 3.0),
                icon_color,
            );
            resp.on_hover_text(format!("{} — {}", title, hint));
            return clicked;
        }

        let mid = rect.center().y;
        ui.painter().text(
            egui::pos2(rect.min.x + 12.0, mid),
            Align2::LEFT_CENTER,
            icon,
            FontId::proportional(FS_ICON),
            icon_color,
        );
        let text_x = rect.min.x + 34.0;
        let text_w = (rect.max.x - text_x - 8.0).max(24.0);
        ui.painter().text(
            egui::pos2(text_x, mid),
            Align2::LEFT_CENTER,
            Self::ellipsize(ui, title, FontId::proportional(FS_BODY), text_w),
            FontId::proportional(FS_BODY),
            title_color,
        );
        if !hint.is_empty() {
            resp.on_hover_text(hint.to_owned());
        }
        clicked
    }

    /// Обрезать текст по ширине и вернуть строку с многоточием.
    ///
    /// Без этого длинные подсказки в меню выходили за край панели и
    /// накладывались на содержимое страницы.
    fn ellipsize(ui: &egui::Ui, text: &str, font: FontId, max_w: f32) -> String {
        if max_w <= 0.0 {
            return String::new();
        }
        let galley = ui
            .painter()
            .layout_no_wrap(text.to_string(), font.clone(), TEXT);
        if galley.size().x <= max_w {
            return text.to_string();
        }
        let chars: Vec<char> = text.chars().collect();
        let mut lo = 0usize;
        let mut hi = chars.len();
        while lo < hi {
            let mid = (lo + hi + 1) / 2;
            let part: String = chars[..mid].iter().collect();
            let g = ui.painter().layout_no_wrap(part, font.clone(), TEXT);
            if g.size().x <= max_w - 6.0 {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        let mut part: String = chars[..lo].iter().collect();
        part.push('…');
        part
    }

    /// Кнопка-вкладка: выбранная подсвечена подложкой и цветом акцента.
    fn tab_button(ui: &mut egui::Ui, icon: &str, title: &str, active: bool) -> bool {
        let btn = egui::Button::new(
            RichText::new(format!("{}  {}", icon, title))
                .strong()
                .color(if active { ACCENT } else { TEXT }),
        )
        .fill(if active { tint(ACCENT, 38) } else { TILE })
        .stroke(Stroke::new(
            1.0,
            if active {
                tint(ACCENT, 130)
            } else {
                CARD_BORDER
            },
        ))
        .corner_radius(R_CTRL);
        ui.add(btn).clicked()
    }

    /// Полоса вкладок: активная подсвечена, у неё же нижняя линия.
    ///
    /// Раньше вкладки жили внутри карточки «Вид разбора» и выглядели
    /// как обычные кнопки — не было видно, какой разбор открыт.
    fn tab_bar(ui: &mut egui::Ui, views: &[AnalysisView], current: &mut AnalysisView) {
        // Вкладки как в пульте: плоские подписи, активная — светлее и с
        // подчёркиванием. Рамка вокруг полосы больше не нужна.
        ui.horizontal_wrapped(|ui| {
            for view in views {
                let active = *current == *view;
                let b = egui::Button::new(
                    RichText::new(format!("{}  {}", view.icon(), view.title()))
                        .strong()
                        .color(if active { HEADING } else { MUTED }),
                )
                .fill(if active {
                    TILE
                } else {
                    Color32::TRANSPARENT
                })
                .stroke(Stroke::NONE)
                .corner_radius(R_CTRL);
                let r = ui.add(b);
                if active {
                    let rect = r.rect;
                    ui.painter().rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(rect.left() + 6.0, rect.bottom() - 2.0),
                            egui::pos2(rect.right() - 6.0, rect.bottom()),
                        ),
                        1.0,
                        ACCENT,
                    );
                }
                if r.clicked() {
                    *current = *view;
                }
            }
        });
        ui.add_space(2.0);
        ui.separator();
    }

    /// Подпись группы в боковой панели.
    fn nav_group(ui: &mut egui::Ui, title: &str) {
        ui.label(RichText::new(title).size(FS_MICRO).color(FAINT));
        ui.add_space(3.0);
    }

    /// Заголовок группы в меню. В свёрнутом виде не показывается: там
    /// нет места, а надпись всё равно не читается.
    fn nav_group_if(ui: &mut egui::Ui, title: &str, collapsed: bool) {
        if !collapsed {
            Self::nav_group(ui, title);
        }
    }

    /// Показать таблицу и сохранить её вид, если пользователь его менял
    /// (перетащил границу колонки).
    fn show_grid(ui: &mut egui::Ui, grid: &mut datagrid::DataGrid, id: &str) {
        grid.show(ui, id);
        if grid.layout_dirty {
            grid.layout_dirty = false;
            let _ = grid.save_layout(&workspace::table_layout_file(), id);
        }
    }

    /// Плитка возможности: название-кнопка + видимая подпись, для чего она.
    /// Ширину задаёт колонка, поэтому плитки в ряду всегда одинаковые.
    fn feature_card(
        ui: &mut egui::Ui,
        icon: &str,
        title: &str,
        desc: &str,
        target: Tab,
        target_view: Option<AnalysisView>,
        current: &mut Tab,
        current_view: &mut AnalysisView,
    ) -> bool {
        egui::Frame::new()
            .fill(TILE)
            .corner_radius(R_CTRL + 1.0)
            .inner_margin(egui::Margin::symmetric(12, 10))
            .stroke(Stroke::new(1.0, CARD_BORDER))
            .show(ui, |ui| {
                // Высота фиксированная: иначе плитки в ряду разной
                // высоты, и ряд выглядит рваным.
                ui.set_min_height(88.0);
                let b = egui::Button::new(RichText::new(format!("{}  {}", icon, title)).strong())
                    .min_size(Vec2::new(ui.available_width(), 26.0))
                    .fill(mix(TILE, ACCENT, 0.12))
                    .stroke(Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(R_CTRL);
                let clicked = ui.add(b).on_hover_text(desc).clicked();
                if clicked {
                    *current = target;
                    if let Some(v) = target_view {
                        *current_view = v;
                    }
                }
                // Описание переносится по словам: длинная строка иначе
                // вылезет за пределы плитки.
                ui.add_space(3.0);
                ui.add(
                    egui::Label::new(RichText::new(desc).small().color(MUTED))
                        .wrap()
                        .truncate(),
                );
                clicked
            })
            .inner
    }

    /// Подпись поля над полем ввода: само поле занимает всю ширину карточки.
    fn field_label(ui: &mut egui::Ui, label: &str) {
        ui.label(RichText::new(label).small().strong().color(MUTED));
        ui.add_space(2.0);
    }

    fn card<R>(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui) -> R) -> R {
        let out = egui::Frame::new()
            .fill(CARD)
            .corner_radius(R_CARD)
            .inner_margin(PAD)
            .stroke(Stroke::new(1.0, CARD_BORDER))
            .show(ui, |ui| {
                // Заголовок карточки: маленькая точка акцента и название.
                // Раньше слева была яркая полоса, и страницы пестрели.
                ui.horizontal(|ui| {
                    let (dot, _) =
                        ui.allocate_exact_size(Vec2::splat(6.0), egui::Sense::hover());
                    ui.painter().circle_filled(dot.center(), 2.5, ACCENT);
                    ui.add_space(5.0);
                    ui.label(
                        RichText::new(title)
                            .size(FS_CARD_TITLE)
                            .strong()
                            .color(HEADING),
                    );
                });
                ui.add_space(6.0);
                ui.separator();
                ui.add_space(8.0);
                body(ui)
            })
            .inner;
        ui.add_space(GAP);
        out
    }

    /// Компактная плитка с коротким значением; ширина задаётся колонкой,
    /// поэтому плитки в одном ряду всегда выровнены.
    fn tile(ui: &mut egui::Ui, value: &str, caption: &str, color: Color32) {
        egui::Frame::new()
            .fill(TILE)
            .corner_radius(R_CTRL + 1.0)
            .inner_margin(egui::Margin::symmetric(12, 9))
            .stroke(Stroke::new(1.0, CARD_BORDER))
            .show(ui, |ui| {
                ui.label(RichText::new(value).size(FS_VALUE).strong().color(color));
                ui.label(RichText::new(caption).size(FS_TINY).color(MUTED));
            });
    }

    /// Ряд одинаковых плиток: колонки равной ширины, как в таблице.
    fn tiles_row(ui: &mut egui::Ui, items: &[(&str, &str, Color32)]) {
        if items.is_empty() {
            return;
        }
        let cols = if items.len() <= 4 {
            items.len()
        } else if ui.available_width() > 900.0 {
            4
        } else {
            2
        };
        for chunk in items.chunks(cols) {
            ui.columns(chunk.len(), |columns| {
                for (col, (value, caption, color)) in columns.iter_mut().zip(chunk.iter()) {
                    col.vertical(|ui| Self::tile(ui, value, caption, *color));
                }
            });
            ui.add_space(6.0);
        }
    }

    /// Время как на пульте записи: `00:00:00`.
    fn clock(seconds: u64) -> String {
        format!(
            "{:02}:{:02}:{:02}",
            seconds / 3600,
            seconds % 3600 / 60,
            seconds % 60
        )
    }

    /// Круглая кнопка записи: красное кольцо, внутри точка (запись) или
    /// квадрат (остановка). Возвращает true, если нажали.
    fn rec_button(ui: &mut egui::Ui, running: bool, diameter: f32) -> bool {
        let (rect, resp) = ui.allocate_exact_size(Vec2::splat(diameter), egui::Sense::click());
        let center = rect.center();
        let red = if resp.hovered() {
            mix(BAD, Color32::WHITE, 0.18)
        } else {
            BAD
        };
        ui.painter()
            .circle_stroke(center, diameter / 2.0 - 1.5, Stroke::new(2.0, tint(BAD, 200)));
        if running {
            let r = egui::Rect::from_center_size(center, Vec2::splat(diameter * 0.34));
            ui.painter().rect_filled(r, 2.0, red);
        } else {
            ui.painter().circle_filled(center, diameter * 0.28, red);
        }
        resp.on_hover_text(if running {
            "Остановить запись"
        } else {
            "Начать запись"
        })
        .clicked()
    }

    /// Плитка действия в духе домашнего экрана пульта: значок, название,
    /// короткое пояснение. Возвращает true, если нажали.
    fn action_tile(ui: &mut egui::Ui, icon: &str, title: &str, desc: &str) -> bool {
        let (rect, resp) = ui.allocate_exact_size(
            Vec2::new(ui.available_width(), 84.0),
            egui::Sense::click(),
        );
        let fill = if resp.hovered() { TILE_HOVER } else { TILE };
        ui.painter().rect_filled(rect, R_CARD, fill);
        ui.painter().rect_stroke(
            rect,
            R_CARD,
            Stroke::new(
                1.0,
                if resp.hovered() {
                    tint(ACCENT, 140)
                } else {
                    CARD_BORDER
                },
            ),
            egui::StrokeKind::Inside,
        );
        let inner = rect.shrink2(Vec2::new(12.0, 9.0));
        ui.scope_builder(
            egui::UiBuilder::new()
                .max_rect(inner)
                .layout(egui::Layout::top_down(egui::Align::Min)),
            |ui| {
                ui.label(
                    RichText::new(icon)
                        .size(FS_TITLE + 3.0)
                        .color(if resp.hovered() { ACCENT } else { MUTED }),
                );
                ui.add_space(1.0);
                ui.label(RichText::new(title).strong().color(HEADING));
                ui.add(
                    egui::Label::new(RichText::new(desc).size(FS_TINY).color(MUTED))
                        .wrap()
                        .truncate(),
                );
            },
        );
        resp.on_hover_text(desc).clicked()
    }

    /// Горизонтальные полосы: подпись, значение и доля от максимума.
    /// Простая инфографика для чисел, которые уже посчитаны.
    fn bar_chart(ui: &mut egui::Ui, title: &str, items: &[(String, u64)], color: Color32) {
        if items.is_empty() {
            return;
        }
        ui.label(RichText::new(title).small().strong().color(MUTED));
        ui.add_space(3.0);
        let max = items.iter().map(|(_, v)| *v).max().unwrap_or(1).max(1);
        let font = FontId::proportional(FS_SMALL);
        for (name, value) in items {
            let (rect, _) =
                ui.allocate_exact_size(Vec2::new(ui.available_width(), 18.0), egui::Sense::hover());
            let label_w = (rect.width() * 0.34).clamp(80.0, 190.0);
            let value_w = 58.0;
            let bar = egui::Rect::from_min_max(
                egui::pos2(rect.left() + label_w + 6.0, rect.top() + 5.0),
                egui::pos2(rect.right() - value_w, rect.bottom() - 5.0),
            );
            let name = Self::ellipsize(ui, name, font.clone(), label_w - 4.0);
            ui.painter().text(
                egui::pos2(rect.left(), rect.center().y),
                Align2::LEFT_CENTER,
                name,
                font.clone(),
                TEXT,
            );
            ui.painter().rect_filled(bar, 2.0, TILE);
            let w = bar.width() * (*value as f32 / max as f32);
            ui.painter().rect_filled(
                egui::Rect::from_min_size(bar.min, Vec2::new(w.max(2.0), bar.height())),
                2.0,
                color,
            );
            ui.painter().text(
                egui::pos2(rect.right(), rect.center().y),
                Align2::RIGHT_CENTER,
                fmt::num(*value),
                font.clone(),
                MUTED,
            );
        }
    }

    /// Кольцевая диаграмма: доли и подпись в центре.
    fn donut_chart(ui: &mut egui::Ui, parts: &[(String, f64, Color32)], center: &str) {
        let size = 132.0;
        let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), egui::Sense::hover());
        let mid = rect.center();
        let radius = size * 0.36;
        let thickness = size * 0.13;
        let total: f64 = parts.iter().map(|(_, value, _)| *value).sum::<f64>().max(1e-9);
        let mut angle = -std::f64::consts::FRAC_PI_2;
        for (_, value, color) in parts {
            let next = angle + std::f64::consts::TAU * (*value / total);
            let steps = (((next - angle) / 0.09).ceil() as usize).max(1);
            for k in 0..steps {
                let a0 = angle + (next - angle) * k as f64 / steps as f64;
                let a1 = angle + (next - angle) * (k + 1) as f64 / steps as f64;
                let p = |a: f64| {
                    mid + Vec2::new(
                        (a.cos() * radius as f64) as f32,
                        (a.sin() * radius as f64) as f32,
                    )
                };
                ui.painter().line_segment([p(a0), p(a1)], Stroke::new(thickness, *color));
            }
            angle = next;
        }
        ui.painter().text(
            mid,
            Align2::CENTER_CENTER,
            center,
            FontId::proportional(FS_VALUE),
            HEADING,
        );
    }

    /// Столбики активности по времени: ровные интервалы между началом и концом.
    fn histogram(
        ui: &mut egui::Ui,
        title: &str,
        buckets: &[u64],
        span: (f64, f64),
        color: Color32,
    ) {
        if buckets.is_empty() {
            return;
        }
        ui.label(RichText::new(title).small().strong().color(MUTED));
        ui.add_space(3.0);
        let height = 96.0;
        let (rect, _) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), height), egui::Sense::hover());
        ui.painter().rect_filled(rect, R_CTRL, TILE);
        let plot = rect.shrink2(Vec2::new(8.0, 10.0));
        let max = buckets.iter().copied().max().unwrap_or(1).max(1) as f32;
        let step = plot.width() / buckets.len() as f32;
        for (i, value) in buckets.iter().enumerate() {
            let h = plot.height() * (*value as f32 / max);
            let bar = egui::Rect::from_min_max(
                egui::pos2(plot.left() + step * i as f32 + 1.0, plot.bottom() - h),
                egui::pos2(plot.left() + step * (i + 1) as f32 - 1.0, plot.bottom()),
            );
            ui.painter().rect_filled(bar, 1.0, color);
        }
        // Подписи начала и конца шкалы.
        let label = |sec: f64| {
            let sec = sec.max(0.0) as u64;
            format!("{:02}:{:02}", sec / 60, sec % 60)
        };
        ui.painter().text(
            plot.left_bottom() + Vec2::new(0.0, 2.0),
            Align2::LEFT_TOP,
            label(span.0),
            FontId::proportional(FS_TINY),
            FAINT,
        );
        ui.painter().text(
            plot.right_bottom() + Vec2::new(0.0, 2.0),
            Align2::RIGHT_TOP,
            label(span.1),
            FontId::proportional(FS_TINY),
            FAINT,
        );
    }

    /// Длительность текущей записи в секундах.
    fn capture_seconds(&self) -> u64 {
        self.capture_started
            .map(|t| t.elapsed().as_secs())
            .unwrap_or(0)
    }

    /// Размер файла текущей записи на диске.
    fn capture_bytes(&self) -> u64 {
        if self.capture_file.is_empty() {
            return 0;
        }
        fs::metadata(&self.capture_file)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Большой пульт записи: состояние, таймер, объём и кнопка REC/STOP.
    /// Один и тот же на «Обзоре» и «Захвате» — состояние видно везде.
    fn record_console(&mut self, ui: &mut egui::Ui) {
        let running = self.stop.is_some();
        let seconds = self.capture_seconds();
        let bytes = self.capture_bytes();
        let packets: u64 = self.dev_stats.iter().map(|s| s.total).sum();
        let gnet: u64 = self.dev_stats.iter().map(|s| s.gnet).sum();
        let syn: u64 = self.dev_stats.iter().map(|s| s.syn).sum();
        let dir = if self.out_dir.is_empty() {
            workspace::planned_session().to_string_lossy().into_owned()
        } else {
            self.out_dir.clone()
        };
        let mut skip_base = self.skip_base_capture;
        egui::Frame::new()
            .fill(NAV)
            .corner_radius(R_CARD)
            .inner_margin(egui::Margin::symmetric(18, 14))
            .stroke(Stroke::new(1.0, CARD_BORDER))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if Self::rec_button(ui, running, 62.0) {
                        if running {
                            if let Some(f) = &self.stop {
                                f.store(false, Ordering::SeqCst);
                            }
                            self.say("остановка записи ... разбор запустится автоматически");
                        } else if !self.busy {
                            self.start_capture();
                        }
                    }
                    ui.add_space(14.0);
                    ui.vertical(|ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(Self::clock(seconds))
                                    .size(34.0)
                                    .monospace()
                                    .strong()
                                    .color(if running { HEADING } else { FAINT }),
                            );
                            ui.add_space(10.0);
                            Self::pill(
                                ui,
                                if running { "идёт запись" } else { "не записывает" },
                                if running { BAD } else { MUTED },
                            );
                        });
                        ui.add_space(2.0);
                        ui.label(
                            RichText::new(if running {
                                format!(
                                    "записано {} · пакетов {} · GNET {} · SYN {}",
                                    fmt::bytes(bytes),
                                    packets,
                                    gnet,
                                    syn
                                )
                            } else {
                                "Нажмите красную кнопку, чтобы начать запись трафика порта 29000."
                                    .to_string()
                            })
                            .small()
                            .color(MUTED),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(format!("папка: {}", dir))
                                    .size(FS_TINY)
                                    .color(FAINT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(dir.clone());
                        ui.add_space(4.0);
                        ui.checkbox(
                            &mut skip_base,
                            RichText::new("не вносить в общую базу (тест)").small(),
                        )
                        .on_hover_text(
                            "Данные этой записи не пополнят общую базу с официального \
                             сервера. Отметку можно снять позже в «Сводке по записи».",
                        );
                    });
                });
            });
        if skip_base != self.skip_base_capture {
            self.skip_base_capture = skip_base;
            let _ = workspace::write_setting("capture", "skip_base", skip_base);
            // Если запись уже идёт — отметка ставится её папке сразу.
            if self.stop.is_some() && !self.out_dir.is_empty() {
                let _ = db::set_marked_no_base(Path::new(&self.out_dir), skip_base);
            }
        }
        ui.add_space(GAP);
    }

    /// Панель настройки таблицы: колонки, порядок, ширина, шрифт и высота.
    /// Настройки сохраняются отдельно для каждой таблицы в PWtool\Настройки\table_layout.ini.
    fn grid_settings_panel(
        ui: &mut egui::Ui,
        grid: &mut datagrid::DataGrid,
        id: &str,
        open: &mut bool,
        path: &Path,
    ) -> Option<String> {
        let label = if *open {
            "⚙  Скрыть настройки таблицы"
        } else {
            "⚙  Настроить таблицу"
        };
        if ui.button(label).clicked() {
            *open = !*open;
        }
        if !*open {
            return None;
        }
        let mut changed = false;
        let mut message = None;
        egui::Frame::new()
            .fill(TILE)
            .corner_radius(8.0)
            .inner_margin(12.0)
            .stroke(Stroke::new(1.0, CARD_BORDER))
            .show(ui, |ui| {
                ui.label(
                    RichText::new(
                        "Настройки сохраняются отдельно для этой таблицы в PWtool\\Настройки\\table_layout.ini",
                    )
                        .small()
                        .color(MUTED),
                );
                ui.add_space(6.0);
                egui::Grid::new(("grid_opts", id)).num_columns(2).show(ui, |ui| {
                    ui.label(RichText::new("высота таблицы").small().color(MUTED));
                    if ui
                        .add(
                            egui::DragValue::new(&mut grid.prefs.height)
                                .speed(10.0)
                                .range(160.0..=900.0)
                                .suffix(" px"),
                        )
                        .changed()
                    {
                        changed = true;
                    }
                    ui.end_row();
                    ui.label(RichText::new("высота строки").small().color(MUTED));
                    if ui
                        .add(
                            egui::DragValue::new(&mut grid.prefs.row_h)
                                .speed(1.0)
                                .range(18.0..=48.0)
                                .suffix(" px"),
                        )
                        .changed()
                    {
                        changed = true;
                    }
                    ui.end_row();
                    ui.label(RichText::new("размер шрифта").small().color(MUTED));
                    if ui
                        .add(
                            egui::DragValue::new(&mut grid.prefs.font_size)
                                .speed(0.2)
                                .range(10.0..=20.0)
                                .suffix(" pt"),
                        )
                        .changed()
                    {
                        changed = true;
                    }
                    ui.end_row();
                    ui.label(RichText::new("оформление").small().color(MUTED));
                    ui.horizontal(|ui| {
                        if ui.checkbox(&mut grid.prefs.zebra, "чередование").changed() {
                            changed = true;
                        }
                        if ui.checkbox(&mut grid.prefs.lines, "линии").changed() {
                            changed = true;
                        }
                    });
                    ui.end_row();
                    ui.label(RichText::new("ширина колонок").small().color(MUTED));
                    ui.horizontal(|ui| {
                        if ui
                            .checkbox(
                                &mut grid.prefs.fill_width,
                                "растягивать на всю ширину окна",
                            )
                            .changed()
                        {
                            changed = true;
                        }
                    });
                    ui.label(
                        RichText::new(
                            "Без растягивания каждая колонка занимает ровно столько \
                             места, сколько нужно её содержимому: пустые и короткие \
                             ячейки не отнимают место у соседних колонок.",
                        )
                        .small()
                        .color(FAINT),
                    );
                    ui.end_row();
                });
                ui.separator();
                ui.label(
                    RichText::new("Колонки: галочка — показывать, стрелки — порядок, число — ширина (0 = по содержимому)")
                        .small()
                        .color(MUTED),
                );
                let names = grid.header.clone();
                let visible_count = grid.prefs.visible().len();
                egui::Grid::new(("grid_cols", id))
                    .num_columns(5)
                    .max_col_width((ui.available_width() - 220.0).max(120.0))
                    .spacing([8.0, 4.0])
                    .show(ui, |ui| {
                        for (i, name) in names.iter().enumerate() {
                            let mut shown = !grid.prefs.hidden[i];
                            let r = ui.checkbox(&mut shown, name.as_str());
                            if r.changed() {
                                if shown || visible_count > 1 {
                                    grid.prefs.hidden[i] = !shown;
                                    changed = true;
                                }
                            }
                            if ui.small_button("↑").clicked() {
                                if let Some(pos) = grid.prefs.order.iter().position(|x| *x == i) {
                                    if pos > 0 {
                                        grid.prefs.order.swap(pos, pos - 1);
                                        changed = true;
                                    }
                                }
                            }
                            if ui.small_button("↓").clicked() {
                                if let Some(pos) = grid.prefs.order.iter().position(|x| *x == i) {
                                    if pos + 1 < grid.prefs.order.len() {
                                        grid.prefs.order.swap(pos, pos + 1);
                                        changed = true;
                                    }
                                }
                            }
                            if ui
                                .add(
                                    egui::DragValue::new(&mut grid.prefs.widths[i])
                                        .speed(4.0)
                                        .range(0.0..=480.0)
                                        .prefix("ш "),
                                )
                                .changed()
                            {
                                changed = true;
                            }
                            // Выравнивание содержимого колонки: слева, по центру
                            // или справа. Пока пользователь ничего не выбрал,
                            // показывается действующее значение (по умолчанию
                            // числа справа, текст слева).
                            let current = grid.align_of(i);
                            let mut pick = current;
                            egui::ComboBox::from_id_salt(("grid_align", id, i))
                                .selected_text(current.title())
                                .width(104.0)
                                .show_ui(ui, |ui| {
                                    for align in datagrid::Align::ALL {
                                        ui.selectable_value(
                                            &mut pick,
                                            align,
                                            align.title(),
                                        );
                                    }
                                });
                            if pick != current {
                                grid.prefs.set_align(i, Some(pick));
                                changed = true;
                            }
                            ui.end_row();
                        }
                    });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("сбросить вид").clicked() {
                        grid.reset_layout();
                        changed = true;
                        message = Some("вид таблицы сброшен настройки по умолчанию".into());
                    }
                    if ui.button("открыть папку PWtool").clicked() {
                        let _ = actions::open_folder(&workspace::ensure_root());
                    }
                });
            });
        if changed {
            if let Err(e) = grid.save_layout(path, id) {
                message = Some(format!("не удалось сохранить настройки таблицы: {}", e));
            }
        }
        message
    }

    /// Стартовый экран: все возможности приложения видны сразу.
    fn overview_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "◈",
            "Обзор",
            "Пульт PWtool: запись, разборы и база — всё с одного экрана.",
        );

        // ── Пульт записи: состояние видно сразу ────────────────────────
        self.record_console(ui);

        // ── Готовность: можно ли начинать захват ──────────────────────
        let admin = self.pcap.admin;
        let adapters = self.pcap.devices.as_ref().map(|d| d.len()).unwrap_or(0);
        let keys = crate::keys::path().exists();
        let fw = crate::actions::firewall_state();
        Self::card(ui, "Готовность", |ui| {
            ui.horizontal_wrapped(|ui| {
                Self::badge(
                    ui,
                    if admin {
                        "администратор: есть"
                    } else {
                        "нужны права администратора"
                    },
                    if admin { GOOD } else { WARN },
                );
                Self::badge(
                    ui,
                    &format!("адаптеров: {}", adapters),
                    if adapters > 0 { GOOD } else { WARN },
                );
                Self::badge(
                    ui,
                    if keys {
                        "ключи сеансов сохранены"
                    } else {
                        "ключей пока нет"
                    },
                    if keys { GOOD } else { INFO },
                );
                Self::badge(
                    ui,
                    &format!("брандмауэр: {}", fw.short()),
                    match fw {
                        pwcap::capture::Firewall::Ready => GOOD,
                        pwcap::capture::Firewall::Unknown => INFO,
                        _ => WARN,
                    },
                );
            });
            if let pwcap::capture::Firewall::Failed(e) = &fw {
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("брандмауэр: {}", e))
                            .small()
                            .color(WARN),
                    )
                    .wrap(),
                );
            }
            ui.add_space(6.0);
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Первый раз начните запись ДО входа в игру — тогда поймается \
                         рукопожатие и сохранится ключ. Дальше ключ берётся из кэша.",
                    )
                    .small()
                    .color(MUTED),
                )
                .wrap(),
            );
        });

        // ── Разделы плитками, как на домашнем экране пульта ───────────
        Self::card(ui, "Разделы", |ui| {
            let actions: [(&str, &str, &str, Tab); 7] = [
                (
                    "◉",
                    "Захват",
                    "писать трафик и сразу расшифровывать",
                    Tab::Capture,
                ),
                (
                    "✧",
                    "Расшифровка",
                    "разобрать готовый pcap/pcapng",
                    Tab::Analyze,
                ),
                (
                    "▧",
                    "Разборы",
                    "таблицы, бой, чат, отчёты",
                    Tab::Analysis,
                ),
                (
                    "◈",
                    "База",
                    "накопленное и происхождение значений",
                    Tab::Base,
                ),
                (
                    "▤",
                    "Логи клиента",
                    "журналы игры и бои FightStat",
                    Tab::ClientLogs,
                ),
                (
                    "▦",
                    "Игровые ресурсы",
                    "атласы иконок и справочники",
                    Tab::GameAssets,
                ),
                ("⚙", "Настройки", "трей, вид окна, масштаб", Tab::Settings),
            ];
            let cols = if ui.available_width() >= 900.0 {
                4
            } else if ui.available_width() >= 560.0 {
                3
            } else {
                2
            };
            for chunk in actions.chunks(cols) {
                ui.columns(chunk.len(), |columns| {
                    for (col, (icon, title, desc, tab)) in columns.iter_mut().zip(chunk.iter()) {
                        if Self::action_tile(col, icon, title, desc) {
                            self.tab = *tab;
                        }
                    }
                });
                ui.add_space(6.0);
            }
            ui.add_space(2.0);
            if ui
                .button("↗  Сборщик для участников")
                .on_hover_text("Простое окно записи и выдачи файлов участнику")
                .clicked()
            {
                self.open_recorder();
            }
        });

        // ── Продолжить: последние записи ───────────────────────────────
        if !self.sessions.is_empty() {
            Self::card(ui, "Последние записи", |ui| {
                let mut open: Option<usize> = None;
                let mut delete: Option<usize> = None;
                for (i, s) in self.sessions.iter().enumerate().take(5) {
                    let st = self.session_stats.get(i).cloned().unwrap_or_default();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(s.title()).strong().color(HEADING));
                        Self::badge(
                            ui,
                            s.contents.state(),
                            if s.contents.is_decoded() {
                                GOOD
                            } else if s.contents.pcap {
                                WARN
                            } else {
                                MUTED
                            },
                        );
                        ui.label(
                            RichText::new(format!(
                                "{} · пакетов {}",
                                fmt::bytes(s.size),
                                st.packets
                            ))
                            .small()
                            .color(MUTED),
                        );
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if ui
                                    .small_button(RichText::new("удалить").color(BAD))
                                    .on_hover_text("Удалить запись с диска")
                                    .clicked()
                                {
                                    delete = Some(i);
                                }
                                if ui.small_button("открыть →").clicked() {
                                    open = Some(i);
                                }
                            },
                        );
                    });
                    ui.separator();
                }
                if let Some(i) = delete {
                    self.delete_pending = Some(self.sessions[i].dir.clone());
                }
                // Подтверждение удаления: без него запись не трогается.
                if let Some(dir) = self.delete_pending.clone() {
                    ui.add_space(6.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!(
                                "Удалить запись {} со всеми файлами? Отменить это будет нельзя.",
                                dir.display()
                            ))
                            .small()
                            .color(WARN),
                        )
                        .wrap(),
                    );
                    ui.horizontal(|ui| {
                        if ui.button(RichText::new("Удалить").color(BAD)).clicked() {
                            let root = workspace::recordings();
                            if dir.starts_with(&root) && dir.is_dir() {
                                match fs::remove_dir_all(&dir) {
                                    Ok(()) => {
                                        self.say(format!("запись удалена: {}", dir.display()));
                                        self.reload_sessions();
                                        self.session_sel = None;
                                        self.arena_dir = None;
                                    }
                                    Err(e) => self.say(format!("не удалось удалить: {}", e)),
                                }
                            } else {
                                self.say("это не запись из папки записей — удаление отменено");
                            }
                            self.delete_pending = None;
                        }
                        if ui.button("Отмена").clicked() {
                            self.delete_pending = None;
                        }
                    });
                }
                if ui.button("все записи").clicked() {
                    self.tab = Tab::Analysis;
                }
                if let Some(i) = open {
                    self.select_session(i);
                    self.tab = Tab::Analysis;
                }
            });
        }

        // ── Мастер первой настройки ────────────────────────────────────
        self.refresh_setup(false);
        let wizard = self.wizard.clone();
        // Готовый мастер не занимает место: подсказки уже не нужны.
        if !wizard.is_complete() {
            Self::card(ui, "Мастер первой настройки", |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(wizard.headline())
                            .strong()
                            .color(if wizard.is_complete() { GOOD } else { WARN }),
                    );
                    ui.add_space(10.0);
                    if !wizard.is_complete() {
                        ui.label(
                            RichText::new(
                                "Пройдите шаги по порядку — и запись будет расшифровываться.",
                            )
                            .small()
                            .color(MUTED),
                        );
                    }
                });
                ui.add_space(8.0);
                if let Some(next) = wizard.next_step() {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new("Следующий шаг")
                                .small()
                                .strong()
                                .color(ACCENT),
                        );
                        ui.add_space(8.0);
                        ui.label(RichText::new(&next.title).strong().color(HEADING));
                        ui.add_space(10.0);
                        ui.label(RichText::new(&next.action).small().color(MUTED));
                    });
                    ui.add_space(6.0);
                }
                for step in &wizard.steps {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(
                            RichText::new(if step.done { "✓" } else { "○" })
                                .size(FS_CARD_TITLE)
                                .color(if step.done { GOOD } else { FAINT }),
                        );
                        ui.add_space(8.0);
                        ui.label(RichText::new(&step.title).strong().color(if step.done {
                            TEXT
                        } else {
                            HEADING
                        }));
                        ui.add_space(10.0);
                        ui.label(RichText::new(&step.note).small().color(MUTED));
                    });
                    if !step.done {
                        ui.label(
                            RichText::new(format!("   → {}", step.action))
                                .small()
                                .color(ACCENT),
                        );
                    }
                    ui.add_space(4.0);
                }
            });
        }

        // ── Что нового ─────────────────────────────────────────────────
        let digest = self.digest.clone();
        Self::card(ui, "Что нового", |ui| {
            ui.horizontal_wrapped(|ui| {
                Self::badge(ui, &format!("записей: {}", digest.sessions), ACCENT);
                Self::badge(
                    ui,
                    &format!("расшифровано: {}", digest.decoded),
                    if digest.decoded > 0 { GOOD } else { MUTED },
                );
                Self::badge(ui, &format!("разборов: {}", digest.reports), ACCENT_2);
                Self::badge(
                    ui,
                    &format!("занято: {}", setup::human_bytes(digest.bytes)),
                    MUTED,
                );
            });
            ui.add_space(8.0);
            for note in &digest.notes {
                ui.label(RichText::new(note).small().color(MUTED));
            }
            if !digest.latest.is_empty() {
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!("последняя запись: {}", digest.latest))
                        .small()
                        .color(FAINT),
                );
            }
        });

        // ── Папки ─────────────────────────────────────────────────────
        Self::card(ui, "Папки", |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("PWtool").clicked() {
                    match actions::open_folder(&workspace::ensure_root()) {
                        Ok(()) => self.say("открыта папка PWtool"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                if ui.button("Записи").clicked() {
                    match actions::open_folder(&workspace::ensure_dir(&workspace::recordings())) {
                        Ok(()) => self.say("открыта папка с записями"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                if ui.button("Все разборы").clicked() {
                    self.goto_reports();
                }
                if ui.button("проверить окружение").clicked() {
                    self.pcap = actions::pcap_status();
                    self.say("проверка окружения обновлена");
                }
            });
            ui.add_space(4.0);
            ui.label(RichText::new(workspace::root_text()).small().color(MUTED));
        });
    }

    fn settings_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "⚙",
            "Настройки",
            "Поведение окна, трея и масштаб интерфейса. Изменения сохраняются сразу.",
        );
        Self::card(ui, "Окно и системный трей", |ui| {
            ui.label(
                RichText::new(
                    "По умолчанию крестик сворачивает PWtool в трей: запись, расшифровка \
                     и журнал продолжают работать. Снимите флаг, если крестик должен \
                     завершать программу.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("Вернуть окно можно тремя способами:")
                    .small()
                    .color(MUTED),
            );
            ui.label(
                RichText::new(format!(
                    "• горячая клавиша {} — самый надёжный способ;\n\
                     • повторный запуск pwtool.exe поднимет уже открытое окно;\n\
                     • двойной клик по иконке в трее или меню «Открыть PWtool» / «Выйти».",
                    self.tray.hotkey_text()
                ))
                .small(),
            );
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Windows 11 часто прячет новые значки за кнопкой «^» у часов. \
                     Нажмите «^», найдите PWtool и перетащите значок на панель задач, \
                     чтобы он всегда был виден. Это решение Windows, а не PWtool.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(10.0);
            if ui
                .checkbox(
                    &mut self.close_to_tray,
                    "При закрытии окна сворачиваться в трей, а не выходить",
                )
                .changed()
            {
                if let Err(e) =
                    workspace::write_setting("window", "close_to_tray", self.close_to_tray)
                {
                    self.say(format!("не удалось сохранить настройку: {}", e));
                } else {
                    self.say(format!(
                        "закрытие окна: {}",
                        if self.close_to_tray {
                            "сворачивать в трей"
                        } else {
                            "выходить из программы"
                        }
                    ));
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Свернуть в трей сейчас").clicked() {
                    let ctx = ui.ctx();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
                    self.hidden = true;
                    self.tray.notify(&format!(
                        "PWtool в трее. {} — открыть окно. Если значок не виден, \
                         он может быть за кнопкой «^» на панели задач.",
                        self.tray.hotkey_text()
                    ));
                }
                if ui.button("Вернуть окно").clicked() {
                    self.tray.request_restore();
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "Настройка хранится в {}",
                    workspace::settings_file().display()
                ))
                .small()
                .color(MUTED),
            );
        });
        Self::card(ui, "Масштаб", |ui| {
            ui.label(
                RichText::new(
                    "Кнопки − / 100% / + в шапке меняют масштаб без перезапуска. \
                     Если окно не помещается на экране — нажмите «−».",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("текущий:").small().color(MUTED));
                let mut zoom = self.zoom;
                if ui
                    .add(egui::Slider::new(&mut zoom, 0.7..=1.3).text("×"))
                    .changed()
                {
                    self.zoom = zoom;
                    ui.ctx().set_zoom_factor(zoom);
                }
            });
        });
        Self::card(ui, "Пути и данные", |ui| {
            let places: [(&str, PathBuf); 5] = [
                ("Настройки", workspace::settings_dir()),
                ("Таблицы", workspace::tables_dir()),
                ("Отчёты", workspace::reports_dir()),
                ("Записи", workspace::recordings()),
                ("База", db::ensure_dir()),
            ];
            egui::Grid::new("settings_paths")
                .num_columns(3)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    for (name, path) in &places {
                        ui.label(RichText::new(*name).small().strong().color(MUTED));
                        ui.add(
                            egui::Label::new(
                                RichText::new(path.display().to_string())
                                    .small()
                                    .color(FAINT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(path.display().to_string());
                        if ui.small_button("открыть").clicked() {
                            match actions::open_folder(path) {
                                Ok(()) => self.say(format!("открыта папка «{}»", name)),
                                Err(e) => self.say(format!("не удалось открыть: {}", e)),
                            }
                        }
                        ui.end_row();
                    }
                });
        });
        Self::card(ui, "О программе", |ui| {
            ui.label(
                RichText::new(format!(
                    "PWtool {} · перехват и расшифровка Perfect World, таблицы, \
                     история гильдии, разбор боя.",
                    env!("CARGO_PKG_VERSION")
                ))
                .small(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Корень проекта: {}",
                    workspace::root_text()
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(4.0);
            if ui.small_button("открыть корень проекта").clicked() {
                match actions::open_folder(&workspace::root()) {
                    Ok(()) => self.say("открыт корень проекта"),
                    Err(e) => self.say(format!("не удалось открыть: {}", e)),
                }
            }
        });
    }

    /// Единый захват: пишет трафик и сразу расшифровывает.
    ///
    /// Раньше здесь были две вкладки — «Перехват» и «Live-захват». Различие
    /// было только в том, расшифровывается ли трафик на лету. Теперь
    /// захват всегда один: он пишет `запись.pcap`, попутно учит ключи и
    /// показывает живой лог, а после остановки сам раскладывает по папке
    /// записи все результаты: потоки, таблицы, отчёты и покрытие.
    fn capture_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "◉",
            "Захват трафика",
            "Шаг 1: пишем порт 29000 и сразу расшифровываем. После остановки все результаты \
             лягут в папку этой записи.",
        );

        // ── Пульт записи ────────────────────────────────────────────────
        self.record_console(ui);

        // ── Как это работает ─────────────────────────────────────────────
        Self::card(ui, "Как это работает", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Запись и расшифровка идут одновременно: ключи учатся на лету, \
                         поэтому в журнале сразу видно, поймано рукопожатие или нет. \
                         После остановки программа сама разберёт запись и откроет сводку.",
                    )
                    .small()
                    .color(MUTED),
                )
                .wrap(),
            );
            if !self.capture_file.is_empty() {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("файл записи").small().color(MUTED));
                    ui.add(
                        egui::Label::new(
                            RichText::new(self.capture_file.clone())
                                .small()
                                .monospace()
                                .color(ACCENT),
                        )
                        .truncate(),
                    )
                    .on_hover_text(self.capture_file.clone());
                });
            }
        });

        // ── Адаптер ──────────────────────────────────────────────────────
        Self::card(ui, "Адаптер", |ui| {
            Self::field_label(ui, "Сетевой адаптер:");
            ui.horizontal(|ui| {
                let w = (ui.available_width() - 90.0).max(180.0);
                let n = self.devices.len();
                let sel = match self.dev_idx {
                    None => format!("все адаптеры ({} шт.)", n),
                    Some(i) => self
                        .devices
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| "не найден".into()),
                };
                let all_label = format!("все адаптеры ({} шт.) — рекомендуется", n);
                let devs = self.devices.clone();
                egui::ComboBox::from_id_salt("dev")
                    .width(w)
                    .selected_text(sel)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut self.dev_idx, None, all_label);
                        for (i, d) in devs.iter().enumerate() {
                            ui.selectable_value(&mut self.dev_idx, Some(i), d);
                        }
                    });
                if ui.button("обновить").clicked() {
                    match actions::device_list() {
                        Ok(d) => {
                            self.devices = d;
                            self.dev_idx = None;
                            self.say("список адаптеров обновлён");
                            self.start_monitor();
                        }
                        Err(e) => self.say(format!("адаптеры: {}", e)),
                    }
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new("Активность адаптеров прямо сейчас (обновляется само):").small(),
            );
            ui.add_space(4.0);
            if self.devices.is_empty() {
                ui.label(
                    RichText::new("Адаптеры не найдены. Запустите программу от администратора и нажмите «обновить».")
                        .small()
                        .color(WARN),
                );
            }
            for (i, d) in self.devices.iter().enumerate() {
                let st = self.dev_stats.get(i).cloned().unwrap_or_default();
                let selected = self.dev_idx == Some(i) || self.dev_idx.is_none();
                egui::Frame::new()
                    .fill(if selected { tint(ACCENT, 16) } else { TILE })
                    .corner_radius(R_CTRL)
                    .inner_margin(egui::Margin::symmetric(10, 7))
                    .stroke(Stroke::new(
                        1.0,
                        if selected {
                            tint(ACCENT, 90)
                        } else {
                            CARD_BORDER
                        },
                    ))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            let (dot, _) =
                                ui.allocate_exact_size(Vec2::new(8.0, 8.0), egui::Sense::hover());
                            ui.painter().circle_filled(
                                dot.center(),
                                3.5,
                                if st.total > 0 { GOOD } else { FAINT },
                            );
                            let name = if st.error.is_empty() {
                                d.clone()
                            } else {
                                format!("{} · нет доступа", d)
                            };
                            let r = ui.add(
                                egui::Label::new(RichText::new(name).small().color(if selected {
                                    HEADING
                                } else {
                                    TEXT
                                }))
                                .truncate(),
                            );
                            r.on_hover_text(d);
                        });
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            for (caption, value, color) in [
                                ("пакетов", st.total, MUTED),
                                ("GNET", st.gnet, if st.gnet > 0 { GOOD } else { FAINT }),
                                ("SYN", st.syn, if st.syn > 0 { GOOD } else { FAINT }),
                            ] {
                                ui.label(
                                    RichText::new(format!("{} {}", caption, value))
                                        .size(FS_TINY)
                                        .color(color),
                                );
                                ui.add_space(8.0);
                            }
                            ui.label(
                                RichText::new(format!("{} КБ", st.bytes / 1024))
                                    .size(FS_TINY)
                                    .color(MUTED),
                            );
                        });
                    });
                ui.add_space(4.0);
            }
        });

        // ── Куда пишем ───────────────────────────────────────────────────
        Self::card(ui, "Папка записи", |ui| {
            ui.label(
                RichText::new("Каждая запись — отдельная папка с датой и временем. Внутри:")
                    .small()
                    .color(MUTED),
            );
            ui.add_space(6.0);
            let rows: [(&str, &str); 9] = [
                ("запись.pcap", "исходный трафик (порт 29000)"),
                ("live.log", "журнал захвата и расшифровки"),
                ("session.txt", "ключи сеанса и статистика"),
                ("s2c.bin / c2s.bin", "расшифрованные потоки"),
                ("connections\\", "каждое соединение отдельно"),
                ("таблицы\\", "CSV, собранные из этих потоков"),
                ("разборы\\", "отчёты по этой записи"),
                ("dump\\", "полный дамп без потерь"),
                ("покрытие.md", "что разобрано, а что осталось неизвестным"),
            ];
            for (i, (f, d)) in rows.iter().enumerate() {
                let fill = if i % 2 == 0 {
                    TILE
                } else {
                    Color32::TRANSPARENT
                };
                egui::Frame::new()
                    .fill(fill)
                    .corner_radius(R_CTRL)
                    .inner_margin(egui::Margin::symmetric(8, 4))
                    .show(ui, |ui| {
                        ui.horizontal_top(|ui| {
                            let first = 170.0_f32.min(ui.available_width() * 0.42);
                            ui.add_sized(
                                [first, 18.0],
                                egui::Label::new(
                                    RichText::new(*f).small().monospace().color(ACCENT),
                                )
                                .truncate(),
                            );
                            ui.add(egui::Label::new(RichText::new(*d).small().color(MUTED)).wrap());
                        });
                    });
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("открыть папку PWtool").clicked() {
                    match actions::open_folder(&workspace::ensure_root()) {
                        Ok(()) => self.say("открыта папка PWtool"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                if ui.button("открыть записи").clicked() {
                    match actions::open_folder(&workspace::ensure_dir(&workspace::recordings())) {
                        Ok(()) => self.say("открыта папка с записями"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                if ui.button("общая база").clicked() {
                    match actions::open_folder(&db::ensure_dir()) {
                        Ok(()) => self.say("открыта папка общей базы"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("Папки данных — всё в PWtool\\, корень проекта не засоряется")
                    .small()
                    .color(MUTED),
            );
            ui.horizontal_wrapped(|ui| {
                for (label, dir) in [
                    ("Ключи", workspace::keys_dir()),
                    ("Настройки", workspace::settings_dir()),
                    ("Таблицы", workspace::tables_dir()),
                    ("Отчёты", workspace::reports_dir()),
                ] {
                    if ui.button(label).clicked() {
                        match actions::open_folder(&workspace::ensure_dir(&dir)) {
                            Ok(()) => self.say(format!("открыта папка {}", label)),
                            Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                        }
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(RichText::new(workspace::root_text()).small().color(ACCENT));
        });

        // ── Снимок клиента ───────────────────────────────────────────────
        Self::card(
            ui,
            "Клиент игры: ID, имена, HP (только чтение)",
            |ui| {
                ui.label(
                    "Снимок памяти связывает сетевые ID с именем, типом, уровнем и HP. \
                 Это проверка «кто есть кто», а не замена разбору трафика.",
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label("Процесс игры:");
                    ui.add_sized(
                        [220.0, 24.0],
                        egui::TextEdit::singleline(&mut self.probe_process)
                            .hint_text("elementclient.exe"),
                    );
                    let b = egui::Button::new(
                        RichText::new("сделать снимок")
                            .strong()
                            .color(theme::ON_COLOR_GREEN),
                    )
                    .fill(GOOD)
                    .corner_radius(R_CTRL);
                    if ui.add(b).clicked() {
                        self.start_probe();
                    }
                    if ui.button("папка Снимки").clicked() {
                        match actions::open_folder(&workspace::ensure_dir(&workspace::snapshots()))
                        {
                            Ok(()) => self.say("открыта папка Снимки"),
                            Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                        }
                    }
                });
                if !self.probe_note.is_empty() {
                    ui.label(RichText::new(&self.probe_note).small().color(ACCENT));
                }
            },
        );

        // ── Живой лог ────────────────────────────────────────────────────
        Self::card(ui, "Живой лог", |ui| {
            ui.label(
                RichText::new(
                    "События захвата и расшифровки; тот же лог пишется в live.log папки сессии.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            if self.log.is_empty() {
                ui.label(
                    RichText::new(
                        "Лог пуст. Нажмите «Начать запись», чтобы увидеть пакеты, ключи и ошибки.",
                    )
                    .small()
                    .color(MUTED),
                );
                return;
            }
            egui::ScrollArea::vertical()
                .max_height(240.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in self.log.iter().skip(self.log.len().saturating_sub(200)) {
                        let low = line.to_lowercase();
                        let color = if low.contains("ошиб") || low.contains("не удалось")
                        {
                            BAD
                        } else if low.contains("ключ")
                            || low.contains("рукопож")
                            || low.contains("готово")
                        {
                            GOOD
                        } else if low.contains("внимание") || low.contains("ожид") {
                            WARN
                        } else {
                            theme::LOG_TEXT
                        };
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("›").color(MUTED));
                            ui.add(
                                egui::Label::new(
                                    RichText::new(line).small().monospace().color(color),
                                )
                                .wrap(),
                            );
                        });
                    }
                });
        });

        // ── Окружение ────────────────────────────────────────────────────
        Self::card(ui, "Состояние захвата", |ui| {
            let devices = self.pcap.devices.clone();
            let admin = self.pcap.admin;
            let (color, status) = if !admin {
                (WARN, "нужны права администратора")
            } else if self.pcap.ok() {
                (GOOD, "pwcap работает")
            } else {
                (BAD, "адаптеры недоступны")
            };
            ui.horizontal(|ui| {
                ui.label(RichText::new("●").color(color));
                ui.label(RichText::new(status).color(color));
                ui.label(
                    RichText::new(format!(
                        "адаптеров: {}",
                        devices.as_ref().map(|d| d.len()).unwrap_or(0)
                    ))
                    .small()
                    .color(MUTED),
                );
            });
            ui.add_space(8.0);
            if ui.button("проверить заново").clicked() {
                self.pcap = actions::pcap_status();
                self.say("проверка окружения обновлена");
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Свой pwcap: raw-сокет SIO_RCVALL на ВСЕХ локальных IPv4 (LAN + TUN прокси) \
                     + свой pcap/pcapng. Слушаем оба направления. Запуск ОТ ИМЕНИ АДМИНИСТРАТОРА.",
                )
                .small()
                .color(MUTED),
            );
        });

        // ── Правило первого запуска ─────────────────────────────────────
        egui::Frame::new()
            .fill(tint(WARN, 22))
            .corner_radius(R_CTRL + 1.0)
            .inner_margin(PAD)
            .stroke(Stroke::new(1.0, tint(WARN, 120)))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("⚠").size(FS_WARN).color(WARN));
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Главное правило: первая запись — до входа в игру")
                                .strong()
                                .color(WARN),
                        );
                        ui.label(
                            RichText::new("Запустите запись на экране входа, ДО нажатия «Войти в игру». После удачной расшифровки ключ сохраняется в keys.txt: новые записи того же сеанса расшифровываются без рукопожатия. Если вы вышли и вошли заново — нужна новая запись с рукопожатием.")
                                .small()
                                .color(mix(TEXT, WARN, 0.35)),
                        );
                    });
                });
            });
    }

    /// Универсальная страница разборов.
    ///
    /// Раньше для каждого вида разбора была своя вкладка: «Таблицы»,
    /// «История гильдии», «Разбор боя», «Чат», «Разбор записи», «Все
    /// разборы». Пользователю приходилось помнить, где что лежит, и
    /// переключаться между вкладками, теряя выбранную запись.
    ///
    /// Теперь выбираешь запись — и открываешь любой её разбор. Сама
    /// запись выбирается в списке слева, вид разбора — кнопками сверху.
    fn analysis_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "▧",
            "Разборы",
            "Фильтры и таблица записей: видно только то, что реально расшифровано, \
             а по каждой записи — вся статистика в таблицах на одной странице.",
        );

        // ── Список записей ──────────────────────────────────────────────
        // В просмотре файлов список записей сжимается до одного поля:
        // высота нужна содержимому, а не списку.
        if self.analysis_view == AnalysisView::Files {
            let mut select = None;
            Self::card(ui, "Запись", |ui| {
                ui.label(
                    RichText::new(
                        "Выберите запись, чтобы посмотреть её файлы и результаты разбора.",
                    )
                    .small()
                    .color(MUTED),
                );
                ui.horizontal_wrapped(|ui| {
                    let current = self
                        .session_sel
                        .and_then(|i| self.sessions.get(i))
                        .map(|s| format!("{} · {}", s.title(), s.contents.state()))
                        .unwrap_or_else(|| "выберите запись".to_string());
                    egui::ComboBox::from_id_salt("files_session")
                        .width(360.0)
                        .selected_text(current)
                        .show_ui(ui, |ui| {
                            for (i, s) in self.sessions.iter().enumerate() {
                                if self.session_only_decoded && !s.contents.is_decoded() {
                                    continue;
                                }
                                let text = format!("{} · {}", s.title(), s.contents.state());
                                if ui
                                    .selectable_label(self.session_sel == Some(i), text)
                                    .clicked()
                                {
                                    select = Some(i);
                                }
                            }
                        });
                    ui.checkbox(&mut self.session_only_decoded, "только расшифрованные");
                    if ui.button("обновить").clicked() {
                        self.reload_sessions();
                        self.say("список записей обновлён");
                    }
                    if ui.button("папка записей").clicked() {
                        match actions::open_folder(&workspace::ensure_dir(&workspace::recordings()))
                        {
                            Ok(()) => self.say("открыта папка с записями"),
                            Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                        }
                    }
                });
                if let Some(session) = self.session_sel.and_then(|i| self.sessions.get(i)) {
                    ui.add_space(4.0);
                    ui.add(
                        egui::Label::new(
                            RichText::new(format!("Папка записи: {}", session.dir.display()))
                                .small()
                                .color(MUTED),
                        )
                        .wrap(),
                    )
                    .on_hover_text(session.dir.display().to_string());
                }
            });
            if let Some(i) = select {
                self.select_session(i);
            }
        }

        // ── Раскладка BC: записи слева, разбор справа ────────────────────
        // Файлы открываются с Сводки и занимают всю высоту, поэтому для них
        // остаётся вертикальный поток.
        if self.analysis_view == AnalysisView::Files {
            self.analysis_tabs_and_content(ui);
            return;
        }
        ui.horizontal(|ui| {
            let (icon, hint) = if self.analysis_list_collapsed {
                ("☰", "Развернуть список записей")
            } else {
                ("«", "Свернуть список записей")
            };
            if ui.small_button(icon).on_hover_text(hint).clicked() {
                self.analysis_list_collapsed = !self.analysis_list_collapsed;
            }
            if let Some(s) = self.session_sel.and_then(|i| self.sessions.get(i)) {
                ui.label(RichText::new(s.title()).small().color(MUTED));
            }
        });
        ui.add_space(4.0);
        self.analysis_tabs_and_content(ui);
    }

    /// Полоса вкладок и содержимое выбранного разбора.
    ///
    /// Вынесено из `analysis_ui`, чтобы один и тот же разбор работал и в
    /// двухколоночной раскладке, и в полноширинном просмотре файлов.
    fn analysis_tabs_and_content(&mut self, ui: &mut egui::Ui) {
        let selected = self.session_sel.and_then(|i| self.sessions.get(i)).cloned();
        let Some(session) = selected else {
            Self::card(ui, "Что дальше", |ui| {
                ui.label("Выберите запись в списке — откроется её сводка «Всё».");
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "По умолчанию показаны только расшифрованные записи. Снимите фильтр \
                         «только расшифрованные», чтобы увидеть и исходные записи трафика: \
                         их можно расшифровать позже, когда появится ключ.",
                    )
                    .small()
                    .color(MUTED),
                );
            });
            self.log_ui(ui);
            return;
        };

        // Полоса вкладок: вид разбора выбирается здесь. Отдельной полосой
        // (а не внутри карточки) — как в макете: сразу видно, какой разбор
        // открыт, и переключение не спорит с содержимым.
        Self::tab_bar(
            ui,
            &[
                AnalysisView::All,
                AnalysisView::Summary,
                // Файлы убраны из полосы вкладок: они открываются кнопкой
                // «Все файлы» на Сводке и остаются отдельной панелью.
                AnalysisView::Tables,
                AnalysisView::Damage,
                AnalysisView::Chat,
                AnalysisView::Events,
                AnalysisView::Arena,
                AnalysisView::Coverage,
                AnalysisView::Anomalies,
                AnalysisView::Compare,
                AnalysisView::Search,
                AnalysisView::Reports,
                AnalysisView::History,
            ],
            &mut self.analysis_view,
        );
        ui.add_space(GAP);
        // Какая запись открыта — подпись под вкладками.
        ui.label(
            RichText::new(format!(
                "Запись: {}   ·   папка: {}",
                session.title(),
                session.dir.display()
            ))
            .small()
            .color(MUTED),
        );
        ui.add_space(4.0);

        // ── Содержимое выбранного разбора ───────────────────────────────
        match self.analysis_view {
            AnalysisView::All => self.analysis_all(ui, &session),
            AnalysisView::Summary => self.analysis_summary(ui, &session),
            AnalysisView::Files => self.analysis_files(ui, &session),
            AnalysisView::Tables => self.analysis_tables(ui, &session),
            AnalysisView::Damage => self.analysis_damage(ui, &session),
            AnalysisView::Chat => self.analysis_chat(ui, &session),
            AnalysisView::Reports => self.analysis_reports(ui, &session),
            AnalysisView::Coverage => self.analysis_coverage(ui, &session),
            AnalysisView::History => self.history_ui(ui),
            AnalysisView::Events => self.analysis_events(ui, &session),
            AnalysisView::Arena => self.analysis_arena(ui, &session),
            AnalysisView::Anomalies => self.analysis_anomalies(ui, &session),
            AnalysisView::Compare => self.analysis_compare(ui),
            AnalysisView::Search => self.analysis_search(ui),
        }
        // В просмотре файлов вся высота отдана содержимому, а последняя
        // строка журнала и так видна в нижней полосе.
        if self.analysis_view != AnalysisView::Files {
            self.log_ui(ui);
        }
    }

    /// Действия над записями: обновление, миграция, пересборка базы,
    /// пакетный разбор и экспорт таблиц.
    fn session_actions_ui(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "Действия", |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("обновить список").clicked() {
                    self.reload_sessions();
                    self.say("список записей обновлён");
                }
                if ui.button("привести к единой структуре").clicked() {
                    let m = sessions::migrate_all();
                    self.say(format!("миграция: {}", m.summary()));
                    for n in &m.notes {
                        self.say(format!("миграция: {}", n));
                    }
                    self.reload_sessions();
                }
                if ui
                    .button("пересобрать базу")
                    .on_hover_text(
                        "Заново собрать сводные данные из всех сохранённых записей и снимков. \
                         Записи и каталоги не удаляются.",
                    )
                    .clicked()
                {
                    match db::rebuild_from_recordings() {
                        Ok((m, n)) => {
                            self.say(format!("база собрана из {} записей: {}", n, m.summary()));
                            self.database = db::Database::load();
                        }
                        Err(e) => self.say(format!("не удалось собрать базу: {}", e)),
                    }
                }
                if ui.button("открыть папку записей").clicked() {
                    match actions::open_folder(&workspace::ensure_dir(&workspace::recordings())) {
                        Ok(()) => self.say("открыта папка с записями"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                // Пакетный разбор: прогнать все записи сразу.
                let b = egui::Button::new(RichText::new("▶  Разобрать все записи").strong())
                    .fill(mix(TILE, ACCENT, 0.16))
                    .stroke(Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(R_CTRL);
                if ui
                    .add(b)
                    .on_hover_text("Прогнать расшифровку, таблицы и отчёты по всем записям папки")
                    .clicked()
                {
                    self.start_batch();
                }
                // Экспорт всех таблиц записи в один файл.
                if ui
                    .button("выгрузить все таблицы в один файл")
                    .on_hover_text("Собрать все таблицы записи в один CSV (Excel откроет)")
                    .clicked()
                {
                    if let Some(i) = self.session_sel {
                        let dir = self.sessions[i].dir.clone();
                        match export::export_all_tables(&dir) {
                            Ok(path) => {
                                self.say(format!("выгружено в один файл: {}", path.display()))
                            }
                            Err(e) => self.say(format!("не удалось выгрузить: {}", e)),
                        }
                    } else {
                        self.say("сначала выберите запись");
                    }
                }
            });
        });
    }

    /// Фильтры списка записей: поиск, период, «только расшифрованные», страница.
    fn session_filters_ui(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "Фильтры", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Поиск").small().color(MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.session_filter)
                        .hint_text("дата, время или путь")
                        .desired_width(180.0),
                );
                ui.add_space(4.0);
                ui.label(RichText::new("с").small().color(MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.session_from)
                        .hint_text("2026-12-01")
                        .desired_width(88.0),
                );
                ui.label(RichText::new("по").small().color(MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.session_to)
                        .hint_text("2026-12-31")
                        .desired_width(88.0),
                );
                ui.add_space(4.0);
                ui.checkbox(&mut self.session_only_decoded, "только расшифрованные")
                    .on_hover_text(
                        "Показывать только записи, где реально есть расшифрованные потоки",
                    );
                ui.add_space(4.0);
                ui.label(RichText::new("на странице").small().color(MUTED));
                egui::ComboBox::from_id_salt("session_page_size")
                    .selected_text(if self.session_page_size == 0 {
                        "все".to_string()
                    } else {
                        self.session_page_size.to_string()
                    })
                    .show_ui(ui, |ui| {
                        for size in [10usize, 20, 50, 0] {
                            let label = if size == 0 {
                                "все".to_string()
                            } else {
                                size.to_string()
                            };
                            if ui
                                .selectable_label(self.session_page_size == size, label)
                                .clicked()
                            {
                                self.session_page_size = size;
                                self.session_page = 0;
                            }
                        }
                    });
                if ui.button("сбросить").clicked() {
                    self.session_filter.clear();
                    self.session_from.clear();
                    self.session_to.clear();
                    self.session_only_decoded = true;
                    self.session_page = 0;
                }
                if ui.button("обновить").clicked() {
                    self.reload_sessions();
                    self.say("список записей обновлён");
                }
                if ui.button("папка записей").clicked() {
                    match actions::open_folder(&workspace::ensure_dir(&workspace::recordings())) {
                        Ok(()) => self.say("открыта папка с записями"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new(if self.session_only_decoded {
                    "Показано только то, что реально расшифровано: записи без расшифрованных \
                     потоков скрыты, а в таблице — лишь разобранные данные."
                } else {
                    "Показаны все записи. У нерасшифрованных числовые колонки пустые — \
                     разбирать пока нечего."
                })
                .small()
                .color(MUTED),
            );
        });
    }

    /// Таблица записей: одна строка на запись, с числами только по расшифрованному.
    /// Выбор записи: компактный список (вариант B) или полная таблица (вариант C).
    ///
    /// Компактный список — это обычный вертикальный список кликабельных строк:
    /// название записи, состояние и размер. Для разбора одной сессии он удобнее
    /// широкой таблицы, а таблица остаётся одним переключателем.
    fn session_picker_ui(&mut self, ui: &mut egui::Ui) {
        let mut table = self.analysis_list_table;
        ui.horizontal(|ui| {
            ui.label(RichText::new("Записи").strong().color(HEADING));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.selectable_label(table, "▤ таблица").clicked() {
                    table = true;
                }
                if ui.selectable_label(!table, "☰ список").clicked() {
                    table = false;
                }
            });
        });
        ui.add_space(4.0);
        self.analysis_list_table = table;
        if table {
            self.session_filters_ui(ui);
            self.session_table_ui(ui);
            return;
        }

        let query = self.session_filter.trim().to_lowercase();
        let from = self.session_from.trim().to_string();
        let to = self.session_to.trim().to_string();
        let visible: Vec<usize> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                if self.session_only_decoded && !s.contents.is_decoded() {
                    return false;
                }
                let day = s.name.get(..10).unwrap_or("");
                if !from.is_empty() && day < from.as_str() {
                    return false;
                }
                if !to.is_empty() && day > to.as_str() {
                    return false;
                }
                query.is_empty()
                    || format!("{} {}", s.title(), s.dir.display())
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|(i, _)| i)
            .collect();

        let mut pick = None;
        Self::card(ui, &format!("Записи · {}", visible.len()), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.session_filter)
                        .hint_text("дата, время или путь")
                        .desired_width(170.0),
                );
                ui.checkbox(&mut self.session_only_decoded, "только расшифрованные");
                if ui.small_button("обновить").clicked() {
                    self.reload_sessions();
                    self.say("список записей обновлён");
                }
            });
            ui.add_space(4.0);
            if visible.is_empty() {
                Self::empty_state(
                    ui,
                    "◉",
                    "Записей нет",
                    if self.session_only_decoded {
                        "Снимите фильтр «только расшифрованные» или обновите список."
                    } else {
                        "Сделайте запись на вкладке «Захват» или разберите .pcap на «Расшифровке»."
                    },
                );
                return;
            }
            egui::ScrollArea::vertical()
                .id_salt("sessions_compact")
                .max_height(300.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for i in visible {
                        let selected = self.session_sel == Some(i);
                        let s = &self.sessions[i];
                        let text = format!(
                            "{}\n{} · {}",
                            s.title(),
                            s.contents.state(),
                            fmt::bytes(s.size)
                        );
                        let button = egui::Button::new(
                            RichText::new(text).small().color(if selected {
                                HEADING
                            } else {
                                TEXT
                            }),
                        )
                        .fill(if selected {
                            mix(TILE, ACCENT, 0.22)
                        } else {
                            CARD
                        })
                        .stroke(Stroke::new(
                            1.0,
                            if selected { ACCENT } else { CARD_BORDER },
                        ))
                        .corner_radius(R_CTRL);
                        if ui
                            .add_sized([ui.available_width(), 38.0], button)
                            .clicked()
                        {
                            pick = Some(i);
                        }
                    }
                });
        });
        if let Some(i) = pick {
            self.select_session(i);
        }
    }

    fn session_table_ui(&mut self, ui: &mut egui::Ui) {
        // Какие записи проходят фильтр.
        let query = self.session_filter.trim().to_lowercase();
        let from = self.session_from.trim().to_string();
        let to = self.session_to.trim().to_string();
        let visible: Vec<usize> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                if self.session_only_decoded && !s.contents.is_decoded() {
                    return false;
                }
                let day = s.name.get(..10).unwrap_or("");
                if !from.is_empty() && day < from.as_str() {
                    return false;
                }
                if !to.is_empty() && day > to.as_str() {
                    return false;
                }
                query.is_empty()
                    || format!("{} {}", s.title(), s.dir.display())
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|(i, _)| i)
            .collect();
        // Страницы.
        let size = self.session_page_size;
        let pages = if size == 0 || visible.is_empty() {
            1
        } else {
            visible.len().div_ceil(size)
        };
        if self.session_page >= pages {
            self.session_page = pages - 1;
        }
        let page = self.session_page;
        let slice: Vec<usize> = if size == 0 {
            visible.clone()
        } else {
            visible
                .iter()
                .copied()
                .skip(page * size)
                .take(size)
                .collect()
        };

        Self::card(ui, "Записи", |ui| {
            ui.horizontal_wrapped(|ui| {
                let first = if slice.is_empty() { 0 } else { page * size + 1 };
                let last = if size == 0 { visible.len() } else { (page * size + slice.len()).min(visible.len()) };
                ui.label(
                    RichText::new(if visible.is_empty() {
                        "найдено 0".to_string()
                    } else {
                        format!("найдено {} · показано {}–{}", visible.len(), first, last)
                    })
                    .small()
                    .color(MUTED),
                );
                if pages > 1 {
                    if ui
                        .add_enabled(page > 0, egui::Button::new("‹"))
                        .on_hover_text("предыдущая страница")
                        .clicked()
                    {
                        self.session_page = page - 1;
                    }
                    ui.label(
                        RichText::new(format!("{} / {}", page + 1, pages))
                            .small()
                            .color(TEXT),
                    );
                    if ui
                        .add_enabled(page + 1 < pages, egui::Button::new("›"))
                        .on_hover_text("следующая страница")
                        .clicked()
                    {
                        self.session_page = page + 1;
                    }
                }
            });
            ui.add_space(6.0);
            if slice.is_empty() {
                Self::empty_state(
                    ui,
                    "◉",
                    "Записей нет",
                    if self.session_only_decoded {
                        "Среди расшифрованных записей ничего не найдено. Снимите фильтр \
                         «только расшифрованные» или обновите список."
                    } else {
                        "Сделайте запись на вкладке «Захват» или разберите готовый .pcap \
                         на вкладке «Расшифровка»."
                    },
                );
                return;
            }
            let header: Vec<String> = [
                "Дата и время",
                "Состояние",
                "Размер",
                "Поток",
                "Пакеты",
                "Покрытие",
                "Таблиц",
                "Чат",
                "Бой",
                "Отчёты",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            let rows: Vec<Vec<String>> = slice
                .iter()
                .map(|&i| {
                    let s = &self.sessions[i];
                    let st = self.session_stats.get(i).cloned().unwrap_or_default();
                    let decoded = s.contents.is_decoded();
                    let num = |v: u64| {
                        if decoded && v > 0 {
                            v.to_string()
                        } else {
                            "—".to_string()
                        }
                    };
                    vec![
                        s.title(),
                        s.contents.state().to_string(),
                        fmt::bytes(s.size),
                        if decoded {
                            fmt::bytes(st.stream_bytes())
                        } else {
                            "—".to_string()
                        },
                        num(st.packets),
                        st.coverage_percent
                            .map(|p| format!("{:.1}%", p))
                            .unwrap_or_else(|| "—".to_string()),
                        num(st.tables as u64),
                        num(st.chat_lines as u64),
                        num(st.damage_hits),
                        num(st.reports as u64),
                    ]
                })
                .collect();
            self.records_grid.set_rows(header.clone(), rows.clone());
            self.records_grid.selected = slice
                .iter()
                .position(|&i| Some(i) == self.session_sel);
            Self::show_grid(ui, &mut self.records_grid, "records_grid");
            // Щелчок по строке открывает запись: таблица и разборы ниже.
            if let Some(pos) = self.records_grid.selected {
                if let Some(&idx) = slice.get(pos) {
                    if Some(idx) != self.session_sel {
                        self.select_session(idx);
                    }
                }
            }
            ui.add_space(4.0);
            self.export_row(
                ui,
                &workspace::reports_dir(),
                "записи",
                "Список записей PWtool",
                "Записи, видимые в таблице: состояние, размер, поток, покрытие и найденные данные.",
                &header,
                &rows,
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Щелчок по строке открывает запись · щелчок по заголовку сортирует · \
                     границы колонок можно перетаскивать.",
                )
                .small()
                .color(FAINT),
            );
        });
    }

    /// Кнопки выгрузки таблицы: PDF с описанием, Excel (XLSX) и CSV.
    ///
    /// Файлы ложатся в `dir` с меткой времени и не затирают прошлые.
    fn export_row(
        &mut self,
        ui: &mut egui::Ui,
        dir: &Path,
        label: &str,
        title: &str,
        description: &str,
        header: &[String],
        rows: &[Vec<String>],
    ) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("выгрузить").size(FS_TINY).color(FAINT));
            if ui
                .small_button("PDF")
                .on_hover_text("Разбор с текстовым описанием и таблицей")
                .clicked()
            {
                match export::export_table_pdf(dir, label, title, description, header, rows) {
                    Ok(p) => self.say(format!("PDF: {}", p.display())),
                    Err(e) => self.say(format!("PDF: {}", e)),
                }
            }
            if ui
                .small_button("Excel")
                .on_hover_text("XLSX для Excel и Google Таблиц")
                .clicked()
            {
                match export::export_table_xlsx(dir, label, header, rows) {
                    Ok(p) => self.say(format!("Excel: {}", p.display())),
                    Err(e) => self.say(format!("Excel: {}", e)),
                }
            }
            if ui
                .small_button("CSV")
                .on_hover_text("CSV для Google Таблиц и Excel")
                .clicked()
            {
                match export::export_table_csv(dir, label, header, rows) {
                    Ok(p) => self.say(format!("CSV: {}", p.display())),
                    Err(e) => self.say(format!("CSV: {}", e)),
                }
            }
        });
    }

    /// Сводный PDF по записи: статистика и всё, что реально расшифровано.
    fn export_record_pdf(&mut self, session: &sessions::Session) {
        let index = self.session_sel.unwrap_or(usize::MAX);
        let st = self.session_stats.get(index).cloned().unwrap_or_default();
        let detail = self.session_detail.clone();
        let mut lines = vec![
            format!("Запись: {} ({})", session.title(), session.contents.state()),
            format!("Папка: {}", session.dir.display()),
            format!("Размер папки: {}", fmt::bytes(session.size)),
            format!(
                "Поток: {} (s2c {}, c2s {})",
                fmt::bytes(st.stream_bytes()),
                fmt::bytes(st.s2c),
                fmt::bytes(st.c2s)
            ),
            format!(
                "Пакетов: {} · соединений: {}",
                st.packets, st.connections
            ),
        ];
        if let Some(p) = st.coverage_percent {
            lines.push(format!("Покрытие: {:.1}%", p));
        }
        if !detail.tables.is_empty() {
            let names: Vec<String> = detail
                .tables
                .iter()
                .map(|(n, r, c, _)| format!("{} ({} строк, {} колонок)", n, r, c))
                .collect();
            lines.push(format!("Таблицы: {}", names.join("; ")));
        }
        if st.chat_lines > 0 {
            lines.push(format!("Чат: {} реплик", st.chat_lines));
        }
        if st.damage_hits > 0 {
            lines.push(format!("Бой: {} ударов", st.damage_hits));
        }
        if !detail.reports.is_empty() {
            let names: Vec<String> = detail.reports.iter().map(|(n, _)| n.clone()).collect();
            lines.push(format!("Отчёты: {}", names.join("; ")));
        }
        match export::export_text_pdf(
            &session.reports_dir(),
            "сводка_по_записи",
            &format!("Сводка по записи {}", session.title()),
            "Краткий разбор записи PWtool: только расшифрованные данные.",
            &lines,
        ) {
            Ok(p) => self.say(format!("PDF: {}", p.display())),
            Err(e) => self.say(format!("PDF: {}", e)),
        }
    }

    /// Вся статистика записи на одной странице: только расшифрованные части.
    fn analysis_all(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        let index = self.session_sel.unwrap_or(usize::MAX);
        let st = self.session_stats.get(index).cloned().unwrap_or_default();
        let detail = self.session_detail.clone();
        let mut jump: Option<AnalysisView> = None;

        Self::card(ui, "Статистика записи", |ui| {
            let mut tiles: Vec<(String, &str, Color32)> = Vec::new();
            tiles.push((fmt::bytes(st.stream_bytes()), "поток", WARN));
            if st.packets > 0 {
                tiles.push((st.packets.to_string(), "пакетов", ACCENT));
            }
            if let Some(p) = st.coverage_percent {
                tiles.push((format!("{:.1}%", p), "покрытие", theme::level_color(p / 100.0)));
            }
            if st.connections > 0 {
                tiles.push((st.connections.to_string(), "соединений", MUTED));
            }
            if st.tables > 0 {
                tiles.push((st.tables.to_string(), "таблиц", GOOD));
            }
            if st.chat_lines > 0 {
                tiles.push((st.chat_lines.to_string(), "реплик чата", C_SKY));
            }
            if st.damage_hits > 0 {
                tiles.push((st.damage_hits.to_string(), "ударов", C_ORANGE));
            }
            if st.reports > 0 {
                tiles.push((st.reports.to_string(), "отчётов", ACCENT_2));
            }
            let refs: Vec<(&str, &str, Color32)> = tiles
                .iter()
                .map(|(value, caption, color)| (value.as_str(), *caption, *color))
                .collect();
            Self::tiles_row(ui, &refs);
            ui.add_space(6.0);
            ui.label(
                RichText::new(format!(
                    "{} · {} · папка {}",
                    session.title(),
                    session.contents.state(),
                    fmt::bytes(session.size)
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if !detail.tables.is_empty() && ui.button("▦  Таблицы").clicked() {
                    jump = Some(AnalysisView::Tables);
                }
                if st.chat_lines > 0 && ui.button("☷  Чат").clicked() {
                    jump = Some(AnalysisView::Chat);
                }
                if !detail.damage.is_empty() && ui.button("⚔  Бой").clicked() {
                    jump = Some(AnalysisView::Damage);
                }
                if self.coverage.is_some() && ui.button("◐  Покрытие").clicked() {
                    jump = Some(AnalysisView::Coverage);
                }
                if !detail.reports.is_empty() && ui.button("▧  Отчёты").clicked() {
                    jump = Some(AnalysisView::Reports);
                }
                if ui.button("▤  Все файлы").clicked() {
                    jump = Some(AnalysisView::Files);
                }
            });
            ui.add_space(6.0);
            if ui
                .button("⤓  PDF по записи")
                .on_hover_text("Сводка с текстовым описанием и всеми расшифрованными данными")
                .clicked()
            {
                self.export_record_pdf(session);
            }
        });

        if let Some(c) = self.coverage.clone() {
            Self::card(ui, "Покрытие потока", |ui| {
                let rows = vec![
                    vec![
                        "известный тип".to_string(),
                        c.known.to_string(),
                        format!("{:.1}%", c.known_percent()),
                        c.known_packets.to_string(),
                    ],
                    vec![
                        "неизвестный тип".to_string(),
                        c.unknown.to_string(),
                        format!("{:.1}%", c.unknown_percent()),
                        c.unknown_packets.to_string(),
                    ],
                    vec![
                        "потеряно".to_string(),
                        c.lost.to_string(),
                        format!("{:.1}%", c.lost_percent()),
                        c.lost_spots.to_string(),
                    ],
                    vec![
                        "всего".to_string(),
                        c.total.to_string(),
                        "100%".to_string(),
                        c.packets.to_string(),
                    ],
                ];
                Self::mini_table(
                    ui,
                    "all_coverage",
                    &["показатель", "байты", "процент", "пакетов"],
                    &rows,
                );
                ui.add_space(6.0);
                // Доли видны сразу: сколько разобрано, сколько потеряно.
                let parts = vec![
                    ("известные".to_string(), c.known as f64, GOOD),
                    ("неизвестные".to_string(), c.unknown as f64, INFO),
                    ("потеряно".to_string(), c.lost as f64, BAD),
                ];
                ui.horizontal_wrapped(|ui| {
                    Self::donut_chart(
                        ui,
                        &parts,
                        &format!("{:.0}%", c.parsed_percent()),
                    );
                    ui.vertical(|ui| {
                        for (name, value, color) in &parts {
                            ui.horizontal(|ui| {
                                let (dot, _) = ui.allocate_exact_size(
                                    Vec2::splat(8.0),
                                    egui::Sense::hover(),
                                );
                                ui.painter().circle_filled(dot.center(), 4.0, *color);
                                ui.label(
                                    RichText::new(format!(
                                        "{} · {}",
                                        name,
                                        fmt::bytes(*value as u64)
                                    ))
                                    .small()
                                    .color(TEXT),
                                );
                            });
                        }
                    });
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "Разобрано {:.1}% байт · разных типов пакетов: {}",
                        c.parsed_percent(),
                        c.types
                    ))
                    .small()
                    .color(MUTED),
                );
                ui.add_space(4.0);
                let coverage_header = vec![
                    "показатель".to_string(),
                    "байты".to_string(),
                    "процент".to_string(),
                    "пакетов".to_string(),
                ];
                self.export_row(
                    ui,
                    &session.reports_dir(),
                    "покрытие",
                    "Покрытие расшифровки",
                    &format!(
                        "Что разобрано в потоках записи {}: известные и неизвестные типы пакетов, потери при разборе.",
                        session.title()
                    ),
                    &coverage_header,
                    &rows,
                );
                if ui
                    .small_button("PDF с графиком")
                    .on_hover_text("Разбор покрытия с полосами по категориям")
                    .clicked()
                {
                    let chart: Vec<(String, u64)> = parts
                        .iter()
                        .map(|(name, value, _)| (name.clone(), *value as u64))
                        .collect();
                    match export::export_table_pdf_chart(
                        &session.reports_dir(),
                        "покрытие_график",
                        "Покрытие расшифровки",
                        &format!("Что разобрано в потоках записи {}.", session.title()),
                        Some(("Байты по категориям", &chart)),
                        &coverage_header,
                        &rows,
                    ) {
                        Ok(p) => self.say(format!("PDF: {}", p.display())),
                        Err(e) => self.say(format!("PDF: {}", e)),
                    }
                }
            });
        }

        if !detail.tables.is_empty() {
            Self::card(ui, "Таблицы", |ui| {
                let rows: Vec<Vec<String>> = detail
                    .tables
                    .iter()
                    .map(|(name, rows, cols, size)| {
                        vec![
                            name.clone(),
                            rows.to_string(),
                            cols.to_string(),
                            fmt::bytes(*size),
                        ]
                    })
                    .collect();
                Self::mini_table(
                    ui,
                    "all_tables",
                    &["файл", "строк", "колонок", "размер"],
                    &rows,
                );
                ui.add_space(6.0);
                let chart: Vec<(String, u64)> = detail
                    .tables
                    .iter()
                    .map(|(name, rows, _, _)| (name.clone(), *rows as u64))
                    .collect();
                Self::bar_chart(ui, "Строк в таблицах", &chart, ACCENT);
                ui.add_space(6.0);
                self.export_row(
                    ui,
                    &session.reports_dir(),
                    "таблицы",
                    "Таблицы записи",
                    &format!(
                        "Собранные таблицы записи {}: строки, колонки и размер каждого файла.",
                        session.title()
                    ),
                    &[
                        "файл".to_string(),
                        "строк".to_string(),
                        "колонок".to_string(),
                        "размер".to_string(),
                    ],
                    &rows,
                );
            });
        }

        if st.chat_lines > 0 {
            Self::card(ui, "Чат", |ui| {
                let pick = |row: &Vec<String>, name: &str| {
                    detail
                        .chat_header
                        .iter()
                        .position(|h| h == name)
                        .and_then(|k| row.get(k))
                        .cloned()
                        .unwrap_or_default()
                };
                let rows: Vec<Vec<String>> = detail
                    .chat_rows
                    .iter()
                    .take(8)
                    .map(|row| {
                        let mut text = pick(row, "текст");
                        if text.chars().count() > 90 {
                            text = text.chars().take(90).collect::<String>() + "…";
                        }
                        vec![pick(row, "время"), pick(row, "автор"), text]
                    })
                    .collect();
                Self::mini_table(ui, "all_chat", &["время", "автор", "текст"], &rows);
                ui.add_space(4.0);
                ui.label(
                    RichText::new(format!(
                        "всего реплик: {} · показаны первые {}",
                        st.chat_lines,
                        rows.len()
                    ))
                    .small()
                    .color(MUTED),
                );
                ui.add_space(6.0);
                Self::histogram(
                    ui,
                    "Активность чата по времени",
                    &detail.chat_buckets,
                    detail.chat_span,
                    C_SKY,
                );
                ui.add_space(4.0);
                self.export_row(
                    ui,
                    &session.reports_dir(),
                    "чат",
                    "Чат записи",
                    &format!("Все реплики чата из записи {}.", session.title()),
                    &detail.chat_header,
                    &detail.chat_rows,
                );
            });
        }

        if !detail.damage.is_empty() {
            Self::card(ui, "Бой", |ui| {
                let cell = |row: &Vec<String>, k: usize| row.get(k).cloned().unwrap_or_default();
                let rows: Vec<Vec<String>> = detail
                    .damage
                    .iter()
                    .take(12)
                    .map(|row| {
                        vec![
                            cell(row, 0),
                            cell(row, 1),
                            cell(row, 3),
                            cell(row, 6),
                        ]
                    })
                    .collect();
                Self::mini_table(
                    ui,
                    "all_damage",
                    &["навык", "название", "ударов", "урон"],
                    &rows,
                );
                ui.add_space(6.0);
                Self::bar_chart(ui, "Урон по навыкам", &detail.damage_top, C_ORANGE);
                ui.add_space(6.0);
                self.export_row(
                    ui,
                    &session.reports_dir(),
                    "бой",
                    "Разбор боя",
                    &format!("Урон по навыкам из записи {}.", session.title()),
                    &detail.damage_header,
                    &detail.damage,
                );
            });
        }

        if !detail.reports.is_empty() {
            Self::card(ui, "Отчёты", |ui| {
                let rows: Vec<Vec<String>> = detail
                    .reports
                    .iter()
                    .map(|(name, size)| vec![name.clone(), fmt::bytes(*size)])
                    .collect();
                Self::mini_table(ui, "all_reports", &["файл", "размер"], &rows);
                ui.add_space(4.0);
                self.export_row(
                    ui,
                    &session.reports_dir(),
                    "отчёты",
                    "Отчёты записи",
                    &format!("Файлы разборов, сохранённые в записи {}.", session.title()),
                    &["файл".to_string(), "размер".to_string()],
                    &rows,
                );
            });
        }

        if let Some(view) = jump {
            self.analysis_view = view;
        }
    }

    /// Небольшая таблица внутри карточки: заголовок и строки.
    fn mini_table(ui: &mut egui::Ui, id: &str, header: &[&str], rows: &[Vec<String>]) {
        egui::Grid::new(id)
            .striped(true)
            .num_columns(header.len())
            .spacing([14.0, 4.0])
            .show(ui, |ui| {
                for h in header {
                    ui.label(RichText::new(*h).small().strong().color(MUTED));
                }
                ui.end_row();
                for row in rows {
                    for (k, cell) in row.iter().enumerate() {
                        let text = RichText::new(cell).small();
                        ui.label(if k == 0 { text.color(ACCENT) } else { text });
                    }
                    ui.end_row();
                }
            });
    }

    /// Сводка по выбранной записи: что получилось и что осталось.
    fn analysis_summary(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        let c = session.contents.clone();
        Self::card(ui, "Сводка по записи", |ui| {
            let refs: Vec<(&str, &str, Color32)> = vec![
                (
                    if c.pcap { "есть" } else { "нет" },
                    "исходная запись",
                    if c.pcap { GOOD } else { MUTED },
                ),
                (
                    if c.streams { "есть" } else { "нет" },
                    "расшифрованные потоки",
                    if c.streams { GOOD } else { WARN },
                ),
                (
                    if c.tables { "есть" } else { "нет" },
                    "таблицы",
                    if c.tables { GOOD } else { MUTED },
                ),
                (
                    if c.reports { "есть" } else { "нет" },
                    "отчёты",
                    if c.reports { GOOD } else { MUTED },
                ),
            ];
            Self::tiles_row(ui, &refs);
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "Состояние: {}. Размер папки: {}.",
                    c.state(),
                    fmt::bytes(session.size)
                ))
                .small(),
            );
            if !c.is_decoded() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new(
                        "Расшифровки нет: ключ сеанса не найден. Исходный трафик сохранён \
                         целиком — его можно расшифровать позже, когда появится ключ \
                         (например, после записи с рукопожатием).",
                    )
                    .small()
                    .color(WARN),
                );
            }
            // Итог последнего разбора этой же записи — если он был.
            if let Some(sm) = self.session_summary.clone() {
                if sm.dir == session.dir {
                    ui.add_space(8.0);
                    let n_gnet = sm.gnet_packets.to_string();
                    let n_conn = sm.connections.to_string();
                    let b_s2c = fmt::bytes(sm.s2c_bytes as u64);
                    let b_c2s = fmt::bytes(sm.c2s_bytes as u64);
                    let refs: Vec<(&str, &str, Color32)> = vec![
                        (n_gnet.as_str(), "пакетов GNET", ACCENT),
                        (n_conn.as_str(), "соединений", GOOD),
                        (b_s2c.as_str(), "s2c", WARN),
                        (b_c2s.as_str(), "c2s", MUTED),
                    ];
                    Self::tiles_row(ui, &refs);
                    ui.add_space(6.0);
                    // Таблицы этой записи — они уже разложены в `таблицы\`.
                    if !sm.table_files.is_empty() {
                        ui.label(
                            RichText::new(format!(
                                "таблиц: {} · исходная запись: {}",
                                sm.table_files.len(),
                                sm.pcap.file_name().unwrap_or_default().to_string_lossy()
                            ))
                            .small()
                            .color(MUTED),
                        );
                    }
                    // Урон из разбора боя этой же записи.
                    let hits = sm.damage.hits.len();
                    if hits > 0 {
                        let dmg = sm.damage.clone();
                        let out_avg = if dmg.outgoing_hits() > 0 {
                            dmg.outgoing_total / dmg.outgoing_hits() as u64
                        } else {
                            0
                        };
                        ui.label(
                            RichText::new(format!(
                                "ударов: {} · исходящий урон: {} · входящий: {} · средний удар: {}",
                                hits,
                                fmt::num(dmg.outgoing_total),
                                fmt::num(dmg.incoming_total),
                                fmt::num(out_avg)
                            ))
                            .small()
                            .color(MUTED),
                        );
                    }
                    ui.add_space(6.0);
                    if ui.button("открыть сводку записи").clicked() {
                        self.open_report_path(&sm.report);
                    }
                }
            }
            ui.add_space(8.0);
            // Тестовую запись можно исключить из общей базы: отметка лежит в
            // папке записи и учитывается при любом разборе, включая пересборку.
            let mut skip_base = db::marked_no_base(&session.dir);
            if ui
                .checkbox(&mut skip_base, "не вносить в общую базу")
                .on_hover_text(
                    "Тестовая запись (например, со своего сервера) не будет пополнять общую \
                     базу — ни при автоматическом разборе, ни при пересборке.",
                )
                .changed()
            {
                match db::set_marked_no_base(&session.dir, skip_base) {
                    Ok(()) => self.say(if skip_base {
                        "запись помечена: в общую базу не вносится".to_string()
                    } else {
                        "отметка снята: запись снова пополняет общую базу".to_string()
                    }),
                    Err(e) => self.say(format!("не удалось изменить отметку: {}", e)),
                }
            }
            ui.horizontal(|ui| {
                if ui.button("открыть папку записи").clicked() {
                    match actions::open_folder(&session.dir) {
                        Ok(()) => self.say("открыта папка записи"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                if ui.button("пересчитать покрытие").clicked() {
                    self.coverage = sessions::coverage_in(&session.dir);
                    match self.coverage.as_ref() {
                        Some(c) => {
                            let _ = sessions::save_coverage(&session.dir, c);
                            self.say(c.headline());
                        }
                        None => self.say("потоков в записи нет — покрытие не считается"),
                    }
                }
            });
        });

        // Быстрый переход к разобранным частям: сводка — точка входа, а не тупик.
        let table_count = self.session_tables.len();
        let report_count = self.session_reports.len();
        let chat_count = fs::read_to_string(session.dir.join(crate::chatextract::FILE_NAME))
            .map(|t| t.lines().count().saturating_sub(1))
            .unwrap_or(0);
        let hits = self
            .session_summary
            .as_ref()
            .filter(|s| s.dir == session.dir)
            .map(|s| s.damage.hits.len())
            .unwrap_or(0);
        let mut jump: Option<AnalysisView> = None;
        Self::card(ui, "Что найдено", |ui| {
            ui.label(
                RichText::new("Нажмите, чтобы открыть нужный разбор.")
                    .small()
                    .color(MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("▤  Все файлы").clicked() {
                    jump = Some(AnalysisView::Files);
                }
                if ui.button(format!("▦  Таблицы · {}", table_count)).clicked() {
                    jump = Some(AnalysisView::Tables);
                }
                if ui.button(format!("⚔  Бой · {} ударов", hits)).clicked() {
                    jump = Some(AnalysisView::Damage);
                }
                if ui
                    .button(format!("☷  Чат · {} реплик", chat_count))
                    .clicked()
                {
                    jump = Some(AnalysisView::Chat);
                }
                if ui.button("≡  События").clicked() {
                    jump = Some(AnalysisView::Events);
                }
                if ui.button("◐  Покрытие").clicked() {
                    jump = Some(AnalysisView::Coverage);
                }
                if ui.button(format!("▧  Отчёты · {}", report_count)).clicked() {
                    jump = Some(AnalysisView::Reports);
                }
                if ui.button("♜  История гильдии").clicked() {
                    jump = Some(AnalysisView::History);
                }
            });
        });
        if let Some(v) = jump {
            self.analysis_view = v;
        }

        // Что внутри папки — наглядный список файлов.
        Self::card(ui, "Файлы записи", |ui| {
            let mut files: Vec<(String, String, u64, PathBuf, bool)> = Vec::new();
            if let Ok(rd) = fs::read_dir(&session.dir) {
                for e in rd.flatten() {
                    let p = e.path();
                    let name = e.file_name().to_string_lossy().into_owned();
                    let is_dir = p.is_dir();
                    let (kind, size) = if is_dir {
                        let children = session_files(&p);
                        let size = children.iter().map(|child| child.2).sum();
                        (format!("папка · файлов: {}", children.len()), size)
                    } else {
                        (
                            file_kind(&p).to_string(),
                            e.metadata().map(|m| m.len()).unwrap_or(0),
                        )
                    };
                    files.push((name, kind, size, p, is_dir));
                }
            }
            files.sort_by(|a, b| a.0.cmp(&b.0));
            egui::Grid::new("session_files")
                .striped(true)
                .spacing([16.0, 3.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("файл").small().color(MUTED));
                    ui.label(RichText::new("что это").small().color(MUTED));
                    ui.label(RichText::new("размер").small().color(MUTED));
                    ui.end_row();
                    for (name, kind, size, _, _) in &files {
                        ui.label(RichText::new(name).small().color(ACCENT));
                        ui.label(RichText::new(kind).small());
                        ui.label(RichText::new(fmt::bytes(*size)).small().color(MUTED));
                        ui.end_row();
                    }
                });
            for (name, _, size, path, is_dir) in &files {
                if !*is_dir {
                    continue;
                }
                let children = session_files(path);
                ui.collapsing(
                    format!(
                        "{} · {} файлов · {}",
                        name,
                        children.len(),
                        fmt::bytes(*size)
                    ),
                    |ui| {
                        if children.is_empty() {
                            ui.label(
                                RichText::new("В этой папке пока нет файлов.")
                                    .small()
                                    .color(MUTED),
                            );
                            return;
                        }
                        egui::Grid::new(("session_folder_files", name))
                            .striped(true)
                            .spacing([12.0, 3.0])
                            .show(ui, |ui| {
                                for (relative, child_path, child_size) in children {
                                    ui.label(RichText::new(relative).small().color(ACCENT));
                                    ui.label(RichText::new(file_kind(&child_path)).small());
                                    ui.label(
                                        RichText::new(fmt::bytes(child_size)).small().color(MUTED),
                                    );
                                    ui.end_row();
                                }
                            });
                    },
                );
            }
        });

        // Общая база: что накоплено по всем записям.
        Self::card(ui, "Общая база", |ui| {
            ui.label(
                RichText::new(
                    "База накапливается от записи к записи: персонажи, гильдии и факты боя \
                     не перезаписываются, а дополняются.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            let n_char = self.database.characters.len().to_string();
            let n_guild = self.database.guilds.len().to_string();
            let n_facts = self.database.facts.len().to_string();
            let refs: Vec<(&str, &str, Color32)> = vec![
                (n_char.as_str(), "персонажей", ACCENT),
                (n_guild.as_str(), "гильдий", GOOD),
                (n_facts.as_str(), "фактов", WARN),
            ];
            Self::tiles_row(ui, &refs);
            ui.add_space(6.0);
            if !self.database.characters.is_empty() {
                let mut shown = 0;
                for c in self.database.characters.by_id.values() {
                    if shown >= 8 {
                        break;
                    }
                    shown += 1;
                    ui.label(
                        RichText::new(format!(
                            "{}  {}  {}{}",
                            c.id,
                            c.nickname,
                            c.class,
                            if c.clan.is_empty() {
                                String::new()
                            } else {
                                format!("  [{}]", c.clan)
                            }
                        ))
                        .small(),
                    );
                }
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("смотреть базу").clicked() {
                    self.tab = Tab::Base;
                }
                if ui.button("открыть базу").clicked() {
                    match actions::open_folder(&db::ensure_dir()) {
                        Ok(()) => self.say("открыта папка общей базы"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                if ui.button("обновить базу").clicked() {
                    self.database = db::Database::load();
                    self.base_store = crate::base::Base::open(&db::ensure_dir()).ok();
                    self.base_searched = false;
                    self.say("база перечитана с диска");
                }
            });
        });
    }

    /// Таблицы выбранной записи.
    /// Все файлы записи в одном окне: слева список, справа содержимое.
    ///
    /// Раньше каждый файл открывался отдельной карточкой с фиксированной
    /// высотой, и длинный поток или таблица обрезались. Здесь просмотр
    /// занимает всю оставшуюся высоту окна.
    fn analysis_files(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        let files = session_files(&session.dir);
        let total: u64 = files.iter().map(|f| f.2).sum();
        Self::card(ui, "Файлы записи", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!(
                        "{} файлов · {} · {}",
                        files.len(),
                        fmt::bytes(total),
                        session.dir.display()
                    ))
                    .small()
                    .color(MUTED),
                );
                ui.separator();
                ui.label(RichText::new("Поиск:").color(MUTED));
                ui.add_sized(
                    [250.0, 24.0],
                    egui::TextEdit::singleline(&mut self.file_filter)
                        .hint_text("имя файла или папка ..."),
                );
                if ui.button("обновить").clicked() {
                    self.file_preview = None;
                }
                if ui.button("папка записи").clicked() {
                    match actions::open_folder(&session.dir) {
                        Ok(()) => self.say("открыта папка записи"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                // Отдельный файл: можно забрать наружу или открыть системной программой.
                if let Some(path) = self.file_sel.clone().filter(|p| p.is_file()) {
                    if ui.button("сохранить файл как ...").clicked() {
                        let name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "файл".to_string());
                        if let Some(target) =
                            rfd::FileDialog::new().set_file_name(&name).save_file()
                        {
                            match fs::copy(&path, &target) {
                                Ok(_) => self.say(format!("сохранено: {}", target.display())),
                                Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                            }
                        }
                    }
                    if ui.button("открыть файл").clicked() {
                        match reports::open_external(&path) {
                            Ok(()) => self.say(format!("открыт: {}", path.display())),
                            Err(e) => self.say(format!("не удалось открыть: {}", e)),
                        }
                    }
                }
            });
            if files.is_empty() {
                Self::empty_state(
                    ui,
                    "▤",
                    "В записи нет файлов",
                    "Папка пуста или ещё не создана. Сделайте запись на вкладке «Захват».",
                );
                return;
            }

            let needle = self.file_filter.trim().to_lowercase();
            let shown: Vec<&(String, PathBuf, u64)> = files
                .iter()
                .filter(|(rel, _, _)| needle.is_empty() || rel.to_lowercase().contains(&needle))
                .collect();
            if shown.is_empty() {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Ни один файл не подошёл под поиск.")
                        .small()
                        .color(WARN),
                );
                return;
            }
            // Выбранный файл переживает смену поиска, если он ещё виден.
            if self
                .file_sel
                .as_ref()
                .map(|p| !shown.iter().any(|f| &f.1 == p))
                .unwrap_or(true)
            {
                self.file_sel = Some(shown[0].1.clone());
                self.file_preview = None;
            }
            let selected = self.file_sel.clone().unwrap_or_else(|| shown[0].1.clone());
            let stale = self
                .file_preview
                .as_ref()
                .map(|(p, _)| p != &selected)
                .unwrap_or(true);
            if stale {
                let loaded = crate::fileview::load(&selected);
                self.file_preview = Some((selected.clone(), loaded));
            }

            ui.add_space(6.0);
            let height = (ui.available_height() - 4.0).max(360.0);
            let left_w = (ui.available_width() * 0.34).clamp(250.0, 390.0);
            let right_w = (ui.available_width() - left_w - 12.0).max(260.0);
            let mut pick: Option<PathBuf> = None;
            ui.horizontal_top(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(left_w, height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("files_list")
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for (rel, path, size) in &shown {
                                    let active = &selected == path;
                                    let (rect, resp) = ui.allocate_exact_size(
                                        Vec2::new(ui.available_width(), 30.0),
                                        egui::Sense::click(),
                                    );
                                    let fill = if active {
                                        tint(ACCENT, 38)
                                    } else if resp.hovered() {
                                        TILE_HOVER
                                    } else {
                                        Color32::TRANSPARENT
                                    };
                                    ui.painter().rect_filled(rect, R_CTRL, fill);
                                    let icon = file_icon(path);
                                    ui.painter().text(
                                        rect.min + Vec2::new(9.0, rect.center().y - rect.min.y),
                                        Align2::LEFT_CENTER,
                                        icon,
                                        FontId::proportional(FS_BODY),
                                        if active { ACCENT } else { MUTED },
                                    );
                                    let text_x = rect.min.x + 28.0;
                                    let text_w = (rect.max.x - text_x - 62.0).max(40.0);
                                    ui.painter().text(
                                        egui::pos2(text_x, rect.center().y),
                                        Align2::LEFT_CENTER,
                                        Self::ellipsize(
                                            ui,
                                            rel,
                                            FontId::proportional(FS_SMALL),
                                            text_w,
                                        ),
                                        FontId::proportional(FS_SMALL),
                                        if active { HEADING } else { TEXT },
                                    );
                                    ui.painter().text(
                                        egui::Pos2::new(rect.max.x - 8.0, rect.center().y),
                                        Align2::RIGHT_CENTER,
                                        fmt::bytes(*size),
                                        FontId::proportional(FS_TINY),
                                        FAINT,
                                    );
                                    if resp.clicked() {
                                        pick = Some(path.clone());
                                    }
                                    resp.on_hover_text(path.to_string_lossy());
                                }
                            });
                    },
                );
                // Тонкая граница между списком и просмотром.
                let (sep, _) = ui.allocate_exact_size(Vec2::new(1.0, height), egui::Sense::hover());
                ui.painter().rect_filled(sep, 0.0, CARD_BORDER);
                ui.add_space(8.0);

                ui.allocate_ui_with_layout(
                    Vec2::new(right_w, height),
                    egui::Layout::top_down(egui::Align::Min),
                    |ui| {
                        let name = selected
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned();
                        let rel = selected
                            .strip_prefix(&session.dir)
                            .unwrap_or(&selected)
                            .to_string_lossy()
                            .into_owned();
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                RichText::new(&name)
                                    .size(FS_CARD_TITLE)
                                    .strong()
                                    .color(HEADING),
                            );
                            ui.add_space(6.0);
                            ui.label(RichText::new(format!("· {}", rel)).small().color(MUTED));
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ui.small_button("в системе").clicked() {
                                        match reports::open_external(&selected) {
                                            Ok(()) => self.say(format!(
                                                "открыт файл: {}",
                                                selected.display()
                                            )),
                                            Err(e) => {
                                                self.say(format!("не удалось открыть: {}", e))
                                            }
                                        }
                                    }
                                    if ui.small_button("папка").clicked() {
                                        match reports::open_folder(&selected) {
                                            Ok(()) => self.say("открыта папка файла"),
                                            Err(e) => {
                                                self.say(format!("не удалось открыть папку: {}", e))
                                            }
                                        }
                                    }
                                },
                            );
                        });
                        ui.add_space(4.0);
                        ui.separator();
                        ui.add_space(4.0);
                        if let Some((_, result)) = &self.file_preview {
                            Self::file_content(ui, result, &mut self.file_grid);
                        }
                    },
                );
            });
            if let Some(path) = pick {
                self.file_sel = Some(path);
                self.file_preview = None;
            }
        });
    }

    /// Содержимое файла: текст, таблица, hex или сообщение.
    fn file_content(
        ui: &mut egui::Ui,
        result: &Result<crate::fileview::Content, String>,
        grid: &mut datagrid::DataGrid,
    ) {
        let height = (ui.available_height() - 4.0).max(240.0);
        match result {
            Ok(crate::fileview::Content::Text(text)) => {
                egui::ScrollArea::vertical()
                    .id_salt("file_text")
                    .auto_shrink([false, false])
                    .max_height(height)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(text).monospace().size(FS_SMALL).color(TEXT),
                            )
                            .wrap(),
                        );
                    });
            }
            Ok(crate::fileview::Content::Table {
                header,
                rows,
                truncated,
            }) => {
                if *truncated {
                    ui.label(
                        RichText::new(
                            "Показаны первые 20 000 строк; полный файл откройте внешней программой.",
                        )
                        .small()
                        .color(WARN),
                    );
                }
                grid.prefs.height = height;
                grid.set_rows(header.clone(), rows.clone());
                Self::show_grid(ui, grid, "grid_files");
            }
            Ok(crate::fileview::Content::Hex { text, shown, total }) => {
                ui.label(
                    RichText::new(format!(
                        "Двоичный файл: показаны первые {} из {}.",
                        fmt::bytes(*shown as u64),
                        fmt::bytes(*total)
                    ))
                    .small()
                    .color(MUTED),
                );
                ui.add_space(4.0);
                egui::ScrollArea::both()
                    .id_salt("file_hex")
                    .auto_shrink([false, false])
                    .max_height(height - 24.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(text).monospace().size(FS_TINY).color(TEXT),
                            )
                            .wrap(),
                        );
                    });
            }
            Ok(crate::fileview::Content::Empty) => {
                ui.label(RichText::new("Файл пуст.").color(MUTED));
            }
            Ok(crate::fileview::Content::TooBig(size)) => {
                ui.label(
                    RichText::new(format!(
                        "Файл {} — слишком большой для встроенного просмотра. Откройте его внешней программой.",
                        fmt::bytes(*size)
                    ))
                    .color(WARN),
                );
            }
            Err(e) => {
                ui.label(RichText::new(format!("Не удалось прочитать файл: {}", e)).color(WARN));
            }
        }
    }

    fn analysis_tables(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        // Таблицы берём из папки выбранной записи: так вид всегда соответствует
        // именно ей, даже если список записей успел обновиться.
        let tdir = session.tables_dir();
        let tables: Vec<PathBuf> = if tdir.is_dir() {
            let mut v: Vec<PathBuf> = fs::read_dir(&tdir)
                .ok()
                .into_iter()
                .flatten()
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("csv"))
                .collect();
            v.sort();
            v
        } else {
            Vec::new()
        };
        // Имя выбранной таблицы — по нему ищем в списке.
        let current_name = self
            .table_path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut pick: Option<PathBuf> = None;
        let mut open_file: Option<PathBuf> = None;
        Self::card(ui, "Таблицы записи", |ui| {
            if tables.is_empty() {
                ui.label(
                    RichText::new(
                        "Таблиц нет. Они появляются после расшифровки, когда из потока \
                         собираются списки клана и гильдий.",
                    )
                    .small()
                    .color(MUTED),
                );
                return;
            }
            // Таблицы перечислены кнопками: нажал — сразу увидел содержимое.
            ui.horizontal_wrapped(|ui| {
                for path in &tables {
                    let name = path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string();
                    let active = name == current_name;
                    let b = egui::Button::new(RichText::new(&name).small().color(if active {
                        ACCENT
                    } else {
                        MUTED
                    }))
                    .fill(if active { tint(ACCENT, 34) } else { TILE })
                    .stroke(Stroke::new(
                        1.0,
                        if active {
                            tint(ACCENT, 120)
                        } else {
                            CARD_BORDER
                        },
                    ))
                    .corner_radius(R_CTRL);
                    if ui.add(b).clicked() {
                        pick = Some(path.clone());
                    }
                }
            });
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("нажмите на имя таблицы, чтобы открыть её")
                        .small()
                        .color(FAINT),
                );
                if ui.small_button("открыть файл").clicked() {
                    if let Some(p) = tables.iter().find(|p| {
                        p.file_name()
                            .map(|s| s.to_string_lossy().to_string())
                            .unwrap_or_default()
                            == current_name
                    }) {
                        open_file = Some(p.clone());
                    }
                }
            });
        });
        if let Some(p) = pick {
            self.open_table_in(p);
        }
        if let Some(p) = open_file {
            self.table_path = Some(p);
            self.open_table_file();
        }
        // Содержимое выбранной таблицы — общей сеткой.
        if self.rows.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("Выберите таблицу выше, чтобы увидеть её содержимое.")
                    .small()
                    .color(MUTED),
            );
            return;
        }
        Self::card(ui, "Данные таблицы", |ui| {
            if let Some(description) = table_description(self.table_path.as_deref()) {
                ui.label(RichText::new(description).small().color(MUTED));
                ui.add_space(6.0);
            }
            ui.horizontal(|ui| {
                let right = 330.0;
                let field_w = (ui.available_width() - right).max(140.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.grid.filter)
                        .desired_width(field_w)
                        .hint_text("ник, титул ..."),
                );
                let shown = self.grid.shown;
                ui.label(
                    RichText::new(format!("строк: {} из {}", shown, self.rows.len())).color(MUTED),
                );
                if ui.button("копировать").clicked() {
                    let text = String::from_utf8_lossy(&self.grid.to_csv()).into_owned();
                    ui.ctx().copy_text(text);
                    self.say("таблица скопирована в буфер");
                }
                if ui.button("сохранить CSV").clicked() {
                    let name = self
                        .table_path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("clan.csv")
                        .to_string();
                    if let Some(path) = rfd::FileDialog::new().set_file_name(&name).save_file() {
                        match fs::write(&path, self.grid.to_csv()) {
                            Ok(_) => self.say(format!("сохранено: {}", path.display())),
                            Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                        }
                    }
                }
                // PDF с описанием и Excel для той же таблицы.
                let table_name = self
                    .table_path
                    .as_ref()
                    .and_then(|p| p.file_stem())
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "таблица".to_string());
                let description = table_description(self.table_path.as_deref())
                    .unwrap_or("Таблица, собранная из расшифрованной записи.");
                if ui
                    .button("PDF")
                    .on_hover_text("Разбор с текстовым описанием и таблицей")
                    .clicked()
                {
                    match export::export_table_pdf(
                        &session.reports_dir(),
                        &table_name,
                        &format!("Таблица {}", table_name),
                        description,
                        &self.header,
                        &self.rows,
                    ) {
                        Ok(p) => self.say(format!("PDF: {}", p.display())),
                        Err(e) => self.say(format!("PDF: {}", e)),
                    }
                }
                if ui
                    .button("Excel")
                    .on_hover_text("XLSX для Excel и Google Таблиц")
                    .clicked()
                {
                    match export::export_table_xlsx(
                        &session.reports_dir(),
                        &table_name,
                        &self.header,
                        &self.rows,
                    ) {
                        Ok(p) => self.say(format!("Excel: {}", p.display())),
                        Err(e) => self.say(format!("Excel: {}", e)),
                    }
                }
            });
            ui.add_space(6.0);
            let grid_id = table_layout_id(self.table_path.as_deref());
            if let Some(m) = Self::grid_settings_panel(
                ui,
                &mut self.grid,
                grid_id,
                &mut self.grid_settings,
                &workspace::table_layout_file(),
            ) {
                self.say(m);
            }
            ui.add_space(8.0);
            Self::show_grid(ui, &mut self.grid, grid_id);
        });
    }

    /// Разбор боя по выбранной записи.
    fn analysis_damage(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        if !session.contents.is_decoded() {
            Self::card(ui, "Разбор боя", |ui| {
                ui.label(
                    RichText::new(
                        "Нужен расшифрованный поток: в этой записи его нет. Сначала \
                         расшифруйте запись (вкладка «Расшифровка»).",
                    )
                    .small()
                    .color(WARN),
                );
            });
            return;
        }
        // Разбор боя привязан к папке выбранной записи.
        if self.dmg_dir != session.dir.to_string_lossy() {
            self.dmg_dir = session.dir.to_string_lossy().into_owned();
            self.dmg = None;
        }
        self.damage_panel(ui);
    }

    /// Чат из выбранной записи.
    fn analysis_chat(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        let csv = session.dir.join(crate::chatextract::FILE_NAME);
        if csv.is_file() {
            let path_text = csv.to_string_lossy().into_owned();
            // Файл уже собран разбором: показываем его сразу, без ручного выбора.
            if self.chat_path != path_text {
                self.chat_path = path_text.clone();
                self.load_chat(&csv);
            }
            let messages = self.chat.as_ref().map(|l| l.messages.len()).unwrap_or(0);
            Self::card(ui, "Чат записи", |ui| {
                ui.label(
                    RichText::new(format!(
                        "Реплик в отчёте: {}. Источник: {}",
                        messages, path_text
                    ))
                    .small()
                    .color(MUTED),
                );
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if ui.button("перечитать").clicked() {
                        self.load_chat(&csv);
                    }
                    if ui.button("открыть CSV").clicked() {
                        self.open_report_path(&csv);
                    }
                });
            });
        } else {
            Self::card(ui, "Чат записи", |ui| {
                ui.label(
                    RichText::new(
                        "Отчёт чата ещё не собран. Он создаётся автоматически при разборе \
                         записи; для старой записи можно извлечь его из s2c.bin здесь.",
                    )
                    .small()
                    .color(WARN),
                );
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("извлечь чат из s2c.bin").clicked() {
                        let n =
                            crate::chatextract::extract_to_csv(&session.dir.join(sessions::S2C));
                        if n > 0 {
                            self.load_chat(&csv);
                            self.say(format!("чат: {} реплик ({})", n, csv.display()));
                        } else {
                            self.say("в потоке нет распознанных сообщений");
                        }
                    }
                    let dump = session.dump_dir();
                    if ui.button("открыть дамп записи").clicked() {
                        match actions::open_folder(&dump) {
                            Ok(()) => self.say("открыта папка dump"),
                            Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                        }
                    }
                });
            });
        }
        self.chat_panel(ui);
    }

    /// Отчёты по выбранной записи.
    fn analysis_reports(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        let files = self.session_reports.clone();
        Self::card(ui, "Отчёты по этой записи", |ui| {
            if files.is_empty() {
                ui.label(
                    RichText::new(
                        "Отчётов пока нет. Они создаются при разборе: сводка записи, \
                         разбор боя, покрытие расшифровки.",
                    )
                    .small()
                    .color(MUTED),
                );
            } else {
                for path in &files {
                    let name = path.file_name().unwrap_or_default().to_string_lossy();
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(name).small().color(ACCENT));
                        if ui.small_button("открыть").clicked() {
                            let p = path.clone();
                            self.open_report_path(&p);
                        }
                    });
                }
            }
            ui.add_space(8.0);
            if ui.button("открыть папку разборов").clicked() {
                match actions::open_folder(&session.reports_dir()) {
                    Ok(()) => self.say("открыта папка разборов"),
                    Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                }
            }
        });
        self.reports_panel(ui);
    }

    /// Покрытие расшифровки выбранной записи.
    fn analysis_coverage(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        // Считаем покрытие по папке записи, если для неё ещё не считали.
        if self.coverage.is_none() || self.dmg_dir != session.dir.to_string_lossy() {
            self.coverage = sessions::coverage_in(&session.dir);
        }
        let Some(c) = self.coverage.clone() else {
            Self::card(ui, "Покрытие расшифровки", |ui| {
                ui.label(
                    RichText::new(
                        "Расшифрованных потоков в записи нет, поэтому считать нечего. \
                         Исходный трафик сохранён — расшифруйте запись, и покрытие появится.",
                    )
                    .small()
                    .color(WARN),
                );
            });
            return;
        };
        Self::card(ui, "Покрытие расшифровки", |ui| {
            ui.label(
                RichText::new(
                    "Проценты показывают, какую долю байтов удалось разобрать. «Неизвестный \
                     тип пакета» — это не потеря: заголовок и длина восстановлены, непонятен \
                     только смысл содержимого.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(12.0);
            // Главный показатель: сколько байт разобрано.
            let parsed = c.parsed_percent() as f32 / 100.0;
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!("{:.1}%", parsed * 100.0))
                            .size(FS_HUGE)
                            .strong()
                            .color(theme::level_color(parsed)),
                    );
                    ui.label(RichText::new("байт потока разобрано").color(MUTED));
                });
                ui.add_space(14.0);
                ui.vertical(|ui| {
                    Self::progress(ui, parsed, theme::level_color(parsed));
                    ui.add_space(4.0);
                    ui.label(RichText::new(c.headline()).color(MUTED));
                });
            });
            ui.add_space(14.0);
            // Полосы по категориям.
            let total = c.total.max(1) as f32;
            let bars: [(&str, usize, Color32); 3] = [
                ("известный тип пакета", c.known, GOOD),
                ("неизвестный тип пакета", c.unknown, WARN),
                ("потеряно (пропуск синхронизации)", c.lost, BAD),
            ];
            for (name, value, color) in bars {
                let frac = value as f32 / total;
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        egui::Vec2::new(ui.available_width() * 0.38, 18.0),
                        egui::Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.label(RichText::new(name).small());
                        },
                    );
                    let (rect, _) = ui.allocate_exact_size(
                        egui::Vec2::new(ui.available_width() * 0.44, 16.0),
                        egui::Sense::hover(),
                    );
                    ui.painter().rect_filled(rect, 3.0, TILE);
                    let filled = egui::Rect::from_min_max(
                        rect.min,
                        egui::pos2(rect.min.x + rect.width() * frac, rect.max.y),
                    );
                    ui.painter().rect_filled(filled, 3.0, color);
                    ui.label(
                        RichText::new(format!(
                            "{}  ({:.1}%)",
                            fmt::bytes(value as u64),
                            frac * 100.0
                        ))
                        .small()
                        .monospace(),
                    );
                });
                ui.add_space(3.0);
            }
            ui.add_space(10.0);
            let p_bytes = format!("{:.1}%", c.parsed_percent());
            let p_packets = format!("{:.1}%", c.packets_percent());
            let n_types = c.types.to_string();
            let n_spots = c.lost_spots.to_string();
            let refs: Vec<(&str, &str, Color32)> = vec![
                (p_bytes.as_str(), "байт разобрано", ACCENT),
                (p_packets.as_str(), "пакетов известного типа", GOOD),
                (n_types.as_str(), "разных типов пакетов", WARN),
                (n_spots.as_str(), "участков с потерей", BAD),
            ];
            Self::tiles_row(ui, &refs);
            ui.add_space(8.0);
            ui.label(RichText::new(c.headline()).small().color(HEADING));
            ui.add_space(8.0);
            // Подробный разбор: те же показатели, что и в `покрытие.csv`.
            ui.checkbox(&mut self.coverage_detail, "подробно (как в покрытие.csv)");
            if self.coverage_detail {
                let (header, rows) = c.csv_rows();
                ui.add_space(4.0);
                egui::Grid::new("grid_coverage_detail")
                    .num_columns(header.len())
                    .striped(true)
                    .show(ui, |ui| {
                        for h in &header {
                            ui.label(RichText::new(h).strong());
                        }
                        ui.end_row();
                        for row in &rows {
                            for cell in row {
                                ui.label(cell);
                            }
                            ui.end_row();
                        }
                    });
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("пересчитать").clicked() {
                    self.coverage = sessions::coverage_in(&session.dir);
                    match self.coverage.as_ref() {
                        Some(cc) => {
                            let _ = sessions::save_coverage(&session.dir, cc);
                            self.say(cc.headline());
                        }
                        None => self.say("потоков нет"),
                    }
                }
                if ui.button("открыть покрытие.md").clicked() {
                    let p = session.dir.join(sessions::COVERAGE_MD);
                    if p.exists() {
                        self.open_report_path(&p);
                    } else {
                        self.say("покрытие.md ещё не сохранено — нажмите «пересчитать»");
                    }
                }
            });
        });
    }

    fn analyze_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "✧",
            "Расшифровка записи",
            "Шаг 3: ключи из рукопожатия или из keys.txt, RC4/MPPC и готовые файлы результата.",
        );
        // Восстановление ключа, когда рукопожатия в записи нет.
        Self::card(ui, "Восстановление ключа", |ui| {
            ui.label(
                RichText::new(
                    "Запись началась с середины соединения — рукопожатия в ней нет, и обычная \
                     расшифровка не сработает. Но ключ может лежать в кэше: программа переберёт \
                     сдвиг ключевого потока и проверит, читается ли поток после него.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let mut path = self.recover_path.clone();
                let field_w = (ui.available_width() - 112.0).max(180.0);
                ui.add(
                    egui::TextEdit::singleline(&mut path)
                        .desired_width(field_w)
                        .hint_text("папка записи или файл .pcap"),
                );
                if ui.button("выбрать ...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_directory(workspace::ensure_dir(&workspace::recordings()))
                        .pick_file()
                    {
                        path = p.to_string_lossy().into_owned();
                    }
                }
                self.recover_path = path;
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let b = egui::Button::new(RichText::new("✧  Восстановить ключ").strong())
                    .fill(mix(TILE, ACCENT_2, 0.16))
                    .stroke(Stroke::new(1.0, CARD_BORDER))
                    .corner_radius(R_CTRL);
                if ui
                    .add(b)
                    .on_hover_text("Перебрать ключи из кэша и сдвиги; результат — оценка и расшифрованный поток")
                    .clicked()
                {
                    self.start_recover();
                }
                ui.label(
                    RichText::new(
                        "Перебор идёт по ключам из keys.txt — ничего не подбирается вслепую.",
                    )
                    .small()
                    .color(FAINT),
                );
            });
            if !self.recover_result.is_empty() {
                ui.add_space(8.0);
                for line in &self.recover_result {
                    ui.label(RichText::new(line).small().color(TEXT));
                }
            }
        });

        Self::card(ui, "2. Расшифровка", |ui| {
            ui.label("Укажите сохранённый .pcap/.pcapng и папку для результата.");
            ui.add_space(10.0);
            Self::field_label(ui, "Запись:");
            ui.horizontal(|ui| {
                // Ограничиваем поле по ширине: f32::INFINITY внутри horizontal
                // съедает всё пространство, кнопка уезжает вправо, а контент
                // становится шире окна (чёрная область при растягивании).
                let btn_w = 112.0;
                let field_w = (ui.available_width() - btn_w).max(180.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.pcap_file)
                        .desired_width(field_w)
                        .hint_text("файл записи"),
                );
                if ui.button("выбрать ...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_directory(workspace::ensure_dir(&workspace::recordings()))
                        .add_filter("Захват", &["pcap", "pcapng"])
                        .pick_file()
                    {
                        self.pcap_file = p.to_string_lossy().into_owned();
                        // Расшифровку кладём рядом с записью: если она уже
                        // лежит в папке сессии PWtool, остаёмся в ней.
                        if let Some(parent) = p.parent() {
                            if parent.join("описание.txt").exists() {
                                self.out_dir = parent.to_string_lossy().into_owned();
                            } else {
                                let mut d = p.clone();
                                d.set_extension("");
                                self.out_dir = d
                                    .file_name()
                                    .map(|n| format!("{}_result", n.to_string_lossy()))
                                    .unwrap_or_else(|| "result".into());
                            }
                        }
                    }
                }
            });
            ui.add_space(6.0);
            Self::field_label(ui, "Результат:");
            ui.horizontal(|ui| {
                let btn_w = 96.0;
                let field_w = (ui.available_width() - btn_w).max(180.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.out_dir)
                        .desired_width(field_w)
                        .hint_text("папка результата"),
                );
                if ui.button("папка ...").clicked() {
                    if let Some(d) = rfd::FileDialog::new()
                        .set_directory(workspace::ensure_dir(&workspace::recordings()))
                        .pick_folder()
                    {
                        self.out_dir = d.to_string_lossy().into_owned();
                    }
                }
            });
            ui.add_space(12.0);
            let b = egui::Button::new(
                RichText::new("✧  Расшифровать и собрать таблицы")
                    .strong()
                    .color(theme::ON_COLOR),
            )
            .fill(ACCENT)
            .corner_radius(R_CTRL);
            let r = ui
                .add_enabled(!self.busy && !self.pcap_file.is_empty(), b)
                .on_hover_text("Ключи берутся из рукопожатия или из keys.txt; результат — s2c.bin, c2s.bin, CSV и dump");
            if r.clicked() {
                self.start_analyze();
            }
        });
        self.log_ui(ui);
    }

    /// Единая лента событий: удары и чат по времени.
    ///
    /// Раньше бой и чат смотрелись по отдельности, а в записи это один поток:
    /// сначала убили, потом написали, потом сменилась зона. Здесь всё вместе
    /// и по времени, с переходом к месту в потоке.
    fn analysis_events(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        Self::screen_header(
            ui,
            "≡",
            "Лента событий",
            "Удары, чат и потерянные участки — одним списком по времени.",
        );
        let list = events::build(&session.dir);
        if list.is_empty() {
            Self::card(ui, "Лента событий", |ui| {
                Self::empty_state(
                    ui,
                    "≡",
                    "Событий пока нет",
                    "В этой записи нет ни ударов, ни сообщений чата. \
                     Разберите запись — и лента заполнится.",
                );
            });
            return;
        }

        // Фильтр по виду события.
        let mut kinds: Vec<events::Kind> = vec![events::Kind::Hit, events::Kind::Chat];
        kinds.dedup();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Показать:").color(MUTED));
            let mut filter_kind = self.events_filter;
            if Self::tab_button(ui, "⚔", "все", filter_kind.is_none()) && filter_kind.is_some()
            {
                filter_kind = None;
            }
            for k in kinds {
                let active = filter_kind == Some(k);
                if Self::tab_button(ui, k.badge(), k.title(), active) {
                    filter_kind = if active { None } else { Some(k) };
                }
            }
            self.events_filter = filter_kind;
            ui.add_space(10.0);
            ui.label(
                RichText::new(format!("событий: {}", list.len()))
                    .small()
                    .color(MUTED),
            );
        });
        ui.add_space(6.0);

        let shown = events::filter(&list, self.events_filter, &self.events_query);
        Self::card(ui, "Лента событий", |ui| {
            if shown.is_empty() {
                Self::empty_state(
                    ui,
                    "≡",
                    "Ничего не подошло",
                    "Снимите фильтр вида события или очистите поиск.",
                );
                return;
            }
            // Показываем последние события: они интереснее первых.
            let start = shown.len().saturating_sub(400);
            for e in &shown[start..] {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(
                            e.time
                                .map(|t| format!("{:.1} с", t))
                                .unwrap_or_else(|| "—".to_string()),
                        )
                        .small()
                        .monospace()
                        .color(FAINT),
                    );
                    ui.add_space(6.0);
                    let (color, badge) = match e.kind {
                        events::Kind::Hit => (BAD, "⚔"),
                        events::Kind::Chat => (INFO, "☷"),
                        events::Kind::Zone => (ACCENT_2, "◈"),
                    };
                    ui.label(RichText::new(badge).color(color));
                    ui.add_space(6.0);
                    ui.label(RichText::new(&e.text).color(TEXT));
                    if !e.detail.is_empty() {
                        ui.add_space(6.0);
                        ui.label(RichText::new(&e.detail).small().color(FAINT));
                    }
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("@{}", e.offset))
                            .small()
                            .monospace()
                            .color(FAINT),
                    );
                });
            }
            if start > 0 {
                ui.label(
                    RichText::new(format!("... и ещё {} событий выше", start))
                        .small()
                        .color(FAINT),
                );
            }
        });
    }

    /// Что стоит посмотреть: повторы, всплески, потери, неизвестные типы.
    /// Бои Арены Авроры по выбранной записи.
    ///
    /// Команды находятся по названиям в пакетах результата, участники — по
    /// WID из пакетов состава. Счёт, убийства/смерти и урон по участникам
    /// помечены как неподтверждённые: протокол для них ещё не доказан.
    fn analysis_arena(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        // Читаем потоки один раз при открытии записи, а не каждый кадр.
        if self.arena_dir.as_deref() != Some(session.dir.as_path()) {
            self.arena_fights = crate::arena::scan_session(&session.dir);
            self.arena_dir = Some(session.dir.clone());
            self.arena_sel = None;
            self.arena_grid.selected = None;
        }
        Self::card(ui, "Бои Арены Авроры", |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(
                        "Команды находятся по названиям в пакетах результата, участники — по WID \
                         из пакетов состава. «±» рядом с командами — числовое поле из пакета: \
                         возможно, изменение рейтинга, но протоколом это не подтверждено.",
                    )
                    .small()
                    .color(MUTED),
                )
                .wrap(),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Поиск").small().color(MUTED));
                ui.add(
                    egui::TextEdit::singleline(&mut self.arena_query)
                        .hint_text("команда или запись")
                        .desired_width(180.0),
                );
                ui.checkbox(
                    &mut self.arena_only_known,
                    "только мои и известные команды",
                )
                .on_hover_text(format!(
                    "{} против {}",
                    crate::arena::OUR_TEAM,
                    crate::arena::OPPONENTS.join(", ")
                ));
                if ui.button("обновить").clicked() {
                    self.arena_fights = crate::arena::scan_session(&session.dir);
                    self.arena_sel = None;
                    self.arena_grid.selected = None;
                    self.say(format!("боёв найдено: {}", self.arena_fights.len()));
                }
            });
        });

        if self.arena_fights.is_empty() {
            Self::empty_state(
                ui,
                "⚑",
                "Боёв не найдено",
                "В этой записи нет пакетов Арены Авроры. Откройте запись, где был бой на арене.",
            );
            return;
        }

        let needle = self.arena_query.trim().to_lowercase();
        let visible: Vec<usize> = self
            .arena_fights
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if self.arena_only_known {
                    let ours = f.has_team(crate::arena::OUR_TEAM);
                    let known = f
                        .opponent_of(crate::arena::OUR_TEAM)
                        .map(|o| crate::arena::OPPONENTS.iter().any(|k| crate::arena::same(k, o)))
                        .unwrap_or(false);
                    if !(ours && known) {
                        return false;
                    }
                }
                needle.is_empty()
                    || format!("{} {} {}", f.team_a, f.team_b, f.session)
                        .to_lowercase()
                        .contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();

        let header: Vec<String> = [
            "команда A",
            "команда B",
            "± рейтинг",
            "участников A",
            "участников B",
            "соединение",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let rows: Vec<Vec<String>> = visible
            .iter()
            .map(|&i| {
                let f = &self.arena_fights[i];
                vec![
                    f.team_a.clone(),
                    f.team_b.clone(),
                    f.rating
                        .map(|r| r.to_string())
                        .unwrap_or_else(|| "—".into()),
                    f.members_a.len().to_string(),
                    f.members_b.len().to_string(),
                    f.connection.clone(),
                ]
            })
            .collect();

        Self::card(ui, "Найденные бои", |ui| {
            ui.label(
                RichText::new(format!(
                    "боёв: {} из {}",
                    visible.len(),
                    self.arena_fights.len()
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(4.0);
            self.arena_grid.set_rows(header.clone(), rows.clone());
            self.arena_grid.selected = self
                .arena_sel
                .and_then(|sel| visible.iter().position(|&i| i == sel));
            Self::show_grid(ui, &mut self.arena_grid, "arena_grid");
            if let Some(pos) = self.arena_grid.selected {
                if let Some(&idx) = visible.get(pos) {
                    self.arena_sel = Some(idx);
                }
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new("Щёлкните строку — ниже откроется бой, состав команд и выгрузка в PDF.")
                    .small()
                    .color(FAINT),
            );
            ui.add_space(4.0);
            self.export_row(
                ui,
                &session.reports_dir(),
                "арена_бои",
                "Бои Арены Авроры",
                &format!("Найденные бои в записи {}.", session.title()),
                &header,
                &rows,
            );
        });

        let Some(idx) = self.arena_sel else {
            return;
        };
        let Some(fight) = self.arena_fights.get(idx).cloned() else {
            return;
        };
        Self::card(
            ui,
            &format!("{}  против  {}", fight.team_a, fight.team_b),
            |ui| {
                ui.horizontal_wrapped(|ui| {
                    Self::badge(
                        ui,
                        &format!(
                            "± {}",
                            fight
                                .rating
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| "—".into())
                        ),
                        if fight.rating.unwrap_or(0) < 0 { BAD } else { GOOD },
                    );
                    Self::badge(ui, &format!("соединение: {}", fight.connection), MUTED);
                    Self::badge(ui, &fight.session, ACCENT_2);
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "«±» может быть изменением рейтинга, но это не доказано. Счёт боя, \
                         убийства/смерти и урон по каждому участнику протоколом пока не подтверждены.",
                    )
                    .size(FS_TINY)
                    .color(FAINT),
                );
                ui.add_space(8.0);
                for (team, members) in [
                    (&fight.team_a, &fight.members_a),
                    (&fight.team_b, &fight.members_b),
                ] {
                    ui.label(
                        RichText::new(format!("{} · участников: {}", team, members.len()))
                            .strong()
                            .color(ACCENT),
                    );
                    if members.is_empty() {
                        ui.label(
                            RichText::new("состав в этой записи не найден")
                                .small()
                                .color(MUTED),
                        );
                    } else {
                        egui::Grid::new(format!("arena_team_{}", team))
                            .striped(true)
                            .spacing([14.0, 3.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("WID").small().color(MUTED));
                                ui.label(RichText::new("персонаж").small().color(MUTED));
                                ui.end_row();
                                for m in members {
                                    ui.label(
                                        RichText::new(m.wid.to_string())
                                            .small()
                                            .monospace()
                                            .color(FAINT),
                                    );
                                    ui.label(
                                        RichText::new(if m.name.is_empty() {
                                            "не встретился в записи"
                                        } else {
                                            &m.name
                                        })
                                        .small(),
                                    );
                                    ui.end_row();
                                }
                            });
                    }
                    ui.add_space(6.0);
                }
                if ui.button("⤓  PDF по бою").clicked() {
                    let mut rows: Vec<Vec<String>> = Vec::new();
                    for (team, members) in [
                        (&fight.team_a, &fight.members_a),
                        (&fight.team_b, &fight.members_b),
                    ] {
                        for m in members {
                            rows.push(vec![
                                team.clone(),
                                m.wid.to_string(),
                                if m.name.is_empty() {
                                    "не встретился в записи".to_string()
                                } else {
                                    m.name.clone()
                                },
                            ]);
                        }
                    }
                    let header = vec![
                        "команда".to_string(),
                        "WID".to_string(),
                        "персонаж".to_string(),
                    ];
                    match export::export_table_pdf(
                        &session.reports_dir(),
                        "арена_бой",
                        &format!("{} против {}", fight.team_a, fight.team_b),
                        &format!(
                            "Бой Арены Авроры из записи {}. ± рейтинг: {}. \
                             Счёт, убийства/смерти и урон по участникам протоколом не подтверждены.",
                            fight.session,
                            fight
                                .rating
                                .map(|r| r.to_string())
                                .unwrap_or_else(|| "—".into())
                        ),
                        &header,
                        &rows,
                    ) {
                        Ok(p) => self.say(format!("PDF: {}", p.display())),
                        Err(e) => self.say(format!("PDF: {}", e)),
                    }
                }
            },
        );
    }

    fn analysis_anomalies(&mut self, ui: &mut egui::Ui, session: &sessions::Session) {
        Self::screen_header(
            ui,
            "!",
            "Что стоит посмотреть",
            "Подозрительные места в потоке: повторы, всплески, потери.",
        );
        let s2c = session.dir.join("s2c.bin");
        let Ok(buf) = std::fs::read(&s2c) else {
            Self::card(ui, "Что стоит посмотреть", |ui| {
                Self::empty_state(
                    ui,
                    "!",
                    "Запись не расшифрована",
                    "Пока нет расшифрованного потока — искать нечего. \
                     Расшифруйте запись, и список подозрительных мест появится.",
                );
            });
            return;
        };
        let list = events::anomalies(&buf);
        Self::card(ui, "Что стоит посмотреть", |ui| {
            if list.is_empty() {
                Self::empty_state(
                    ui,
                    "✓",
                    "Ничего подозрительного",
                    "Поток ровный: нет повторов, всплесков и потерь.",
                );
                return;
            }
            ui.label(
                RichText::new(format!(
                    "Найдено мест: {}. Начать с самых заметных — они сверху.",
                    list.len()
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            for a in list.iter().take(200) {
                let color = match a.kind {
                    events::AnomalyKind::Repetition => WARN,
                    events::AnomalyKind::Burst => ACCENT_2,
                    events::AnomalyKind::UnknownType => INFO,
                    events::AnomalyKind::Lost => BAD,
                };
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("@{}", a.offset))
                            .small()
                            .monospace()
                            .color(FAINT),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new(a.kind.title()).strong().color(color));
                    ui.add_space(8.0);
                    ui.label(RichText::new(&a.detail).small().color(TEXT));
                });
            }
            if list.len() > 200 {
                ui.label(
                    RichText::new(format!("... и ещё {}", list.len() - 200))
                        .small()
                        .color(FAINT),
                );
            }
        });
    }

    /// Две записи рядом: одинаковые таблицы, сопоставленные по первому
    /// столбцу, и отличия построчно.
    fn compare_rows_side_by_side(
        &mut self,
        ui: &mut egui::Ui,
        list: &[sessions::Session],
        a_idx: usize,
        b_idx: usize,
    ) {
        let Some(sa) = list.get(a_idx) else { return };
        let Some(sb) = list.get(b_idx) else { return };
        let ta = compare::table_files(&sa.dir);
        let tb = compare::table_files(&sb.dir);
        if ta.is_empty() && tb.is_empty() {
            return;
        }
        // Какие таблицы есть в обеих записей — только их и сравниваем.
        let mut names: Vec<String> = Vec::new();
        for (n, _) in &ta {
            if tb.iter().any(|(m, _)| m == n) {
                names.push(n.clone());
            }
        }
        if names.is_empty() {
            return;
        }
        let mut picked = names.first().cloned().unwrap_or_default();
        let mut rows: Vec<sidebyside::RowChange> = Vec::new();
        let mut header: Vec<String> = Vec::new();
        let mut second: Vec<Vec<String>> = Vec::new();

        Self::card(ui, "Две записи рядом", |ui| {
            ui.label(
                RichText::new(
                    "Одна и та же таблица из обеих записей: что совпало, что изменилось, \
                     чего нет ни там, ни там. Ключ строки — столбец, где значения \
                     не повторяются.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                for n in &names {
                    let active = *n == picked;
                    let b = egui::Button::new(RichText::new(n).small().color(if active {
                        ACCENT
                    } else {
                        MUTED
                    }))
                    .fill(if active { tint(ACCENT, 34) } else { TILE })
                    .stroke(Stroke::new(
                        1.0,
                        if active {
                            tint(ACCENT, 120)
                        } else {
                            CARD_BORDER
                        },
                    ))
                    .corner_radius(R_CTRL);
                    if ui.add(b).clicked() {
                        picked = n.clone();
                    }
                }
            });
        });

        // Данные выбранной таблицы — читаем здесь, а не в замыкании выше:
        // так список таблиц не меняется во время отрисовки.
        let load = |dir: &Path, name: &str| -> Option<(Vec<String>, Vec<Vec<String>>)> {
            let path = dir.join(sessions::TABLES_DIR).join(name);
            let (h, r) = actions::read_csv(&path).ok()?;
            if r.is_empty() {
                None
            } else {
                Some((h, r))
            }
        };
        if let Some((h, r)) = load(&sa.dir, &picked) {
            header = h;
            if let Some((_, rb)) = load(&sb.dir, &picked) {
                second = rb;
            }
            rows = sidebyside::compare(&r, &second);
        }
        if rows.is_empty() {
            return;
        }

        let sum = sidebyside::summary(&rows);
        Self::card(ui, "Различия построчно", |ui| {
            ui.label(RichText::new(sum).small().color(MUTED));
            ui.add_space(8.0);
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .show(ui, |ui| {
                    for r in rows.iter().take(400) {
                        let (mark, color, note) = match r.change {
                            sidebyside::Change::Same => ("=", FAINT, String::new()),
                            sidebyside::Change::Changed => {
                                ("~", WARN, format!("поля: {}", r.fields.join(", ")))
                            }
                            sidebyside::Change::OnlyFirst => ("−", INFO, "только в первой".into()),
                            sidebyside::Change::OnlySecond => {
                                ("+", GOOD, "только во второй".into())
                            }
                        };
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(mark).small().monospace().color(color));
                            ui.add_space(8.0);
                            ui.label(RichText::new(&r.key).small().monospace().color(HEADING));
                            if !note.is_empty() {
                                ui.add_space(10.0);
                                ui.label(RichText::new(note).small().color(color));
                            }
                        });
                    }
                    if rows.len() > 400 {
                        ui.label(
                            RichText::new(format!("... и ещё {} строк", rows.len() - 400))
                                .small()
                                .color(FAINT),
                        );
                    }
                });
        });
        let _ = &header;
    }

    /// Сравнение двух записей: что изменилось.
    fn analysis_compare(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "⇄",
            "Сравнение записей",
            "Что изменилось между двумя записями: покрытие, типы пакетов, таблицы.",
        );

        // Выбор двух записей.
        let list = sessions::list();
        if list.len() < 2 {
            Self::card(ui, "Сравнение записей", |ui| {
                Self::empty_state(
                    ui,
                    "⇄",
                    "Нужны две записи",
                    "Сравнивать нечего: в папке записей меньше двух. \
                     Сделайте ещё одну запись — и сможете сравнить.",
                );
            });
            return;
        }

        let mut a_idx = self.compare_a;
        let mut b_idx = self.compare_b;
        Self::card(ui, "Что сравниваем", |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Первая:").color(MUTED));
                egui::ComboBox::from_id_salt("cmp_a")
                    .selected_text(list[a_idx.min(list.len() - 1)].name.clone())
                    .show_ui(ui, |ui| {
                        for (i, s) in list.iter().enumerate() {
                            ui.selectable_value(&mut a_idx, i, &s.name);
                        }
                    });
                ui.add_space(12.0);
                ui.label(RichText::new("Вторая:").color(MUTED));
                egui::ComboBox::from_id_salt("cmp_b")
                    .selected_text(list[b_idx.min(list.len() - 1)].name.clone())
                    .show_ui(ui, |ui| {
                        for (i, s) in list.iter().enumerate() {
                            ui.selectable_value(&mut b_idx, i, &s.name);
                        }
                    });
            });
        });
        self.compare_a = a_idx;
        self.compare_b = b_idx;

        let sa = compare::snapshot(&list[a_idx.min(list.len() - 1)].dir);
        let sb = compare::snapshot(&list[b_idx.min(list.len() - 1)].dir);
        let (Some(sa), Some(sb)) = (sa, sb) else {
            return;
        };
        let d = compare::diff(&sa, &sb);

        Self::card(ui, "Итоги", |ui| {
            let a_packets = sa.packets.to_string();
            let b_packets = sb.packets.to_string();
            let delta = format!("{:+}", d.packet_delta);
            let types = format!("{} / {}", sa.types, sb.types);
            let score = format!("{} / {}", sa.score, sb.score);
            let items: Vec<(&str, &str, Color32)> = vec![
                (a_packets.as_str(), "пакетов в первой", ACCENT),
                (b_packets.as_str(), "пакетов во второй", ACCENT),
                (
                    delta.as_str(),
                    "разница",
                    if d.packet_delta >= 0 { GOOD } else { BAD },
                ),
                (types.as_str(), "типов пакетов", ACCENT_2),
                (
                    score.as_str(),
                    "оценка расшифровки",
                    theme::level_color(sb.score as f32 / 100.0),
                ),
            ];
            Self::tiles_row(ui, &items);
            ui.add_space(12.0);
            if let Some(delta) = d.coverage_delta {
                ui.label(
                    RichText::new(format!("Покрытие: {:+.2} процентных пункта", delta))
                        .color(if delta >= 0.0 { GOOD } else { BAD }),
                );
            }
            if !d.new_types.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "Новые типы пакетов: {}",
                        d.new_types
                            .iter()
                            .map(|t| t.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                    .small()
                    .color(INFO),
                );
            }
            if !d.gone_types.is_empty() {
                ui.label(
                    RichText::new(format!(
                        "Исчезнувшие типы: {}",
                        d.gone_types
                            .iter()
                            .map(|t| t.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                    .small()
                    .color(WARN),
                );
            }
            if !d.table_changes.is_empty() {
                ui.add_space(6.0);
                for (name, delta) in &d.table_changes {
                    ui.label(
                        RichText::new(format!("{}: {:+} строк", name, delta))
                            .small()
                            .color(TEXT),
                    );
                }
            }
        });

        // Что изменилось по типам пакетов: появились, исчезли, стали
        // встречаться чаще. `diff` показывает только «новые» и «пропавшие»,
        // а доля выросших типов отвечает на вопрос «клиент обновился?».
        let td = compare::type_delta(&sa, &sb);
        if !td.appeared.is_empty() || !td.vanished.is_empty() || !td.grew.is_empty() {
            Self::card(
                ui,
                "Что изменилось в типах пакетов",
                |ui| {
                    ui.label(
                        RichText::new(
                            "Появившиеся и исчезнувшие типы — это изменения протокола. \
                         «Вырос» означает: во второй записи такой тип занимает заметно \
                         большую долю, чем в первой.",
                        )
                        .small()
                        .color(MUTED),
                    );
                    ui.add_space(8.0);
                    if !td.appeared.is_empty() {
                        ui.label(
                            RichText::new(format!(
                                "Появились: {}",
                                td.appeared
                                    .iter()
                                    .map(|t| t.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ))
                            .small()
                            .color(INFO),
                        );
                    }
                    if !td.vanished.is_empty() {
                        ui.label(
                            RichText::new(format!(
                                "Исчезли: {}",
                                td.vanished
                                    .iter()
                                    .map(|t| t.to_string())
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ))
                            .small()
                            .color(WARN),
                        );
                    }
                    for (t, ratio) in td.grew.iter().take(12) {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("тип {}", t))
                                    .small()
                                    .monospace()
                                    .color(ACCENT_2),
                            );
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new(format!("×{:.1}", ratio))
                                    .small()
                                    .monospace()
                                    .color(GOOD),
                            );
                            ui.add_space(8.0);
                            Self::progress(ui, *ratio as f32 / 10.0, GOOD);
                        });
                    }
                },
            );
        }

        // Две записи рядом: те же таблицы, построчно. Это то, чего не
        // показывает сводка выше: кто конкретно вступил в гильд, у кого
        // изменился урон, какая запись исчезла.
        self.compare_rows_side_by_side(ui, &list, a_idx, b_idx);

        // Статистика типов пакетов по нескольким записям: видно, как менялся
        // протокол — например, после обновления клиента.
        let dirs: Vec<PathBuf> = list.iter().map(|s| s.dir.clone()).collect();
        let stats = compare::type_stats(&dirs);
        if !stats.is_empty() {
            Self::card(ui, "Типы пакетов по записям", |ui| {
                ui.label(
                    RichText::new(
                        "Сколько пакетов каждого типа в каждой записи. Новый тип после \
                         обновления клиента видно сразу.",
                    )
                    .small()
                    .color(MUTED),
                );
                ui.add_space(8.0);
                // Показываем самые частые типы — они и есть суть протокола.
                let mut rows: Vec<(u32, Vec<usize>)> = stats.clone();
                rows.sort_by(|a, b| b.1.iter().sum::<usize>().cmp(&a.1.iter().sum::<usize>()));
                for (t, counts) in rows.iter().take(30) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!("тип {}", t))
                                .small()
                                .monospace()
                                .color(ACCENT_2),
                        );
                        ui.add_space(10.0);
                        for c in counts {
                            ui.label(
                                RichText::new(format!("{}", c))
                                    .small()
                                    .monospace()
                                    .color(TEXT),
                            );
                            ui.add_space(12.0);
                        }
                    });
                }
                if rows.len() > 30 {
                    ui.label(
                        RichText::new(format!("... и ещё {} типов", rows.len() - 30))
                            .small()
                            .color(FAINT),
                    );
                }
            });
        }
    }

    /// Поиск по всем записям сразу.
    fn analysis_search(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "⌕",
            "Поиск по всем записям",
            "Один запрос — и результат из всех сохранённых записей.",
        );

        Self::card(ui, "Поиск", |ui| {
            ui.horizontal(|ui| {
                let mut text = self.search_query.clone();
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut text)
                        .hint_text("ник, название предмета, число ...")
                        .desired_width(360.0),
                );
                if resp.changed() {
                    self.search_query = text.clone();
                }
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    self.search_query = text.clone();
                    self.search_done = true;
                }
                ui.add_space(8.0);
                if ui.button("Найти").clicked() {
                    self.search_done = true;
                }
                if !self.search_query.is_empty() && ui.button("Очистить").clicked() {
                    self.search_query.clear();
                    self.search_done = false;
                }
            });
            ui.add_space(6.0);
            ui.label(
                RichText::new(
                    "Ищется в таблицах, отчётах и текстовых файлах записей. \
                     Регистр не учитывается.",
                )
                .small()
                .color(MUTED),
            );
        });

        if !self.search_done {
            return;
        }
        let found = batch::search_all(&workspace::recordings(), &self.search_query);
        if found.is_empty() {
            Self::card(ui, "Результат", |ui| {
                Self::empty_state(
                    ui,
                    "⌕",
                    "Ничего не найдено",
                    &format!(
                        "По запросу «{}» совпадений нет. Попробуйте другое слово \
                         или проверьте, что записи разобраны.",
                        self.search_query
                    ),
                );
            });
            return;
        }

        let by = batch::group_by_session(&found);
        Self::card(ui, "Результат", |ui| {
            ui.label(
                RichText::new(format!(
                    "Найдено {} совпадений в {} записях",
                    found.len(),
                    by.len()
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(8.0);
            for m in found.iter().take(300) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("•").color(ACCENT));
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("[{}]", m.session))
                            .small()
                            .color(ACCENT_2),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(format!("{}:{}", m.file, m.line))
                            .small()
                            .monospace()
                            .color(FAINT),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new(m.text.trim()).small().color(TEXT));
                });
            }
            if found.len() > 300 {
                ui.label(
                    RichText::new(format!("... и ещё {}", found.len() - 300))
                        .small()
                        .color(FAINT),
                );
            }
        });
    }

    fn history_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "♜",
            "История гильдии",
            "Шаг 5: прочитать файлы истории или найти её прямо в расшифрованном трафике.",
        );
        Self::card(ui, "4. История гильдии", |ui| {
            ui.label("Файлы истории лежат в папке игры: element\\userdata\\FactionData\\FactionHistoryData");
            ui.label(
                RichText::new(
                    "Клиент теряет часть записей — PWtool читает все файлы и объединяет их в одну таблицу без дублей.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(10.0);
            Self::field_label(ui, "Папка:");
            ui.horizontal(|ui| {
                let right = 190.0;
                let field_w = (ui.available_width() - right).max(160.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.hist_dir)
                        .desired_width(field_w)
                        .hint_text("папка с файлами истории"),
                );
                if ui.button("обзор ...").clicked() {
                    let start = faction::autodetect()
                        .unwrap_or_else(|| workspace::ensure_dir(&workspace::history_out()));
                    if let Some(d) = rfd::FileDialog::new().set_directory(start).pick_folder() {
                        self.hist_dir = d.to_string_lossy().into_owned();
                        self.start_history();
                    }
                }
                if ui.button("найти в игре").clicked() {
                    match faction::autodetect() {
                        Some(d) => {
                            self.hist_dir = d.to_string_lossy().into_owned();
                            self.start_history();
                        }
                        None => self.say("папка с историей не найдена — укажите её вручную"),
                    }
                }
                if ui.button("пример").clicked() {
                    let p = actions::data_dir().join("examples").join("history");
                    if p.is_dir() {
                        self.hist_dir = p.to_string_lossy().into_owned();
                        self.start_history();
                    } else {
                        self.say("нет папки examples\\history рядом с программой");
                    }
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "файлов: {}   событий: {}",
                    self.hist_files.len(),
                    self.hist_events.len()
                ))
                .small()
                .color(MUTED),
            );
        });

        if !self.hist_files.is_empty() {
            Self::card(ui, "Файлы истории", |ui| {
                egui::Grid::new("hist_files")
                    .striped(true)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("").small());
                        ui.label(RichText::new("файл").small());
                        ui.label(RichText::new("тип").small());
                        ui.label(RichText::new("записей").small());
                        ui.label(RichText::new("период").small());
                        ui.label(RichText::new("ID записей").small());
                        ui.label(RichText::new("размер").small());
                        ui.end_row();
                        for i in 0..self.hist_files.len() {
                            let f = self.hist_files[i].clone();
                            let mut checked = self.hist_checked.get(i).copied().unwrap_or(false);
                            if ui.checkbox(&mut checked, "").changed() {
                                self.hist_checked[i] = checked;
                                self.rebuild_history();
                            }
                            ui.label(f.name());
                            ui.label(RichText::new(f.kind.title()).small().color(ACCENT));
                            ui.label(f.records.len().to_string());
                            let period = match (f.records.first(), f.records.last()) {
                                (Some(a), Some(b)) => {
                                    time::period(a.timestamp as i64, b.timestamp as i64)
                                }
                                _ => "—".into(),
                            };
                            ui.label(period);
                            // Диапазон идентификаторов записей: по нему видно,
                            // какие куски истории уже есть, а какие потеряны.
                            let ids = if f.from_id <= 0 && f.to_id <= 0 {
                                "—".to_string()
                            } else {
                                format!("{} … {}", f.from_id, f.to_id)
                            };
                            ui.label(RichText::new(ids).small().color(MUTED));
                            ui.label(fmt::bytes(f.size));
                            ui.end_row();
                        }
                    });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("выбрать все").clicked() {
                        self.hist_checked = vec![true; self.hist_files.len()];
                        self.rebuild_history();
                    }
                    if ui.button("снять все").clicked() {
                        self.hist_checked = vec![false; self.hist_files.len()];
                        self.rebuild_history();
                    }
                    if ui.button("объединить заново").clicked() {
                        self.rebuild_history();
                    }
                });
            });
        }

        Self::card(ui, "История в трафике", |ui| {
            ui.label(
                RichText::new(
                    "Клиент получает историю от сервера и складывает её в файлы на диске — значит, те же записи идут по сети. PWtool умеет искать их прямо в s2c.bin.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let b = egui::Button::new(
                    RichText::new("Найти в s2c.bin")
                        .strong()
                        .color(theme::ON_COLOR),
                )
                .fill(ACCENT)
                .corner_radius(R_CTRL);
                if ui.add_enabled(!self.busy, b).clicked() {
                    self.start_scan();
                }
                if self.dmg_dir.is_empty() {
                    ui.label(
                        RichText::new("сначала расшифруйте запись на шаге 2")
                            .small()
                            .color(MUTED),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("источник: {}", self.dmg_dir))
                            .small()
                            .color(MUTED),
                    );
                }
            });
            if !self.traffic_blocks.is_empty() {
                ui.add_space(12.0);
                // Копируем сведения заранее: внутри цикла self занят добавлением блока.
                let blocks: Vec<(usize, usize, String)> = self
                    .traffic_blocks
                    .iter()
                    .map(|b| {
                        let period = match (b.records.first(), b.records.last()) {
                            (Some(a), Some(z)) => {
                                time::period(a.timestamp as i64, z.timestamp as i64)
                            }
                            _ => "—".into(),
                        };
                        (b.offset, b.count, period)
                    })
                    .collect();
                egui::Grid::new("traffic_blocks")
                    .striped(true)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("смещение").small());
                        ui.label(RichText::new("записей").small());
                        ui.label(RichText::new("период").small());
                        ui.label(RichText::new("как читать").small());
                        ui.label(RichText::new("").small());
                        ui.end_row();
                        for (i, (offset, count, period)) in blocks.iter().enumerate() {
                            ui.label(offset.to_string());
                            ui.label(count.to_string());
                            ui.label(period);
                            let cur = self
                                .traffic_kind
                                .get(i)
                                .copied()
                                .unwrap_or(faction::Kind::Raw);
                            egui::ComboBox::from_id_salt(("traffic_kind", i))
                                .width(150.0)
                                .selected_text(cur.title())
                                .show_ui(ui, |ui| {
                                    for k in [
                                        faction::Kind::Board,
                                        faction::Kind::Deivde,
                                        faction::Kind::Storage,
                                        faction::Kind::Raw,
                                    ] {
                                        ui.selectable_value(
                                            &mut self.traffic_kind[i],
                                            k,
                                            k.title(),
                                        );
                                    }
                                });
                            if ui.button("добавить в таблицу").clicked() {
                                self.add_block(i);
                            }
                            ui.end_row();
                        }
                    });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Вид истории по одним и тем же кодам определить нельзя — \
                         по умолчанию стоит догадка, её можно сменить в колонке «как читать».",
                    )
                    .small()
                    .color(MUTED),
                );
            }
        });

        if !self.hist_events.is_empty() {
            let st = faction::stats(&self.hist_events);
            Self::card(ui, "Сводка", |ui| {
                let mut tiles: Vec<(String, &str, Color32)> = vec![
                    (
                        time::plural(st.events as usize, "событие", "события", "событий"),
                        "всего записей",
                        ACCENT,
                    ),
                    (st.players.to_string(), "участников", GOOD),
                    (fmt::num(st.merit as u64), "доблести", C_GOLD),
                    (fmt::num(st.gold as u64), "золота гильдии", C_AMBER),
                    (fmt::num(st.items as u64), "предметов", C_TEAL),
                ];
                if self.hist_dropped > 0 {
                    tiles.push((
                        fmt::num(self.hist_dropped as u64),
                        "записей отброшено",
                        WARN,
                    ));
                }
                if let (Some(a), Some(b)) = (st.first, st.last) {
                    tiles.push((
                        format!(
                            "{} — {}",
                            time::format_date(a as i64),
                            time::format_date(b as i64)
                        ),
                        "период",
                        C_VIOLET,
                    ));
                }
                let refs: Vec<(&str, &str, Color32)> = tiles
                    .iter()
                    .map(|(v, c, col)| (v.as_str(), *c, *col))
                    .collect();
                Self::tiles_row(ui, &refs);
            });

            Self::card(ui, "События гильдии", |ui| {
                Self::field_label(ui, "Действие:");
                ui.horizontal(|ui| {
                    let mut actions: Vec<String> = Vec::new();
                    for e in &self.hist_events {
                        if !actions.contains(&e.action) {
                            actions.push(e.action.clone());
                        }
                    }
                    actions.sort();
                    let mut list = vec!["все".to_string()];
                    list.extend(actions);
                    let mut picked = self.hist_action.clone();
                    if !list.contains(&picked) {
                        picked = "все".into();
                        self.hist_action = picked.clone();
                    }
                    let w = (ui.available_width() / 3.0).clamp(160.0, 320.0);
                    egui::ComboBox::from_id_salt("hist_action")
                        .width(w)
                        .selected_text(&picked)
                        .show_ui(ui, |ui| {
                            for a in &list {
                                ui.selectable_value(&mut picked, a.clone(), a);
                            }
                        });
                    if picked != self.hist_action {
                        self.hist_action = picked;
                        self.apply_history_filter();
                    }
                });
                ui.add_space(6.0);
                Self::field_label(ui, "Поиск:");
                ui.horizontal(|ui| {
                    let right = 300.0;
                    let field_w = (ui.available_width() - right).max(140.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.hist_grid.filter)
                            .desired_width(field_w)
                            .hint_text("ник, действие ..."),
                    );
                    let shown = self.hist_grid.view().len();
                    ui.label(RichText::new(format!("строк: {}", shown)).color(MUTED));
                    if ui.button("копировать").clicked() {
                        let text = String::from_utf8_lossy(&self.hist_grid.to_csv()).into_owned();
                        ui.ctx().copy_text(text);
                        self.say("история скопирована в буфер");
                    }
                    if ui.button("выгрузить CSV").clicked() {
                        let dir = workspace::history_out();
                        match faction::write_split(&dir, &self.hist_events) {
                            Ok(files) => {
                                let names: Vec<String> = files
                                    .iter()
                                    .map(|p| {
                                        p.file_name()
                                            .map(|n| n.to_string_lossy().into_owned())
                                            .unwrap_or_default()
                                    })
                                    .collect();
                                self.say(format!(
                                    "сохранено в {}: {}",
                                    dir.display(),
                                    names.join(", ")
                                ));
                            }
                            Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                        }
                    }
                    if ui.button("выгрузить в ...").clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            let dir = PathBuf::from(dir);
                            match faction::write_split(&dir, &self.hist_events) {
                                Ok(files) => {
                                    let names: Vec<String> = files
                                        .iter()
                                        .map(|p| {
                                            p.file_name()
                                                .map(|n| n.to_string_lossy().into_owned())
                                                .unwrap_or_default()
                                        })
                                        .collect();
                                    self.say(format!("сохранено: {}", names.join(", ")));
                                }
                                Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                            }
                        }
                    }
                    // Та же история в PDF с описанием и в Excel.
                    let hist_header = self.hist_grid.header.clone();
                    let hist_rows = self.hist_grid.rows.clone();
                    self.export_row(
                        ui,
                        &workspace::history_out(),
                        "история_гильдии",
                        "История гильдии",
                        "События истории гильдии из выбранной записи: что и когда происходило.",
                        &hist_header,
                        &hist_rows,
                    );
                    if ui.button("сохранить снимок").clicked() {
                        let header = faction::merged_header();
                        let rows: Vec<Vec<String>> =
                            self.hist_events.iter().map(faction::merged_row).collect();
                        let src = PathBuf::from(&self.hist_dir);
                        match history::save_rows(&src, "FactionHistory", &header, &rows, None) {
                            Ok(s) => {
                                self.say(format!("снимок сохранён: {}", s.dir.display()));
                                self.saved.insert(0, s);
                                self.selected = Some(0);
                            }
                            Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                        }
                    }
                });
                ui.add_space(6.0);
                if let Some(m) = Self::grid_settings_panel(
                    ui,
                    &mut self.hist_grid,
                    "grid_history",
                    &mut self.hist_grid_settings,
                    &workspace::table_layout_file(),
                ) {
                    self.say(m);
                }
                ui.add_space(8.0);
                Self::show_grid(ui, &mut self.hist_grid, "grid_history");
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Цветная полоска слева показывает тип действия. Нажмите на заголовок, чтобы отсортировать.")
                        .small()
                        .color(MUTED),
                );
            });
        }
        self.log_ui(ui);
    }

    /// Live-захват + параллельная расшифровка + живой лог.
    /// Панель разбора боя. Вызывается с универсальной страницы разборов.
    fn damage_panel(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "Разбор боя", |ui| {
            ui.label("Берёт расшифрованные потоки s2c.bin и c2s.bin из папки результата и собирает статистику по урону.");
            ui.add_space(10.0);
            Self::field_label(ui, "Потоки:");
            ui.horizontal(|ui| {
                let right = 300.0;
                let field_w = (ui.available_width() - right).max(160.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.dmg_dir)
                        .desired_width(field_w)
                        .hint_text("папка с s2c.bin"),
                );
                if ui.button("папка ...").clicked() {
                    let start = if self.out_dir.is_empty() {
                        workspace::ensure_dir(&workspace::recordings())
                    } else {
                        PathBuf::from(&self.out_dir)
                    };
                    if let Some(d) = rfd::FileDialog::new().set_directory(start).pick_folder() {
                        self.dmg_dir = d.to_string_lossy().into_owned();
                    }
                }
                if ui.button("из результата").clicked() {
                    self.dmg_dir = self.out_dir.clone();
                }
                let b = egui::Button::new(
                    RichText::new("Разобрать").strong().color(theme::ON_COLOR),
                )
                .fill(ACCENT)
                .corner_radius(R_CTRL);
                if ui
                    .add_enabled(!self.busy && !self.dmg_dir.is_empty(), b)
                    .clicked()
                {
                    self.start_damage();
                }
                if ui
                    .add_enabled(!self.busy && !self.dmg_dir.is_empty(), egui::Button::new("Типы пакетов"))
                    .on_hover_text(
                        "Показать типы GNET-пакетов и то, внутри какого пакета лежит каждый маркер урона/навыка",
                    )
                    .clicked()
                {
                    self.start_opcodes();
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "Сначала расшифруйте запись на шаге 2 — тогда появится папка с s2c.bin.",
                )
                .small()
                .color(MUTED),
            );
        });

        if let Some(a) = self.dmg.clone() {
            let out_hits = a.outgoing_hits();
            let in_hits = a.incoming_hits();
            let out_avg = if out_hits > 0 {
                a.outgoing_total / out_hits as u64
            } else {
                0
            };
            // Свой персонаж: без него «исходящий» и «входящий» урон — просто
            // две суммы, и непонятно, где свой удар, а чужой.
            let me = self.wids.local_player().map(|e| (e.name.clone(), e.wid));
            let wids_path = self.wids.path.clone();
            Self::card(ui, "Сводка по бою", |ui| {
                // Урон может быть на миллиарды — показываем коротко,
                // точное число есть в таблице и в журнале.
                let tiles: Vec<(String, &str, Color32)> = vec![
                    (fmt::compact(a.outgoing_total), "исходящий урон", C_RED),
                    (out_hits.to_string(), "исходящих ударов", ACCENT),
                    (fmt::compact(a.incoming_total), "входящий урон", C_ORANGE),
                    (in_hits.to_string(), "входящих ударов", WARN),
                    (a.skills.len().to_string(), "навыков", C_VIOLET),
                    (a.targets.len().to_string(), "целей", GOOD),
                    (fmt::num(out_avg), "средний удар", C_GOLD),
                    (fmt::num(a.max_hit), "сильнейший удар", C_ORANGE),
                    (a.skill_uses.to_string(), "применений навыка (c2s)", C_TEAL),
                ];
                let refs: Vec<(&str, &str, Color32)> = tiles
                    .iter()
                    .map(|(v, c, col)| (v.as_str(), *c, *col))
                    .collect();
                Self::tiles_row(ui, &refs);
                ui.add_space(10.0);
                if let (Some(t0), Some(t1)) = (a.time_start, a.time_end) {
                    ui.label(
                        RichText::new(format!(
                            "время боя: {} — {} ({})",
                            fmt::time_short(t0),
                            fmt::time_short(t1),
                            a.time_source
                        ))
                        .small()
                        .color(MUTED),
                    );
                } else {
                    ui.label(
                        RichText::new(format!(
                            "время боя: нет привязки к pcap ({})",
                            a.time_source
                        ))
                        .small()
                        .color(WARN),
                    );
                }
                ui.label(
                    RichText::new(format!(
                        "сообщения об уроне в диапазоне {} — {} (поток {} КБ)",
                        a.first_offset,
                        a.last_offset,
                        a.s2c_len / 1024
                    ))
                    .small()
                    .color(MUTED),
                );
                if let Some(path) = &wids_path {
                    ui.label(
                        RichText::new(format!("снимок объектов: {}", path.display()))
                            .small()
                            .color(FAINT),
                    );
                }
                match &me {
                    Some((name, wid)) => ui.label(
                        RichText::new(format!(
                            "свой персонаж: {} (0x{:08X}) — «исходящий» урон его, «входящий» — по нему",
                            if name.is_empty() { "без имени" } else { name.as_str() },
                            wid
                        ))
                        .small()
                        .color(ACCENT),
                    ),
                    None => ui.label(
                        RichText::new(
                            "свой персонаж не определён: состав объектов в снимке отсутствует",
                        )
                        .small()
                        .color(FAINT),
                    ),
                };
                let cov = a.coverage();
                let cov_color = if cov >= 99.0 {
                    GOOD
                } else if cov >= 80.0 {
                    WARN
                } else {
                    BAD
                };
                ui.label(
                    RichText::new(format!(
                        "покрытие разбора s2c: {:.2}% · пакетов {} · потерь {} ({} байт)",
                        cov, a.s2c_packets, a.s2c_gaps, a.s2c_lost
                    ))
                    .small()
                    .color(cov_color),
                );
                if cov < 99.0 {
                    ui.label(
                        RichText::new(
                            "Разбор неполный: часть потока не удалось разобрать. Полный список потерь — `dump\\coverage.csv`.",
                        )
                        .small()
                        .color(WARN),
                    );
                }
                if self.skill_names.is_empty() {
                    ui.label(
                        RichText::new(
                            "справочники навыков не найдены в PWtool\\skills\\ — подписей не будет",
                        )
                        .small()
                        .color(WARN),
                    );
                } else {
                    ui.label(
                        RichText::new(
                            "подписи навыков: PWtool\\skills\\skill_names*.csv; источник и статус — в колонке «ИСТОЧНИК»",
                        )
                        .small()
                        .color(MUTED),
                    );
                }
                // Словарь может быть от старой версии клиента: тогда часть
                // ID в бою без названий. Об этом лучше сказать прямо, чем
                // оставлять пустые подписи в таблице.
                for (fit, what) in [
                    (Self::skills_fit(&a, &self.skill_names), "навыков"),
                    (
                        Self::monsters_fit(&a, &self.wids, &self.monsters),
                        "монстров",
                    ),
                ] {
                    if let Some(hint) = fit.hint(what) {
                        ui.label(RichText::new(hint).small().color(WARN));
                    }
                }
                ui.add_space(6.0);
                Self::damage_bars(ui, &a, &self.skill_names);
            });

            Self::card(ui, "Детали", |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Вид:").color(MUTED));
                    let mut picked = match self.dmg_view {
                        DmgView::Skills => "исходящий: навыки".to_string(),
                        DmgView::Targets => "исходящий: цели".to_string(),
                        DmgView::Hits => "все удары".to_string(),
                        DmgView::Timeline => "динамика по времени".to_string(),
                        DmgView::IncomingSkills => "входящий: навыки".to_string(),
                        DmgView::IncomingSources => "входящий: источники".to_string(),
                    };
                    egui::ComboBox::from_id_salt("dmg_view")
                        .width(200.0)
                        .selected_text(&picked)
                        .show_ui(ui, |ui| {
                            ui.selectable_value(
                                &mut picked,
                                "исходящий: навыки".to_string(),
                                "исходящий: навыки",
                            );
                            ui.selectable_value(
                                &mut picked,
                                "исходящий: цели".to_string(),
                                "исходящий: цели",
                            );
                            ui.selectable_value(
                                &mut picked,
                                "входящий: навыки".to_string(),
                                "входящий: навыки",
                            );
                            ui.selectable_value(
                                &mut picked,
                                "входящий: источники".to_string(),
                                "входящий: источники",
                            );
                            ui.selectable_value(
                                &mut picked,
                                "динамика по времени".to_string(),
                                "динамика по времени",
                            );
                            ui.selectable_value(&mut picked, "все удары".to_string(), "все удары");
                        });
                    let new_view = match picked.as_str() {
                        "исходящий: навыки" => DmgView::Skills,
                        "исходящий: цели" => DmgView::Targets,
                        "входящий: навыки" => DmgView::IncomingSkills,
                        "входящий: источники" => DmgView::IncomingSources,
                        "динамика по времени" => DmgView::Timeline,
                        _ => DmgView::Hits,
                    };
                    if new_view != self.dmg_view {
                        self.dmg_view = new_view;
                        self.fill_damage_grid(&a);
                    }
                    ui.label(RichText::new("Поиск:").color(MUTED));
                    ui.add_sized(
                        [220.0, 24.0],
                        egui::TextEdit::singleline(&mut self.dmg_grid.filter)
                            .hint_text("навык, цель ..."),
                    );
                    let shown = self.dmg_grid.view().len();
                    ui.label(RichText::new(format!("строк: {}", shown)).color(MUTED));
                    if ui.button("копировать").clicked() {
                        let text = String::from_utf8_lossy(&self.dmg_grid.to_csv()).into_owned();
                        ui.ctx().copy_text(text);
                        self.say("таблица боя скопирована в буфер");
                    }
                    if ui.button("выгрузить CSV").clicked() {
                        let header = self.dmg_grid.header.clone();
                        let rows: Vec<Vec<String>> = self.dmg_grid.rows.clone();
                        match reports::save_table("бой", &header, &rows) {
                            Ok(p) => self.saved_report(&p, "таблица боя"),
                            Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                        }
                    }
                    if ui.button("выгрузить в ...").clicked() {
                        if let Some(path) =
                            rfd::FileDialog::new().set_file_name("бой.csv").save_file()
                        {
                            match fs::write(&path, self.dmg_grid.to_csv()) {
                                Ok(()) => self.say(format!("сохранено: {}", path.display())),
                                Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                            }
                        }
                    }
                    // PDF с описанием и Excel для той же таблицы боя.
                    let dmg_header = self.dmg_grid.header.clone();
                    let dmg_rows = self.dmg_grid.rows.clone();
                    self.export_row(
                        ui,
                        &workspace::damage_out(),
                        "бой",
                        "Разбор боя",
                        "Урон по навыкам и целям из расшифрованной записи.",
                        &dmg_header,
                        &dmg_rows,
                    );
                    if ui.button("сохранить снимок").clicked() {
                        let header = self.dmg_grid.header.clone();
                        let rows: Vec<Vec<String>> = self
                            .dmg_grid
                            .view()
                            .iter()
                            .map(|i| self.dmg_grid.rows[*i].clone())
                            .collect();
                        let src = PathBuf::from(&self.dmg_dir);
                        match history::save_rows(&src, "damage", &header, &rows, None) {
                            Ok(s) => {
                                self.say(format!("снимок сохранён: {}", s.dir.display()));
                                self.saved.insert(0, s);
                                self.selected = Some(0);
                            }
                            Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                        }
                    }
                });
                ui.add_space(6.0);
                if let Some(m) = Self::grid_settings_panel(
                    ui,
                    &mut self.dmg_grid,
                    "grid_damage",
                    &mut self.dmg_grid_settings,
                    &workspace::table_layout_file(),
                ) {
                    self.say(m);
                }
                ui.add_space(8.0);
                Self::show_grid(ui, &mut self.dmg_grid, "grid_damage");
            });
        }
        self.log_ui(ui);
    }

    /// Чат из готового отчёта `Разбор боя\чат_весь.csv`.
    /// Панель чата. Вызывается с универсальной страницы разборов.
    fn chat_panel(&mut self, ui: &mut egui::Ui) {
        let chat_start = chat::session_start(Path::new(&self.chat_path));
        Self::card(ui, "Отчёт чата", |ui| {
            ui.label(
                "Читается готовый CSV из `PWtool\\Разбор боя\\`. Время восстановлено по MPPC-блокам, точность — в пределах блока сжатия.",
            );
            ui.add_space(8.0);
            Self::field_label(ui, "Файл:");
            ui.horizontal(|ui| {
                let right = 300.0;
                let field_w = (ui.available_width() - right).max(160.0);
                ui.add(
                    egui::TextEdit::singleline(&mut self.chat_path)
                        .desired_width(field_w)
                        .hint_text("чат_весь.csv"),
                );
                if ui.button("файл ...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_directory(workspace::ensure_dir(&workspace::damage_out()))
                        .add_filter("CSV", &["csv"])
                        .pick_file()
                    {
                        self.chat_path = p.to_string_lossy().into_owned();
                    }
                }
                if ui.button("из Разбора боя").clicked() {
                    self.chat_path = chat::default_path().to_string_lossy().into_owned();
                }
                if ui.button("из записей").clicked() {
                    self.chat_path = chat::find_in_sessions().to_string_lossy().into_owned();
                }
                let b =
                    egui::Button::new(RichText::new("Загрузить").strong().color(theme::ON_COLOR))
                        .fill(ACCENT)
                        .corner_radius(R_CTRL);
                if ui.add_enabled(!self.chat_path.is_empty(), b).clicked() {
                    let p = PathBuf::from(&self.chat_path);
                    self.load_chat(&p);
                }
            });
        });

        if self.chat.is_none() {
            Self::card(ui, "Отчёт не загружен", |ui| {
                ui.label(
                    RichText::new(
                        "Запустите разбор чата или укажите готовый чат_весь.csv. Каналы — PWtool\\Отчёты\\chat_channels.csv, действия персонажа — PWtool\\Отчёты\\character_actions.csv.",
                    )
                    .color(MUTED),
                );
            });
            self.log_ui(ui);
            return;
        }

        let total = self.chat.as_ref().map(|l| l.messages.len()).unwrap_or(0);
        let text_count = self
            .chat
            .as_ref()
            .map(|l| l.count("реплика игрока", "все"))
            .unwrap_or(0);
        let short_count = self
            .chat
            .as_ref()
            .map(|l| l.count("короткая реплика", "все"))
            .unwrap_or(0);
        let system_count = self
            .chat
            .as_ref()
            .map(|l| l.count("системное сообщение", "все"))
            .unwrap_or(0);
        let kinds = self.chat.as_ref().map(|l| l.kinds()).unwrap_or_default();
        let pairs = self.chat.as_ref().map(|l| l.channels()).unwrap_or_default();
        let sets = self.chat.as_ref().map(|l| l.sets()).unwrap_or_default();
        let aliases = self.chat_aliases.clone();

        let before = (
            self.chat_kind.clone(),
            self.chat_channel.clone(),
            self.chat_set.clone(),
            self.chat_grid.filter.clone(),
            self.chat_show_markup,
        );

        Self::card(ui, "Фильтры", |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Тип:").color(MUTED));
                let mut picked = self.chat_kind.clone();
                egui::ComboBox::from_id_salt("chat_kind")
                    .width(110.0)
                    .selected_text(if picked == "все" {
                        "все".to_string()
                    } else {
                        picked.clone()
                    })
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut picked, "все".to_string(), "все");
                        for k in &kinds {
                            ui.selectable_value(&mut picked, k.clone(), k);
                        }
                    });
                if picked != self.chat_kind {
                    self.chat_kind = picked.clone();
                    self.chat_channel = "все".into();
                    self.chat_set = "все".into();
                }

                ui.label(RichText::new("Канал:").color(MUTED));
                let mut chan = self.chat_channel.clone();
                let selected_label = if chan == "все" {
                    "все".to_string()
                } else {
                    let mut it = chan.splitn(2, '|');
                    let k = it.next().unwrap_or("");
                    let id = it.next().unwrap_or("");
                    chat::channel_label(k, id, &aliases)
                };
                egui::ComboBox::from_id_salt("chat_channel")
                    .width(280.0)
                    .selected_text(selected_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut chan, "все".to_string(), "все каналы");
                        for (k, id) in &pairs {
                            if picked != "все" && k != &picked {
                                continue;
                            }
                            let key = format!("{}|{}", k, id);
                            ui.selectable_value(
                                &mut chan,
                                key,
                                chat::channel_label(k, id, &aliases),
                            )
                            .on_hover_text(chat::channel_info(k, id, &aliases));
                        }
                    });
                if chan != self.chat_channel {
                    self.chat_channel = chan;
                }

                ui.label(RichText::new("Набор:").color(MUTED));
                let mut set = self.chat_set.clone();
                let set_label = if set == "все" {
                    "все".to_string()
                } else {
                    chat::set_label(&set)
                };
                egui::ComboBox::from_id_salt("chat_set")
                    .width(130.0)
                    .selected_text(set_label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut set, "все".to_string(), "все наборы");
                        for id in &sets {
                            ui.selectable_value(&mut set, id.clone(), chat::set_label(id))
                                .on_hover_text(chat::set_info(id));
                        }
                    });
                if set != self.chat_set {
                    self.chat_set = set;
                }

                ui.label(RichText::new("Поиск:").color(MUTED));
                ui.add_sized(
                    [220.0, 24.0],
                    egui::TextEdit::singleline(&mut self.chat_grid.filter)
                        .hint_text("автор, текст, канал, набор ..."),
                );
                ui.checkbox(&mut self.chat_show_markup, "показывать разметку / PUA")
                    .on_hover_text("Без этой галки служебные теги и PUA-коды скрыты.");
                ui.checkbox(&mut self.chat_table, "лента под таблицей");
            });
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                Self::pill(ui, &format!("всего {}", total), ACCENT);
                Self::pill(ui, &format!("реплики игроков: {}", text_count), GOOD);
                Self::pill(ui, &format!("короткие: {}", short_count), INFO);
                Self::pill(ui, &format!("системные: {}", system_count), WARN);
                ui.label(
                    RichText::new(
                        "«Набор» — это emotion из пакета и <set:index> в тексте, а не канал. \
                         Имена смайлов берутся из Surfaces\\InGame\\Emotions<set>.txt; \
                         названия каналов можно задать в PWtool\\Отчёты\\chat_channels.csv.",
                    )
                    .small()
                    .color(MUTED),
                );
            });
            ui.label(
                RichText::new(
                    "Системные сообщения распознаются по известному формату пакета. Выпадение предметов \
                     может передаваться другим форматом: отсутствие такой строки здесь не доказывает, \
                     что сообщение не попало в исходный трафик.",
                )
                .small()
                .color(MUTED),
            );
            ui.label(
                RichText::new(
                    "Время — длительность от первого распознанного пакета захвата, не часы игры: \
                     412.006 секунды = 00:06:52.006. Исходный чат_весь.csv хранит точное значение в секундах.",
                )
                .small()
                .color(INFO),
            );
            ui.label(
                RichText::new(
                    "«Смещение» в таблице — позиция пакета в байтах от начала s2c.bin: помогает найти сообщение в исходном потоке и не является временем. В ленте игровые смайлы рисуются кадрами из DDS-атласа; если атлас недоступен, показывается подпись.",
                )
                .small()
                .color(MUTED),
            );
        });

        let after = (
            self.chat_kind.clone(),
            self.chat_channel.clone(),
            self.chat_set.clone(),
            self.chat_grid.filter.clone(),
            self.chat_show_markup,
        );
        if before != after {
            self.fill_chat_grid();
        }

        let indices = self.chat_indices();
        // Таблица — основной вид: по ней сразу видно, кто, когда и в каком
        // канале написал. Лента идёт ниже как дополнительный вид.
        Self::card(ui, "Таблица чата", |ui| {
            if let Some(m) = Self::grid_settings_panel(
                ui,
                &mut self.chat_grid,
                "grid_chat",
                &mut self.chat_grid_settings,
                &workspace::table_layout_file(),
            ) {
                self.say(m);
            }
            ui.add_space(8.0);
            // Таблица слева, карточка выбранной строки справа — как в макете B.
            ui.horizontal_top(|ui| {
                let side = 290.0;
                let grid_w = (ui.available_width() - side - 12.0).max(320.0);
                ui.vertical(|ui| {
                    ui.set_width(grid_w);
                    Self::show_grid(ui, &mut self.chat_grid, "grid_chat");
                });
                ui.separator();
                ui.vertical(|ui| {
                    ui.set_width(side);
                    ui.label(RichText::new("Строка").strong().color(HEADING));
                    ui.add_space(4.0);
                    let header = self.chat_grid.header.clone();
                    let row = self
                        .chat_grid
                        .selected
                        .and_then(|i| self.chat_grid.rows.get(i))
                        .cloned();
                    match row {
                        Some(row) => {
                            egui::Grid::new("chat_row_detail")
                                .num_columns(2)
                                .spacing([8.0, 4.0])
                                .show(ui, |ui| {
                                    for (h, v) in header.iter().zip(row.iter()) {
                                        ui.label(
                                            RichText::new(h).small().strong().color(MUTED),
                                        );
                                        ui.add(
                                            egui::Label::new(RichText::new(v).small()).wrap(),
                                        );
                                        ui.end_row();
                                    }
                                });
                        }
                        None => {
                            ui.label(
                                RichText::new("Выберите строку в таблице — здесь её поля.")
                                    .small()
                                    .color(MUTED),
                            );
                        }
                    }
                });
            });
        });

        if self.chat_table {
            Self::card(ui, "Лента", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("показано: {}", indices.len())).color(MUTED));
                    if ui.button("копировать").clicked() {
                        let text = String::from_utf8_lossy(&csv::text(
                            &chat::HEADER
                                .iter()
                                .map(|s| s.to_string())
                                .collect::<Vec<_>>(),
                            &self.chat_grid.rows,
                        ))
                        .into_owned();
                        ui.ctx().copy_text(text);
                        self.say("лента чата скопирована в буфер");
                    }
                    if ui.button("выгрузить CSV").clicked() {
                        let p = workspace::damage_out().join("чат_просмотр.csv");
                        self.export_chat(&p, true);
                    }
                    if ui.button("выгрузить в ...").clicked() {
                        if let Some(p) = rfd::FileDialog::new()
                            .set_file_name("чат_просмотр.csv")
                            .save_file()
                        {
                            self.export_chat(&p, false);
                        }
                    }
                    // PDF с описанием и Excel для ленты чата.
                    let chat_header: Vec<String> =
                        chat::HEADER.iter().map(|s| s.to_string()).collect();
                    let chat_rows = self.chat_grid.rows.clone();
                    self.export_row(
                        ui,
                        &workspace::damage_out(),
                        "чат",
                        "Чат",
                        "Лента чата из выбранной записи: каналы, авторы и реплики.",
                        &chat_header,
                        &chat_rows,
                    );
                });
                ui.add_space(6.0);
                // Разбор чата уже загружен выше; на всякий случай — без
                // паники:unwrap здесь обрушил бы всё окно.
                let Some(log) = self.chat.as_ref() else {
                    return;
                };
                let mut clicked = None;
                let dds_root = workspace::project_root().join("assets/smileys/База Смайликов");
                let animation_time = ui.ctx().input(|input| input.time);
                let mut animated = false;
                egui::ScrollArea::vertical()
                    .max_height(520.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if indices.is_empty() {
                            ui.label(RichText::new("Сообщений по фильтру нет.").color(MUTED));
                        }
                        for &i in &indices {
                            let Some(m) = log.messages.get(i) else {
                                continue;
                            };
                            let label = chat::channel_label(&m.kind, &m.channel, &aliases);
                            let author = if m.author.is_empty() {
                                "?"
                            } else {
                                m.author.as_str()
                            };
                            let parts = chat::display_parts(
                                &m.text,
                                &self.chat_emotes,
                                &self.chat_faces,
                                self.chat_show_markup,
                            );
                            let mut hint = chat::channel_info(&m.kind, &m.channel, &aliases);
                            hint.push_str("\n\n");
                            hint.push_str(&chat::set_info(&m.emotion));
                            if let Some(f) = chat::face_hint(&m.text, &self.chat_faces) {
                                hint.push_str("\n\n");
                                hint.push_str(&f);
                            }
                            if let Some(e) = chat::marker_hint(&m.text, &self.chat_emotes) {
                                hint.push_str("\n\n");
                                hint.push_str(&e);
                            }

                            let row = ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(chat::format_time_msk(&m.time, chat_start)).color(ACCENT));
                                ui.label(RichText::new("│").color(MUTED));
                                ui.label(RichText::new(&label).color(MUTED));
                                ui.label(RichText::new("│").color(MUTED));
                                ui.label(RichText::new(author).strong());
                                ui.label(RichText::new(":").color(MUTED));
                                for part in parts {
                                    match part {
                                        chat::ChatPart::Text(text) => { ui.label(text); }
                                        chat::ChatPart::Face { set, index } => {
                                            let Some(face) = self.chat_faces.iter().find(|f| f.set == set && f.index == index) else {
                                                ui.label(format!("[смайл {}:{}]", set, index));
                                                continue;
                                            };
                                            let start = face.frame.parse::<usize>().unwrap_or(0);
                                            let frames = face.frames.parse::<usize>().unwrap_or(1).max(1);
                                            let frame = chat::animation_frame(face, animation_time);
                                            let path = dds_root.join(format!("emotions{}.dds", set));
                                            if let Some(texture) = self.icon_textures.tile(ui.ctx(), &path, 32, frame) {
                                                ui.add(egui::Image::new((texture.id(), Vec2::splat(24.0)))
                                                    .fit_to_exact_size(Vec2::splat(24.0)))
                                                    .on_hover_text(format!("{} · кадр {} из {}", face.name, frame - start + 1, frames));
                                                animated |= frames > 1;
                                            } else {
                                                ui.label(format!("[{}]", face.name))
                                                    .on_hover_text("Не удалось загрузить игровой DDS-атлас смайлов.");
                                            }
                                        }
                                    }
                                }
                            });
                            let response = ui
                                .interact(row.response.rect, ui.scope_id().with(("chat-message", i)), egui::Sense::click())
                                .on_hover_text(hint);
                            if self.chat_sel == Some(i) {
                                ui.painter().rect_stroke(
                                    row.response.rect,
                                    egui::CornerRadius::same(3),
                                    egui::Stroke::new(1.0, ACCENT),
                                    egui::StrokeKind::Inside,
                                );
                            }
                            if response.clicked() {
                                clicked = Some(i);
                            }
                        }
                    });
                if animated {
                    ui.ctx().request_repaint_after(Duration::from_millis(80));
                }
                if let Some(i) = clicked {
                    self.chat_sel = Some(i);
                }
            });
        }

        if let Some(i) = self.chat_sel {
            if let Some(m) = self.chat.as_ref().and_then(|l| l.messages.get(i)) {
                Self::card(ui, "Выбранное сообщение", |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(chat::format_time_msk(&m.time, chat_start)).color(ACCENT));
                        ui.label(
                            RichText::new(chat::channel_label(&m.kind, &m.channel, &aliases))
                                .color(MUTED),
                        );
                        ui.label(RichText::new(format!("id {}", m.id)).color(MUTED));
                        ui.label(RichText::new(format!("@ {}", m.offset)).color(MUTED));
                    });
                    ui.label(RichText::new(&m.author).strong().color(HEADING));
                    let parts = chat::display_parts(
                        &m.text,
                        &self.chat_emotes,
                        &self.chat_faces,
                        self.chat_show_markup,
                    );
                    let dds_root = workspace::project_root().join("assets/smileys/База Смайликов");
                    let animation_time = ui.ctx().input(|input| input.time);
                    let mut animated = false;
                    ui.horizontal_wrapped(|ui| {
                        for part in parts {
                            match part {
                                chat::ChatPart::Text(text) => { ui.label(text); }
                                chat::ChatPart::Face { set, index } => {
                                    let Some(face) = self.chat_faces.iter().find(|f| f.set == set && f.index == index) else {
                                        ui.label(format!("[смайл {}:{}]", set, index));
                                        continue;
                                    };
                                    let start = face.frame.parse::<usize>().unwrap_or(0);
                                    let frames = face.frames.parse::<usize>().unwrap_or(1).max(1);
                                    let frame = chat::animation_frame(face, animation_time);
                                    let path = dds_root.join(format!("emotions{}.dds", set));
                                    if let Some(texture) = self.icon_textures.tile(ui.ctx(), &path, 32, frame) {
                                        ui.add(egui::Image::new((texture.id(), Vec2::splat(32.0))).fit_to_exact_size(Vec2::splat(32.0)))
                                            .on_hover_text(format!("{} · кадр {} из {}", face.name, frame - start + 1, frames));
                                        animated |= frames > 1;
                                    } else {
                                        ui.label(format!("{} {}", face.glyph, face.name));
                                    }
                                }
                            }
                        }
                    });
                    if animated {
                        ui.ctx().request_repaint_after(Duration::from_millis(80));
                    }
                    if let Some(hint) = chat::face_hint(&m.text, &self.chat_faces) {
                        ui.label(RichText::new(hint).small().color(MUTED));
                    }
                    if let Some(hint) = chat::marker_hint(&m.text, &self.chat_emotes) {
                        ui.label(RichText::new(hint).small().color(MUTED));
                    }
                });
            }
        }

        Self::card(ui, "Смайлы, действия и каналы", |ui| {
            ui.label(
                RichText::new(
                    "Чат-смайл на проводе: <PUA E000..E3FF><0><set:index>. \
                     PUA — только заглушка editbox; смайл задаёт пара <0><set:index>.",
                )
                .small()
                .color(MUTED),
            );
            ui.collapsing(
                format!(
                    "Смайлы чата: {} (наборы из Surfaces\\InGame\\Emotions<set>.txt)",
                    self.chat_faces.len()
                ),
                |ui| {
                    for set in 0..=31u32 {
                        let list: Vec<&chat::Face> =
                            self.chat_faces.iter().filter(|f| f.set == set).collect();
                        if list.is_empty() {
                            continue;
                        }
                        ui.collapsing(format!("набор {}: {}", set, list.len()), |ui| {
                            ui.horizontal_wrapped(|ui| {
                                for f in list {
                                    let label = if f.glyph.is_empty() {
                                        f.name.clone()
                                    } else {
                                        format!("{} {}", f.glyph, f.name)
                                    };
                                    ui.label(RichText::new(label).small())
                                        .on_hover_text(format!(
                                            "{}:{}\n{}\nкадр {}, кадров {}\n{}",
                                            f.set, f.index, f.status, f.frame, f.frames, f.source
                                        ));
                                }
                            });
                        });
                    }
                },
            );
            ui.label(
                RichText::new(
                    "FaceCmd_NN — действия персонажа, не чат-смайлы. Это отдельная таблица.",
                )
                .small()
                .color(MUTED),
            );
            ui.collapsing(
                format!(
                    "Действия персонажа: {} (названия из игры)",
                    self.chat_emotes.len()
                ),
                |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for e in &self.chat_emotes {
                            ui.label(RichText::new(format!("{} {}", e.glyph, e.name)))
                                .on_hover_text(format!("{}\n{}: {}", e.status, e.marker, e.source));
                        }
                    });
                },
            );
            ui.collapsing(
                "Названия каналов из локализации (ID не привязаны)",
                |ui| {
                    for (prefix, name) in chat::channel_reference() {
                        if prefix.is_empty() {
                            ui.label(RichText::new(format!("без префикса — {}", name)).small());
                        } else {
                            ui.label(RichText::new(format!("{} — {}", prefix, name)).small());
                        }
                    }
                },
            );
        });

        self.log_ui(ui);
    }

    fn game_assets_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "▧",
            "Игровые ресурсы",
            "Поиск по именам из игровых iconlist и просмотр соответствующей ячейки DDS-атласа. Индекс — координата в таблице, это не обещает сетевой ID предмета или навыка.",
        );
        let categories = iconlists::categories();
        if categories.is_empty() {
            ui.label(RichText::new("Каталоги игровых иконок не загружены.").color(WARN));
            return;
        }
        if self.icon_category >= categories.len() {
            self.icon_category = 0;
        }
        ui.horizontal_wrapped(|ui| {
            for (i, category) in categories.iter().enumerate() {
                if ui.selectable_label(self.icon_category == i, category.title).clicked() {
                    self.icon_category = i;
                    self.icon_page = 0;
                    self.icon_textures.clear_tiles();
                }
            }
        });
        let category = &categories[self.icon_category];
        ui.horizontal(|ui| {
            ui.label("Поиск по имени");
            let response = ui.add(egui::TextEdit::singleline(&mut self.icon_query).hint_text("часть названия…").desired_width(300.0));
            if response.changed() {
                self.icon_page = 0;
            }
            if ui.button("Очистить").clicked() {
                self.icon_query.clear();
                self.icon_page = 0;
            }
        });
        let matches = category.search(&self.icon_query);
        let page_size = 160usize;
        let pages = matches.len().div_ceil(page_size).max(1);
        self.icon_page = self.icon_page.min(pages - 1);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("{} совпадений · плитка {}×{} · сетка {}×{}", matches.len(), category.tile, category.tile, category.columns, category.rows)).color(MUTED));
            if ui.button("←").clicked() && self.icon_page > 0 { self.icon_page -= 1; }
            ui.label(format!("страница {} / {}", self.icon_page + 1, pages));
            if ui.button("→").clicked() && self.icon_page + 1 < pages { self.icon_page += 1; }
        });
        ui.label(RichText::new("Порядок имён сопоставлен с координатами по индексу списка и ширине атласа. Некоторые плитки навыков показывают в подсказке непроверенные кандидаты из skills.db; это строковые совпадения имён ресурсов, не подтверждённая связь ID → UI-иконка.").small().color(MUTED));
        let root = workspace::project_root();
        let dds = category.dds_path(&root);
        let start = self.icon_page * page_size;
        let end = (start + page_size).min(matches.len());
        egui::ScrollArea::vertical().max_height(640.0).show(ui, |ui| {
            egui::Grid::new(("game-icon-grid", category.key)).num_columns(8).spacing([8.0, 8.0]).show(ui, |ui| {
                for (position, &index) in matches[start..end].iter().enumerate() {
                    if let Some(entry) = category.entry(index) {
                        ui.vertical(|ui| {
                            let coordinate = category.coordinates(index);
                            if let Some(texture) = self.icon_textures.tile(ui.ctx(), &dds, category.tile, index) {
                                ui.add(egui::Image::new((texture.id(), Vec2::splat(48.0))).fit_to_exact_size(Vec2::splat(48.0)));
                            } else {
                                ui.label(RichText::new("DDS нет").color(WARN));
                            }
                            let mut tooltip = format!("{} · индекс {} · колонка {}, строка {}\n{}", category.key, index, coordinate.0, coordinate.1, dds.display());
                            if category.key == "skill" {
                                if let Some(candidates) = self.skill_icon_candidates.get(&index) {
                                    tooltip.push_str("\n\nКАНДИДАТЫ из локального skills.db — не подтверждённая привязка:");
                                    for candidate in candidates {
                                        tooltip.push_str(&format!(
                                            "\nID {} · {}\nресурс: {} ({})\nправило: {}",
                                            candidate.id,
                                            if candidate.name.is_empty() { "имя не найдено" } else { &candidate.name },
                                            candidate.resource,
                                            candidate.pack,
                                            candidate.basis,
                                        ));
                                    }
                                    ui.label(RichText::new(format!("ID-кандидатов: {}", candidates.len())).small().color(WARN));
                                }
                            }
                            ui.label(RichText::new(&entry.name).small().strong()).on_hover_text(tooltip);
                        });
                    }
                    if (position + 1) % 8 == 0 { ui.end_row(); }
                }
            });
        });

        // ── Смайлики ────────────────────────────────────────────────────
        Self::card(ui, "Смайлики", |ui| {
            if self.chat_faces.is_empty() {
                ui.label(RichText::new("Таблица смайлов не загружена.").small().color(MUTED));
                return;
            }
            let mut sets: Vec<u32> = self.chat_faces.iter().map(|f| f.set).collect();
            sets.sort_unstable();
            sets.dedup();
            if !sets.contains(&self.icon_smiley_set) {
                self.icon_smiley_set = sets.first().copied().unwrap_or(0);
            }
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Набор").small().color(MUTED));
                for set in &sets {
                    if ui
                        .selectable_label(self.icon_smiley_set == *set, format!("набор {}", set))
                        .clicked()
                    {
                        self.icon_smiley_set = *set;
                        self.icon_textures.clear_tiles();
                    }
                }
            });
            ui.add_space(4.0);
            let path = workspace::project_root()
                .join("assets/smileys/База Смайликов")
                .join(format!("emotions{}.dds", self.icon_smiley_set));
            let faces: Vec<&chat::Face> = self
                .chat_faces
                .iter()
                .filter(|f| f.set == self.icon_smiley_set)
                .collect();
            ui.label(
                RichText::new(format!("{} смайлов · {}", faces.len(), path.display()))
                    .small()
                    .color(MUTED),
            );
            ui.add_space(4.0);
            egui::ScrollArea::vertical()
                .id_salt("smiley_atlas")
                .max_height(420.0)
                .show(ui, |ui| {
                    egui::Grid::new("smiley_atlas_grid")
                        .num_columns(8)
                        .spacing([10.0, 8.0])
                        .show(ui, |ui| {
                            for (n, face) in faces.iter().enumerate() {
                                ui.vertical(|ui| {
                                    let frame = face.frame.parse::<usize>().unwrap_or(0);
                                    if let Some(texture) =
                                        self.icon_textures.tile(ui.ctx(), &path, 32, frame)
                                    {
                                        ui.add(
                                            egui::Image::new((texture.id(), Vec2::splat(32.0)))
                                                .fit_to_exact_size(Vec2::splat(32.0)),
                                        );
                                    } else {
                                        ui.label(RichText::new("DDS нет").small().color(WARN));
                                    }
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&face.name).size(FS_TINY),
                                        )
                                        .truncate(),
                                    )
                                    .on_hover_text(format!(
                                        "набор {} · индекс {}\nкадров: {}\n{}",
                                        face.set, face.index, face.frames, face.source
                                    ));
                                });
                                if (n + 1) % 8 == 0 {
                                    ui.end_row();
                                }
                            }
                        });
                });
        });
    }

    /// Постоянная база: накопленные данные и происхождение каждого значения.
    ///
    /// Главное здесь — не сами числа, а то, откуда они взялись: у каждого
    /// наблюдения есть парсер, запись, пакет GNET и смещение в потоке.
    fn base_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "◈",
            "База",
            "Накопительная база персонажей из клана, поля зрения, чата и снимков клиента. \
             Несопоставленные имена не получают выдуманный ID.",
        );

        // База могла не открыться: SQLite может отсутствовать в системе.
        let (path, counts, catalog_counts, catalog_error) = match self.base_store.as_ref() {
            Some(store) => {
                let c = store.counts().unwrap_or((0, 0, 0, 0, 0));
                match store.catalog_counts() {
                    Ok(catalogs) => (
                        store.path().display().to_string(),
                        Some(c),
                        Some(catalogs),
                        None,
                    ),
                    Err(e) => (store.path().display().to_string(), Some(c), None, Some(e)),
                }
            }
            None => (String::new(), None, None, None),
        };
        if let Some(e) = catalog_error {
            self.say(format!("не удалось прочитать справочники: {}", e));
        }

        let mut rebuild = false;
        let mut reload = false;
        let mut open = false;

        Self::card(ui, "Хранилище", |ui| {
            // Шапка: заметная иконка, название и путь к базе с размером.
            ui.horizontal(|ui| {
                egui::Frame::new()
                    .fill(TILE)
                    .corner_radius(R_CTRL)
                    .inner_margin(egui::Margin::symmetric(12, 8))
                    .stroke(Stroke::new(1.0, CARD_BORDER))
                    .show(ui, |ui| {
                        ui.label(RichText::new("◈").size(FS_TITLE + 4.0).color(ACCENT));
                    });
                ui.add_space(6.0);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Общая база PWtool")
                            .size(FS_CARD_TITLE)
                            .strong()
                            .color(HEADING),
                    );
                    let size = fs::metadata(&path)
                        .map(|m| fmt::bytes(m.len()))
                        .unwrap_or_default();
                    ui.add(
                        egui::Label::new(
                            RichText::new(if size.is_empty() {
                                path.clone()
                            } else {
                                format!("{} · {}", path, size)
                            })
                            .small()
                            .color(MUTED),
                        )
                        .truncate(),
                    )
                    .on_hover_text(&path);
                });
            });
            ui.add_space(8.0);
            if counts.is_none() {
                ui.label(
                    RichText::new(
                        "SQLite в системе недоступен — база работает в режиме CSV. \
                         Происхождение значений в этом режиме не собирается.",
                    )
                    .small()
                    .color(WARN),
                );
            } else if let Some((chars, guilds, facts, obs, sessions)) = counts {
                let n = |v: usize| v.to_string();
                Self::nav_group(ui, "Данные");
                Self::tiles_row(
                    ui,
                    &[
                        (&n(chars), "персонажей", ACCENT),
                        (&n(guilds), "гильдий", GOOD),
                        (&n(facts), "фактов", WARN),
                        (&n(obs), "наблюдений", ACCENT),
                        (&n(sessions), "записей", MUTED),
                    ],
                );
                if let Some((skills, skill_strings, skill_names, monsters)) = catalog_counts {
                    let numbers = [
                        skills.to_string(),
                        skill_strings.to_string(),
                        skill_names.to_string(),
                        monsters.to_string(),
                    ];
                    Self::nav_group(ui, "Справочники");
                    Self::tiles_row(
                        ui,
                        &[
                            (&numbers[0], "умений", ACCENT),
                            (&numbers[1], "строк локализации", MUTED),
                            (&numbers[2], "подписей умений", WARN),
                            (&numbers[3], "монстров", GOOD),
                        ],
                    );
                }
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let primary = egui::Button::new(
                    RichText::new("⟳  пересобрать").strong().color(HEADING),
                )
                .fill(mix(TILE, ACCENT, 0.18))
                .stroke(Stroke::new(1.0, tint(ACCENT, 120)))
                .corner_radius(R_CTRL);
                if ui
                    .add(primary)
                    .on_hover_text(
                        "Заново собрать сводные данные из всех сохранённых записей и снимков. \
                         Записи и каталоги не удаляются.",
                    )
                    .clicked()
                {
                    rebuild = true;
                }
                if ui.button("обновить").clicked() {
                    reload = true;
                }
                if ui.button("открыть папку").clicked() {
                    open = true;
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Заново формируются персонажи, гильдии и наблюдения. Исходные записи, \
                     каталоги умений и монстров и исключённые ID сохраняются.",
                )
                .small()
                .color(MUTED),
            );
        });

        if rebuild {
            match db::rebuild_from_recordings() {
                Ok((merge, count)) => {
                    self.database = db::Database::load();
                    self.base_store = crate::base::Base::open(&db::ensure_dir()).ok();
                    self.base_searched = false;
                    self.say(format!(
                        "база пересобрана по {} записям: {}",
                        count,
                        merge.summary()
                    ));
                }
                Err(e) => self.say(format!("не удалось пересобрать базу: {}", e)),
            }
        }
        if reload {
            self.database = db::Database::load();
            self.base_store = crate::base::Base::open(&db::ensure_dir()).ok();
            self.base_searched = false;
            self.say("база перечитана с диска");
        }
        if open {
            match actions::open_folder(&db::ensure_dir()) {
                Ok(()) => self.say("открыта папка общей базы"),
                Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
            }
        }

        let mut pick_merge_databases = false;
        let mut pick_merge_records = false;
        let mut pick_merge_destination = false;
        let mut start_merge = false;
        let mut open_merge_result = false;
        Self::card(ui, "Объединить базы игроков", |ui| {
            ui.label(
                RichText::new(
                    "Выберите базы pwtool.db и/или папки записей. Источники останутся без изменений; \
                     можно выбрать отдельные записи или папку с ними. Будет создана отдельная \
                     объединённая база с отчётом о конфликтах.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .button(format!("базы SQLite · {}", self.merge_database_files.len()))
                    .clicked()
                {
                    pick_merge_databases = true;
                }
                if ui
                    .button(format!("папки записей · {}", self.merge_record_dirs.len()))
                    .clicked()
                {
                    pick_merge_records = true;
                }
                if !self.merge_database_files.is_empty()
                    && ui.small_button("очистить базы").clicked()
                {
                    self.merge_database_files.clear();
                }
                if !self.merge_record_dirs.is_empty() && ui.small_button("очистить папки").clicked()
                {
                    self.merge_record_dirs.clear();
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(format!("Результат: {}", self.merge_output_parent.display()))
                        .small()
                        .color(MUTED),
                );
                if ui.button("выбрать папку результата").clicked() {
                    pick_merge_destination = true;
                }
            });
            ui.add_space(4.0);
            let has_sources =
                !self.merge_database_files.is_empty() || !self.merge_record_dirs.is_empty();
            if ui
                .add_enabled(
                    has_sources && counts.is_some(),
                    egui::Button::new("создать объединённую базу"),
                )
                .clicked()
            {
                start_merge = true;
            }
            if let Some((output_dir, report_path, summary)) = &self.merge_result {
                ui.separator();
                ui.label(RichText::new("Последний результат").color(GOOD));
                ui.label(RichText::new(output_dir.display().to_string()).small());
                ui.label(RichText::new(summary).small().color(MUTED));
                ui.label(RichText::new(report_path).small().color(MUTED));
                if ui.button("открыть папку результата").clicked() {
                    open_merge_result = true;
                }
            }
        });
        if open_merge_result {
            if let Some((output_dir, _, _)) = &self.merge_result {
                match actions::open_folder(output_dir) {
                    Ok(()) => self.say("открыта папка объединённой базы"),
                    Err(error) => self.say(format!("не удалось открыть папку: {}", error)),
                }
            }
        }
        if pick_merge_databases {
            if let Some(paths) = rfd::FileDialog::new()
                .add_filter("Базы SQLite", &["db"])
                .pick_files()
            {
                self.merge_database_files = paths;
            }
        }
        if pick_merge_records {
            if let Some(paths) = rfd::FileDialog::new().pick_folders() {
                self.merge_record_dirs = paths;
            }
        }
        if pick_merge_destination {
            let dialog = rfd::FileDialog::new();
            let dialog = if self.merge_output_parent.is_dir() {
                dialog.set_directory(&self.merge_output_parent)
            } else {
                dialog
            };
            if let Some(path) = dialog.pick_folder() {
                self.merge_output_parent = path;
            }
        }
        if start_merge {
            self.start_database_merge();
        }

        // Что показать.
        let mut view = self.base_view;
        Self::card(ui, "Что показать", |ui| {
            ui.horizontal_wrapped(|ui| {
                for v in [
                    BaseView::Observations,
                    BaseView::Characters,
                    BaseView::WeeklyMerit,
                    BaseView::WeeklyUnity,
                    BaseView::Candidates,
                    BaseView::Guilds,
                    BaseView::GuildEvents,
                    BaseView::Diplomacy,
                    BaseView::Facts,
                ] {
                    let active = view == v;
                    let b = egui::Button::new(RichText::new(v.title()).small().color(if active {
                        ACCENT
                    } else {
                        MUTED
                    }))
                    .fill(if active { tint(ACCENT, 34) } else { TILE })
                    .stroke(Stroke::new(
                        1.0,
                        if active {
                            tint(ACCENT, 120)
                        } else {
                            CARD_BORDER
                        },
                    ))
                    .corner_radius(R_CTRL);
                    if ui.add(b).clicked() {
                        view = v;
                    }
                }
            });
        });
        self.base_view = view;

        // Поиск значения: откуда оно взялось.
        if view == BaseView::Observations {
            let mut run = false;
            Self::card(ui, "Откуда взялось значение", |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("найти").color(MUTED));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.base_query)
                            .desired_width(260.0)
                            .hint_text("имя, число, навык…"),
                    );
                    if ui.button("найти").clicked() {
                        run = true;
                    }
                    if !self.base_query.is_empty() && ui.button("очистить").clicked() {
                        self.base_query.clear();
                        run = true;
                    }
                });
                ui.add_space(4.0);
                ui.label(
                    RichText::new(
                        "Наблюдения хранят каждое поле отдельной строкой вместе с пакетом и \
                         смещением-источником. Это журнал происхождения, а не сводная таблица.",
                    )
                    .small()
                    .color(MUTED),
                );
                if ui.button("показать персонажей одной строкой").clicked()
                {
                    view = BaseView::Characters;
                }
            });
            if run {
                self.base_searched = true;
            }
        }
        self.base_view = view;

        let weekly_result: Result<Vec<db::WeeklyMeritRow>, String> =
            if view == BaseView::WeeklyMerit {
                match self.base_store.as_ref() {
                    Some(store) => db::weekly_merit(store),
                    None => Err("Постоянная база не открыта.".into()),
                }
            } else {
                Ok(Vec::new())
            };
        let unity_result: Result<Vec<db::WeeklyGuildUnityRow>, String> =
            if view == BaseView::WeeklyUnity {
                match self.base_store.as_ref() {
                    Some(store) => db::weekly_guild_unity(store),
                    None => Err("Постоянная база не открыта.".into()),
                }
            } else {
                Ok(Vec::new())
            };
        let week_dates_result: Result<Vec<i64>, String> = match view {
            BaseView::WeeklyMerit => weekly_result
                .as_ref()
                .map(|rows| rows.iter().map(|row| row.week_start_day).collect())
                .map_err(|error| error.clone()),
            BaseView::WeeklyUnity => unity_result
                .as_ref()
                .map(|rows| rows.iter().map(|row| row.week_start_day).collect())
                .map_err(|error| error.clone()),
            _ => Ok(Vec::new()),
        };
        // Текущий день — точка отсчёта для недели и месяца по умолчанию.
        let current_day = {
            let (year, month, day, _, _, _) = crate::time::parts(crate::time::now_unix());
            crate::time::days_from_civil(year, month, day)
        };
        // Месячный режим есть только у единства: недельная доблесть
        // остаётся помесячной, как и была.
        let month_mode =
            view == BaseView::WeeklyUnity && self.base_unity_period == UnityPeriod::Month;
        if matches!(view, BaseView::WeeklyMerit | BaseView::WeeklyUnity) {
            match week_dates_result.as_ref() {
                Ok(weeks) => {
                    let default_week = weeks
                        .iter()
                        .copied()
                        .max()
                        .unwrap_or_else(|| week_start_day(current_day));
                    let mut selected_week = self.base_week_start_day.unwrap_or(default_week);
                    // Месяц по умолчанию — тот, где были последние наблюдения:
                    // запись может начаться в прошлой неделе, и её дни
                    // относятся к этому месяцу.
                    let mut selected_month = self.base_unity_month.unwrap_or_else(|| {
                        let day = latest_unity_day(unity_result.as_ref().ok().map(Vec::as_slice))
                            .unwrap_or(default_week);
                        let (year, month, _) = crate::time::civil_from_days(day);
                        (year, month)
                    });
                    Self::card(ui, "Период", |ui| {
                        if view == BaseView::WeeklyUnity {
                            ui.horizontal_wrapped(|ui| {
                                for period in [UnityPeriod::Week, UnityPeriod::Month] {
                                    let active = self.base_unity_period == period;
                                    let button = egui::Button::new(
                                        RichText::new(period.title()).small().color(if active {
                                            ACCENT
                                        } else {
                                            MUTED
                                        }),
                                    )
                                    .fill(if active { tint(ACCENT, 34) } else { TILE })
                                    .stroke(Stroke::new(
                                        1.0,
                                        if active {
                                            tint(ACCENT, 120)
                                        } else {
                                            CARD_BORDER
                                        },
                                    ))
                                    .corner_radius(R_CTRL);
                                    if ui.add(button).clicked() {
                                        self.base_unity_period = period;
                                    }
                                }
                            });
                            ui.add_space(6.0);
                        }
                        if month_mode {
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("← Месяц").clicked() {
                                    selected_month =
                                        shift_month(selected_month.0, selected_month.1, -1);
                                }
                                ui.label(
                                    RichText::new(month_label(selected_month.0, selected_month.1))
                                        .strong()
                                        .color(ACCENT),
                                );
                                if ui.button("Месяц →").clicked() {
                                    selected_month =
                                        shift_month(selected_month.0, selected_month.1, 1);
                                }
                            });
                            ui.label(
                                RichText::new(
                                    "Сводка за месяц: недели месяца по колонкам, значение — \
                                     последнее наблюдение недели. График показывает выбранную \
                                     гильдию.",
                                )
                                .small()
                                .color(MUTED),
                            );
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("← Неделя").clicked() {
                                    selected_week -= 7;
                                }
                                ui.label(
                                    RichText::new(week_label(selected_week))
                                        .strong()
                                        .color(ACCENT),
                                );
                                if ui.button("Неделя →").clicked() {
                                    selected_week += 7;
                                }
                            });
                            let explanation = if view == BaseView::WeeklyUnity {
                                "Рейтинг за неделю с понедельника по воскресенье; показано \
                                 последнее записанное значение каждого дня."
                            } else {
                                "Неделя начинается в понедельник. Начальное значение — 0; \
                                 в ячейках показано последнее наблюдение за день."
                            };
                            ui.label(RichText::new(explanation).small().color(MUTED));
                        }
                    });
                    self.base_week_start_day = Some(selected_week);
                    self.base_unity_month = Some(selected_month);
                }
                Err(error) => {
                    let metric = if view == BaseView::WeeklyUnity {
                        "рейтинга единства"
                    } else {
                        "недельной доблести"
                    };
                    ui.colored_label(
                        Color32::LIGHT_RED,
                        format!("Не удалось загрузить {metric}: {error}"),
                    );
                }
            }
        }

        // Содержимое выбранного вида.
        let weekly_rows = weekly_result.as_ref().map(Vec::as_slice).unwrap_or(&[]);
        let unity_rows = unity_result.as_ref().map(Vec::as_slice).unwrap_or(&[]);
        // Сводка за месяц: недели месяца и значения гильдий по ним.
        let monthly_result: Result<db::MonthlyGuildUnity, String> = if month_mode {
            match self.base_store.as_ref() {
                Some(store) => {
                    let (year, month) = self.base_unity_month.unwrap_or_else(|| {
                        let (year, month, _) = crate::time::civil_from_days(current_day);
                        (year, month)
                    });
                    db::monthly_guild_unity(store, year, month)
                }
                None => Err("Постоянная база не открыта.".into()),
            }
        } else {
            Ok(db::MonthlyGuildUnity::default())
        };
        let mut table_error = weekly_result.is_err() || unity_result.is_err() || monthly_result.is_err();
        let (header, rows, keys) = match self.base_table(
            view,
            weekly_rows,
            unity_rows,
            monthly_result.as_ref().ok(),
        ) {
            Ok(table) => table,
            Err(error) => {
                table_error = true;
                ui.colored_label(
                    Color32::LIGHT_RED,
                    format!("Не удалось загрузить таблицу базы: {error}"),
                );
                (Vec::new(), Vec::new(), Vec::new())
            }
        };
        self.base_keys = keys;
        self.base_grid.set_rows(header, rows);
        if self.base_grid.rows.is_empty() {
            if !table_error {
                ui.add_space(6.0);
                let empty_message = match view {
                    BaseView::WeeklyUnity => {
                        "Недельных наблюдений пока нет. Пересоберите базу, чтобы загрузить \
                         рейтинг из уже разобранных таблиц гильдий."
                    }
                    BaseView::WeeklyMerit => "В этой неделе пока нет записей доблести.",
                    _ => "В базе пока нет данных этого вида.",
                };
                ui.label(RichText::new(empty_message).small().color(MUTED));
            }
        } else {
            ui.add_space(10.0);
            // Слева — перечень персонажей, справа — таблица и история.
            //
            // Перечень интерактивный: выбранный персонаж показывает свою
            // историю рядом с таблицей, а строка таблицы — свой объект.
            let characters = self
                .base_store
                .as_ref()
                .map(|store| {
                    store
                        .characters()
                        .unwrap_or_default()
                        .values()
                        .map(|character| (character.id, character.nickname.clone()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let mut character_filter = self.base_character_filter.clone();
            let mut selected_character = self.base_character;
            // Выгрузка текущего вида базы: PDF с описанием, Excel и CSV.
            let base_header = self.base_grid.header.clone();
            let base_rows = self.base_grid.rows.clone();
            self.export_row(
                ui,
                &workspace::reports_dir(),
                "база",
                "База PWtool",
                "Наблюдения базы: значения, источники и происхождение.",
                &base_header,
                &base_rows,
            );
            let mut card_tab = self.base_card_tab;
            let App {
                base_grid,
                base_store,
                base_keys,
                ..
            } = self;
            ui.horizontal_top(|ui| {
                ui.vertical(|ui| {
                    ui.set_min_width(240.0);
                    Self::base_character_list(
                        ui,
                        &characters,
                        &mut character_filter,
                        &mut selected_character,
                    );
                });
                ui.vertical(|ui| {
                    // Один фильтр на любую таблицу базы: ищет по всем колонкам —
                    // ID персонажа, ник, ID гильдии, название, значения полей.
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("поиск").small().color(MUTED));
                        ui.add(
                            egui::TextEdit::singleline(&mut base_grid.filter)
                                .hint_text("ID, ник, гильдия, значение…")
                                .desired_width(300.0),
                        );
                        if !base_grid.filter.is_empty() && ui.small_button("×").clicked() {
                            base_grid.filter.clear();
                        }
                    });
                    ui.add_space(6.0);
                    Self::show_grid(ui, base_grid, "base_grid");
                    // График месяца: рейтинг единства выбранной гильдии.
                    if month_mode {
                        if let Some(monthly) = monthly_result.as_ref().ok() {
                            let picked = crate::gridlogic::selected_key(base_keys, base_grid.selected);
                            let guild = picked
                                .and_then(|(_, key)| key.parse::<u32>().ok())
                                .and_then(|id| {
                                    monthly.guilds.iter().find(|row| row.guild_id == id)
                                })
                                .or_else(|| monthly.guilds.first());
                            if let Some(guild) = guild {
                                ui.add_space(10.0);
                                Self::card(ui, "Единство за месяц", |ui| {
                                    ui.label(
                                        RichText::new(format!(
                                            "{} · ID {}",
                                            guild.guild_name, guild.guild_id
                                        ))
                                        .strong()
                                        .color(ACCENT),
                                    );
                                    ui.add_space(4.0);
                                    Self::unity_chart(ui, &monthly.weeks, &guild.weekly);
                                });
                            }
                        }
                    }
                    // История выбранного объекта: все его наблюдения из всех
                    // записей. Это и есть «происхождение значения» — не одна
                    // строка, а весь след, который оставил объект.
                    //
                    // Выделение — это индекс исходной строки (до фильтра и
                    // сортировки), и `base_keys` записан в том же порядке,
                    // поэтому ключ достаётся верно при любом виде таблицы.
                    let picked = match selected_character {
                        Some(id) => Some(("character".to_string(), id.to_string())),
                        None => crate::gridlogic::selected_key(base_keys, base_grid.selected),
                    };
                    if let Some((entity, key)) = picked {
                        let hist = base_store
                            .as_ref()
                            .and_then(|b| b.observations_of(&entity, &key).ok())
                            .unwrap_or_default();
                        ui.add_space(10.0);
                        Self::card(ui, "Карточка объекта", |ui| {
                            // Вкладки режут наблюдения по смыслу поля: широкий
                            // список в одной колонке иначе теряется.
                            ui.horizontal_wrapped(|ui| {
                                for (i, name) in ["личность", "клан", "предметы", "урон", "чат"]
                                    .iter()
                                    .enumerate()
                                {
                                    let on = card_tab == i;
                                    let b = egui::Button::new(
                                        RichText::new(*name)
                                            .small()
                                            .color(if on { HEADING } else { MUTED }),
                                    )
                                    .fill(if on { TILE } else { CARD })
                                    .corner_radius(R_CTRL);
                                    if ui.add(b).clicked() {
                                        card_tab = i;
                                    }
                                }
                            });
                            ui.add_space(6.0);
                            let needles: &[&str] = match card_tab {
                                1 => &["клан", "гильд", "faction", "guild"],
                                2 => &["предмет", "item", "экип", "equip"],
                                3 => &["урон", "damage", "удар"],
                                4 => &["чат", "chat"],
                                _ => &[],
                            };
                            let shown: Vec<_> = hist
                                .iter()
                                .filter(|r| {
                                    needles.is_empty()
                                        || needles.iter().any(|n| {
                                            r.observation.field.to_lowercase().contains(n)
                                        })
                                })
                                .collect();
                            ui.label(
                                RichText::new(format!(
                                    "{}:{} — наблюдений: {} (показано {})",
                                    entity,
                                    key,
                                    hist.len(),
                                    shown.len()
                                ))
                                .small()
                                .color(MUTED),
                            );
                            ui.add_space(6.0);
                            if shown.is_empty() {
                                ui.label(
                                    RichText::new("По этому объекту наблюдений нет.")
                                        .small()
                                        .color(MUTED),
                                );
                            } else {
                                // История одной таблицей: все наблюдения объекта
                                // из всех записей, с источником и файлом.
                                egui::ScrollArea::vertical()
                                    .id_salt("base_history")
                                    .max_height(340.0)
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        egui::Grid::new("base_history_grid")
                                            .striped(true)
                                            .num_columns(4)
                                            .spacing([14.0, 3.0])
                                            .show(ui, |ui| {
                                                for name in ["поле", "значение", "запись", "файл"] {
                                                    ui.label(
                                                        RichText::new(name)
                                                            .small()
                                                            .strong()
                                                            .color(MUTED),
                                                    );
                                                }
                                                ui.end_row();
                                                for r in shown.iter().take(500) {
                                                    ui.label(
                                                        RichText::new(&r.observation.field)
                                                            .small()
                                                            .strong()
                                                            .color(ACCENT),
                                                    );
                                                    ui.label(
                                                        RichText::new(&r.observation.value).small(),
                                                    );
                                                    ui.label(
                                                        RichText::new(&r.session)
                                                            .small()
                                                            .color(MUTED),
                                                    );
                                                    let file = Path::new(&r.path)
                                                        .file_name()
                                                        .map(|n| n.to_string_lossy().into_owned())
                                                        .unwrap_or_else(|| r.path.clone());
                                                    ui.add(
                                                        egui::Label::new(
                                                            RichText::new(file)
                                                                .small()
                                                                .color(FAINT),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(&r.path);
                                                    ui.end_row();
                                                }
                                            });
                                    });
                                if shown.len() > 500 {
                                    ui.label(
                                        RichText::new(format!("…и ещё {}", shown.len() - 500))
                                            .small()
                                            .color(FAINT),
                                    );
                                }
                            }
                        });
                    }
                });
            });
            self.base_character = selected_character;
            self.base_character_filter = character_filter;
            self.base_card_tab = card_tab;
        }
    }

    /// Перечень персонажей слева от таблицы.
    ///
    /// Список интерактивный: выбранный персонаж показывает свою историю
    /// в карточке «История объекта», а повторный щелчок снимает выбор.
    fn base_character_list(
        ui: &mut egui::Ui,
        characters: &[(u32, String)],
        filter: &mut String,
        selected: &mut Option<u32>,
    ) {
        Self::card(ui, "Персонажи", |ui| {
            ui.add(
                egui::TextEdit::singleline(filter)
                    .desired_width(ui.available_width().min(230.0))
                    .hint_text("имя или ID"),
            );
            ui.add_space(6.0);
            let needle = filter.trim().to_lowercase();
            let mut shown = 0usize;
            egui::ScrollArea::vertical()
                .id_salt("base_character_list")
                .max_height(520.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    for (id, nickname) in characters {
                        if !needle.is_empty()
                            && !nickname.to_lowercase().contains(&needle)
                            && !id.to_string().contains(&needle)
                        {
                            continue;
                        }
                        shown += 1;
                        let is_selected = *selected == Some(*id);
                        let label = if nickname.is_empty() {
                            format!("{id}")
                        } else {
                            format!("{id}  {nickname}")
                        };
                        if ui
                            .selectable_label(is_selected, label)
                            .on_hover_text(format!("ID {id}"))
                            .clicked()
                        {
                            *selected = if is_selected { None } else { Some(*id) };
                        }
                    }
                });
            if shown == 0 {
                ui.label(RichText::new("Никого не нашлось.").small().color(MUTED));
            } else {
                ui.label(
                    RichText::new(format!("персонажей: {shown}"))
                        .small()
                        .color(FAINT),
                );
            }
        });
    }

    /// График рейтинга единства по неделям месяца.
    ///
    /// Точки — недельные значения гильдии, линия соединяет те недели, где
    /// значение было записано. Пустые недели остаются разрывом: дорисовывать
    /// их было бы значило выдумать данные.
    fn unity_chart(ui: &mut egui::Ui, weeks: &[i64], values: &[Option<u64>]) {
        let font = FontId::proportional(FS_TINY);
        let height = 190.0;
        let width = ui.available_width().max(260.0);
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
        let painter = ui.painter();
        painter.rect_filled(rect, R_CTRL, TILE);
        painter.rect_stroke(
            rect,
            R_CTRL,
            Stroke::new(1.0, CARD_BORDER),
            egui::StrokeKind::Middle,
        );
        if weeks.is_empty() {
            return;
        }
        let present: Vec<u64> = values.iter().filter_map(|value| *value).collect();
        let (low, high) = match (present.iter().min(), present.iter().max()) {
            (Some(low), Some(high)) => (*low, *high),
            _ => (0, 1),
        };
        let (low, high) = if low == high {
            (low.saturating_sub(1), high.saturating_add(1))
        } else {
            (low, high)
        };
        let plot = egui::Rect::from_min_max(
            egui::pos2(rect.left() + 54.0, rect.top() + 14.0),
            egui::pos2(rect.right() - 14.0, rect.bottom() - 26.0),
        );
        let count = weeks.len();
        let step = if count > 1 {
            plot.width() / (count - 1) as f32
        } else {
            0.0
        };
        let span = (high - low).max(1) as f32;
        let value_y = |value: u64| -> f32 {
            let ratio = (value as f32 - low as f32) / span;
            plot.bottom() - ratio * plot.height()
        };
        // Сетка и подписи значений по вертикали.
        for step_index in 0..=2u32 {
            let ratio = step_index as f32 / 2.0;
            let y = plot.bottom() - ratio * plot.height();
            painter.hline(
                egui::Rangef::new(plot.left(), plot.right()),
                y,
                Stroke::new(1.0, CARD_BORDER),
            );
            let value = low as f64 + ratio as f64 * (high - low) as f64;
            painter.text(
                egui::pos2(plot.left() - 6.0, y),
                Align2::RIGHT_CENTER,
                format!("{value:.0}"),
                font.clone(),
                MUTED,
            );
        }
        painter.vline(
            plot.left(),
            egui::Rangef::new(plot.top(), plot.bottom()),
            Stroke::new(1.0, CARD_BORDER),
        );
        // Подписи недель под графиком.
        for (index, start) in weeks.iter().enumerate() {
            let (_, month, day) = crate::time::civil_from_days(*start);
            painter.text(
                egui::pos2(plot.left() + step * index as f32, plot.bottom() + 4.0),
                Align2::CENTER_TOP,
                format!("{:02}.{:02}", day, month),
                font.clone(),
                FAINT,
            );
        }
        // Линия и точки значений.
        let mut previous: Option<egui::Pos2> = None;
        for (index, value) in values.iter().enumerate() {
            let Some(value) = value else {
                previous = None;
                continue;
            };
            let x = plot.left() + step * index as f32;
            let y = value_y(*value);
            let point = egui::pos2(x, y);
            if let Some(from) = previous {
                painter.line_segment([from, point], Stroke::new(1.8, ACCENT));
            }
            painter.circle_filled(point, 3.2, ACCENT);
            painter.text(
                egui::pos2(x, y - 8.0),
                Align2::CENTER_BOTTOM,
                value.to_string(),
                font.clone(),
                TEXT,
            );
            previous = Some(point);
        }
    }

    /// Данные выбранного вида базы: заголовок, строки и ключи объектов.
    ///
    /// Ключи идут в том же порядке, что и строки: по выбранной строке
    /// можно показать всю историю объекта.
    fn base_table(
        &self,
        view: BaseView,
        weekly_rows: &[db::WeeklyMeritRow],
        unity_rows: &[db::WeeklyGuildUnityRow],
        monthly: Option<&db::MonthlyGuildUnity>,
    ) -> Result<(Vec<String>, Vec<Vec<String>>, Vec<(String, String)>), String> {
        let Some(store) = self.base_store.as_ref() else {
            return Ok((Vec::new(), Vec::new(), Vec::new()));
        };
        let table = match view {
            BaseView::Observations => {
                let rows = if !self.base_query.trim().is_empty() && self.base_searched {
                    store
                        .search_value(self.base_query.trim(), 2000)
                        .unwrap_or_default()
                } else {
                    store.observations_all(2000).unwrap_or_default()
                };
                let header = vec![
                    "объект".into(),
                    "поле".into(),
                    "значение".into(),
                    "парсер".into(),
                    "поток".into(),
                    "пакет".into(),
                    "смещение".into(),
                    "запись".into(),
                    "файл".into(),
                ];
                let keys: Vec<(String, String)> = rows
                    .iter()
                    .map(|r| {
                        (
                            r.observation.entity.clone(),
                            r.observation.entity_key.clone(),
                        )
                    })
                    .collect();
                let data = rows
                    .iter()
                    .map(|r| {
                        let o = &r.observation;
                        vec![
                            format!("{}:{}", o.entity, o.entity_key),
                            o.field.clone(),
                            observation_display_value(o),
                            o.parser.clone(),
                            o.stream.clone(),
                            o.packet_id
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "—".into()),
                            o.offset
                                .map(|p| p.to_string())
                                .unwrap_or_else(|| "—".into()),
                            r.session.clone(),
                            Path::new(&r.path)
                                .file_name()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_else(|| r.path.clone()),
                        ]
                    })
                    .collect();
                (header, data, keys)
            }
            BaseView::Characters => {
                let map = store.characters()?;
                let nickname_history = store.character_nickname_history()?;
                let fields = store.character_field_values()?;
                let candidates = store.character_candidates()?;
                // Чем подтверждена связь персонажа с сущностями из таблиц.
                let match_links = store.character_links()?;
                let mut profiles = BTreeMap::<u32, BTreeMap<String, Vec<String>>>::new();
                for field in fields {
                    let values = profiles
                        .entry(field.character_id)
                        .or_default()
                        .entry(field.field)
                        .or_default();
                    if values.last() != Some(&field.value) {
                        values.push(field.value);
                    }
                }
                let header = vec![
                    "id".into(),
                    "никнейм".into(),
                    "класс".into(),
                    "клан".into(),
                    "гильдия ID".into(),
                    "уровень".into(),
                    "должность".into(),
                    "доблесть".into(),
                    "история никнеймов".into(),
                    "история класса".into(),
                    "история клана".into(),
                    "история гильдии ID".into(),
                    "HP".into(),
                    "макс. HP".into(),
                    "защита".into(),
                    "маг. защита".into(),
                    "ПА".into(),
                    "ПЗ".into(),
                    "другие показатели".into(),
                    "записей".into(),
                    "сопоставление ID".into(),
                    "прошлые ники".into(),
                    "прошлые классы".into(),
                ];
                let mut data = Vec::new();
                let mut keys = Vec::new();
                for character in map.values() {
                    let profile = profiles.get(&character.id);
                    let empty_profile = BTreeMap::new();
                    let profile = profile.unwrap_or(&empty_profile);
                    let nickname = profile_latest(profile, &["Никнейм"])
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| character.nickname.clone());
                    let class = profile_latest(profile, &["Класс"])
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| character.class.clone());
                    let clan = profile_latest(profile, &["Клан"])
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| character.clan.clone());
                    let guild_id = profile_latest(profile, &["Гильдия ID", "ID гильдии"])
                        .filter(|value| !value.is_empty())
                        .or_else(|| character.guild_id.map(|id| id.to_string()))
                        .unwrap_or_default();
                    let level = profile_latest(profile, &["Уровень"])
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| character.level.clone());
                    let post = profile_latest(profile, &["Должность"])
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| character.post.clone());
                    let merit = profile_latest(profile, &["Доблесть"])
                        .filter(|value| !value.is_empty())
                        .unwrap_or_else(|| character.merit.clone());
                    let nicknames = nickname_history
                        .get(&character.id)
                        .into_iter()
                        .flatten()
                        .filter(|value| *value != &nickname)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    data.push(vec![
                        character.id.to_string(),
                        nickname.clone(),
                        class.clone(),
                        clan.clone(),
                        if guild_id.is_empty() { "—".into() } else { guild_id.clone() },
                        level,
                        post,
                        merit,
                        nicknames,
                        profile_history(profile, &["Класс"], &class),
                        profile_history(profile, &["Клан"], &clan),
                        profile_history(profile, &["Гильдия ID", "ID гильдии"], &guild_id),
                        profile_metric(profile, &["HP", "Здоровье"]),
                        profile_metric(profile, &["Макс. HP", "Макс HP"]),
                        profile_metric(profile, &["Защита", "Физ. защита", "Физическая защита"]),
                        profile_metric(
                            profile,
                            &["Маг. защита", "Магическая защита", "Маг.Защита"],
                        ),
                        profile_metric(profile, &["ПА"]),
                        profile_metric(profile, &["ПЗ"]),
                        profile_other_metrics(profile),
                        character.seen.to_string(),
                        match_links.get(&character.id).map(match_link_text).unwrap_or_else(
                            || "только по составу записи".to_string(),
                        ),
                        character.previous_nickname.clone(),
                        character.previous_class.clone(),
                    ]);
                    keys.push(("character".into(), character.id.to_string()));
                }
                for (name, sources, sessions) in candidates {
                    data.push(vec![
                        "не установлен".into(),
                        name.clone(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        "—".into(),
                        sessions.to_string(),
                        format!("ID не определён; источники: {sources}"),
                    ]);
                    keys.push(("character_candidate".into(), name));
                }
                (header, data, keys)
            }
            BaseView::WeeklyMerit => {
                let selected_week = self.base_week_start_day.unwrap_or_else(|| {
                    let (year, month, day, _, _, _) = crate::time::parts(crate::time::now_unix());
                    week_start_day(crate::time::days_from_civil(year, month, day))
                });
                let header = vec![
                    "id".into(),
                    "никнейм".into(),
                    "старт недели".into(),
                    "пн".into(),
                    "вт".into(),
                    "ср".into(),
                    "чт".into(),
                    "пт".into(),
                    "сб".into(),
                    "вс".into(),
                    "последнее значение".into(),
                    "прирост от 0".into(),
                ];
                let rows: Vec<_> = weekly_rows
                    .iter()
                    .filter(|row| row.week_start_day == selected_week)
                    .collect();
                let data = rows
                    .iter()
                    .map(|row| {
                        let latest = row.daily.iter().rev().find_map(|value| *value);
                        let mut values = vec![
                            row.character_id.to_string(),
                            row.nickname.clone(),
                            "0".into(),
                        ];
                        values.extend(row.daily.iter().map(|value| {
                            value.map(|n| n.to_string()).unwrap_or_else(|| "—".into())
                        }));
                        values.push(
                            latest
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "—".into()),
                        );
                        values.push(
                            latest
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "0".into()),
                        );
                        values
                    })
                    .collect();
                let keys = rows
                    .iter()
                    .map(|row| ("character".into(), row.character_id.to_string()))
                    .collect();
                (header, data, keys)
            }
            BaseView::WeeklyUnity => {
                // Месячный режим: недели месяца по колонкам, значение —
                // последнее наблюдение недели.
                if let Some(monthly) = monthly {
                    let mut header = vec!["id гильдии".into(), "гильдия".into()];
                    for start in &monthly.weeks {
                        let (_, month, day) = crate::time::civil_from_days(*start);
                        header.push(format!("{:02}.{:02}", day, month));
                    }
                    header.push("последнее".into());
                    header.push("изменение".into());
                    let data = monthly
                        .guilds
                        .iter()
                        .map(|row| {
                            let mut values = vec![row.guild_id.to_string(), row.guild_name.clone()];
                            values.extend(row.weekly.iter().map(|value| {
                                value.map(|n| n.to_string()).unwrap_or_else(|| "—".into())
                            }));
                            values.push(
                                row.last()
                                    .map(|value| value.to_string())
                                    .unwrap_or_else(|| "—".into()),
                            );
                            values.push(match row.change() {
                                Some(change) if change > 0 => format!("+{change}"),
                                Some(change) => change.to_string(),
                                None => "—".into(),
                            });
                            values
                        })
                        .collect();
                    let keys = monthly
                        .guilds
                        .iter()
                        .map(|row| ("guild".into(), row.guild_id.to_string()))
                        .collect();
                    return Ok((header, data, keys));
                }
                let selected_week = self.base_week_start_day.unwrap_or_else(|| {
                    let (year, month, day, _, _, _) = crate::time::parts(crate::time::now_unix());
                    week_start_day(crate::time::days_from_civil(year, month, day))
                });
                let header = vec![
                    "id гильдии".into(),
                    "гильдия".into(),
                    "пн".into(),
                    "вт".into(),
                    "ср".into(),
                    "чт".into(),
                    "пт".into(),
                    "сб".into(),
                    "вс".into(),
                    "последнее значение недели".into(),
                ];
                let rows: Vec<_> = unity_rows
                    .iter()
                    .filter(|row| row.week_start_day == selected_week)
                    .collect();
                let data = rows
                    .iter()
                    .map(|row| {
                        let latest = row.daily.iter().rev().find_map(|value| *value);
                        let mut values = vec![row.guild_id.to_string(), row.guild_name.clone()];
                        values.extend(row.daily.iter().map(|value| {
                            value.map(|n| n.to_string()).unwrap_or_else(|| "—".into())
                        }));
                        values.push(
                            latest
                                .map(|value| value.to_string())
                                .unwrap_or_else(|| "—".into()),
                        );
                        values
                    })
                    .collect();
                let keys = rows
                    .iter()
                    .map(|row| ("guild".into(), row.guild_id.to_string()))
                    .collect();
                (header, data, keys)
            }
            BaseView::Candidates => {
                let candidates = store.character_candidates().unwrap_or_default();
                let header = vec!["имя".into(), "источники".into(), "записей".into()];
                let data: Vec<Vec<String>> = candidates
                    .iter()
                    .map(|(name, sources, sessions)| {
                        vec![name.clone(), sources.clone(), sessions.to_string()]
                    })
                    .collect();
                let keys = candidates
                    .iter()
                    .map(|(name, _, _)| ("character_candidate".into(), name.clone()))
                    .collect();
                (header, data, keys)
            }
            BaseView::Guilds => {
                let map = store.guilds()?;
                let observations = store.guild_unity_observations()?;
                let mut unity_ratings = BTreeMap::new();
                for observation in observations {
                    unity_ratings.insert(observation.guild_id, observation.value);
                }
                // История названий: гильдия могла переименоваться.
                let mut name_history: BTreeMap<u32, Vec<String>> = BTreeMap::new();
                for (guild_id, field, value) in store.guild_field_values()? {
                    if field != "Название" {
                        continue;
                    }
                    let list = name_history.entry(guild_id).or_default();
                    if list.last() != Some(&value) {
                        list.push(value);
                    }
                }
                let header = vec![
                    "id".into(),
                    "название".into(),
                    "история названий".into(),
                    "участников".into(),
                    "рейтинг единства (последняя запись)".into(),
                    "иконка (кадр DDS)".into(),
                ];
                let data = map
                    .values()
                    .map(|g| {
                        let old_names = name_history
                            .get(&g.id)
                            .map(|values| {
                                values
                                    .iter()
                                    .filter(|value| *value != &g.name)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            })
                            .unwrap_or_default();
                        vec![
                            g.id.to_string(),
                            g.name.clone(),
                            old_names,
                            g.members.clone(),
                            unity_ratings
                                .get(&g.id)
                                .cloned()
                                .unwrap_or_else(|| "—".into()),
                            g.icon.clone(),
                        ]
                    })
                    .collect();
                let keys = map
                    .values()
                    .map(|guild| ("guild".into(), guild.id.to_string()))
                    .collect();
                (header, data, keys)
            }
            BaseView::GuildEvents => {
                let guilds = store.guilds().unwrap_or_default();
                let rows = store.guild_events().unwrap_or_default();
                let header = vec![
                    "запись".into(),
                    "персонаж".into(),
                    "второй".into(),
                    "гильдия".into(),
                    "событие".into(),
                    "тип".into(),
                    "ник".into(),
                ];
                let data = rows
                    .iter()
                    .map(|e| {
                        let name = guilds
                            .get(&e.guild_id)
                            .map(|g| g.name.clone())
                            .unwrap_or_default();
                        vec![
                            e.session.clone(),
                            e.character_id.to_string(),
                            e.second_id.to_string(),
                            format!("{} {}", e.guild_id, name).trim().to_string(),
                            e.event.to_string(),
                            e.kind.to_string(),
                            e.nickname.clone(),
                        ]
                    })
                    .collect();
                let keys = rows
                    .iter()
                    .map(|e| ("character".into(), e.character_id.to_string()))
                    .collect();
                (header, data, keys)
            }
            BaseView::Diplomacy => {
                let rows = store.diplomacy().unwrap_or_default();
                let header = vec![
                    "запись".into(),
                    "номер".into(),
                    "вид".into(),
                    "значение".into(),
                    "гильдия".into(),
                ];
                let data = rows
                    .iter()
                    .map(|d| {
                        vec![
                            d.session.clone(),
                            d.number.to_string(),
                            d.kind.to_string(),
                            d.value.to_string(),
                            d.guild_name.clone(),
                        ]
                    })
                    .collect();
                let keys = rows
                    .iter()
                    .map(|d| ("guild".into(), d.value.to_string()))
                    .collect();
                (header, data, keys)
            }
            BaseView::Facts => {
                let map = store.facts().unwrap_or_default();
                let header = vec![
                    "вид".into(),
                    "ключ".into(),
                    "значение".into(),
                    "единица".into(),
                    "записей".into(),
                ];
                let data = map
                    .values()
                    .map(|f| {
                        vec![
                            f.kind.clone(),
                            f.key.clone(),
                            f.value.to_string(),
                            f.unit.clone(),
                            f.seen.to_string(),
                        ]
                    })
                    .collect();
                (header, data, Vec::new())
            }
        };
        Ok(table)
    }

    /// Логи игрового клиента: журналы `element\logs` и бои `userdata\FightStat`.
    /// Только чтение: ничего не пишем в папку игры и не трогаем процесс.
    fn client_logs_ui(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "▤",
            "Логи клиента",
            "Журналы elementclient (EC_64, Tasks, debugchat) и боевая статистика FightStat. Это логи клиента, а не серверный протокол.",
        );
        self.client.ensure();

        let Some(dir) = self.client.dir.clone() else {
            let missing = self.render_client_missing(ui);
            self.log_ui(ui);
            if let Some(path) = missing {
                let cand = clientlogs::ClientDir {
                    element: PathBuf::from(path.trim()),
                    origin: "указан вручную".into(),
                };
                if clientlogs::detect_from_path(&cand.element).is_some() {
                    self.client.set_dir(cand);
                    self.say("папка клиента сохранена");
                } else {
                    self.say("в этой папке нет ни logs, ни userdata\\FightStat");
                }
            }
            return;
        };

        Self::card(ui, "Источник", |ui| {
            ui.horizontal_wrapped(|ui| {
                Self::pill(ui, "только чтение", GOOD);
                ui.label(RichText::new(dir.element.display().to_string()).color(HEADING));
                ui.label(
                    RichText::new(format!("({})", dir.origin))
                        .small()
                        .color(MUTED),
                );
            });
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("обновить список").clicked() {
                    self.client.refresh();
                }
                if ui.button("найти заново").clicked() {
                    self.client.detect();
                }
                if ui.button("открыть папку").clicked() {
                    match clientlogs::open_in_explorer(&dir) {
                        Ok(()) => self.say("открыта папка клиента"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                ui.separator();
                ui.label(RichText::new("следить за файлом").color(MUTED));
                ui.checkbox(&mut self.client.follow, "");
                ui.label(RichText::new("хвост, КБ:").color(MUTED));
                let old = self.client.limit_kb;
                ui.add(
                    egui::DragValue::new(&mut self.client.limit_kb)
                        .range(16..=8192)
                        .speed(16.0),
                );
                if self.client.limit_kb != old {
                    self.client.reload();
                }
            });
            ui.add_space(2.0);
            ui.label(
                RichText::new(
                    "Файлы открываются с общим доступом: клиент продолжает писать, \
                     мы читаем только хвост. В папку игры ничего не пишется.",
                )
                .small()
                .color(MUTED),
            );
        });

        // Список источников слева, содержимое справа.
        let mut picked = None;
        let mut refresh = false;
        let mut snapshot = false;
        let mut export = false;

        let fight_view = self.client.fight.is_some()
            && self
                .client
                .selected()
                .is_some_and(|s| s.kind == clientlogs::Kind::FightStat);

        Self::card(ui, "Журналы и бои клиента", |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Поиск:").color(MUTED));
                let w = (ui.available_width() - 240.0).max(120.0);
                ui.add_sized(
                    [w, 24.0],
                    egui::TextEdit::singleline(&mut self.client.filter)
                        .hint_text("фильтр по строке"),
                );
                if ui.button("сбросить").clicked() {
                    self.client.filter.clear();
                }
                if ui.button("перечитать").clicked() {
                    refresh = true;
                }
            });
            ui.add_space(6.0);
            if self.client.sources.is_empty() {
                ui.label(RichText::new("в папке клиента нет журналов и боёв").color(WARN));
                return;
            }
            let list = self.client.sources.clone();
            egui::ScrollArea::vertical()
                .max_height(220.0)
                .show(ui, |ui| {
                    for (i, s) in list.iter().enumerate() {
                        let selected = self.client.sel == Some(i);
                        let label = format!(
                            "{}  {}  {}",
                            s.kind.label(),
                            s.title,
                            clientlogs::humans(s.size)
                        );
                        if ui.selectable_label(selected, label).clicked() {
                            picked = Some(i);
                        }
                    }
                });
        });

        let (visible_text, visible_total, visible_cut) = self.client.visible(800);
        let info = self.client.info.clone();
        let source_title = self
            .client
            .selected()
            .map(|s| s.title.clone())
            .unwrap_or_default();

        if fight_view {
            let Some(log) = self.client.fight.clone() else {
                return;
            };
            let player = self
                .client
                .selected()
                .and_then(|s| s.path.file_stem())
                .and_then(|n| n.to_str())
                .and_then(|n| n.parse::<u32>().ok());
            let raw = self.client.text.clone();
            let mut rows = Vec::new();
            let mut total = 0u64;
            let mut hits = 0u64;
            let mut count = 0usize;
            for rec in &log.records {
                for m in &rec.monsters {
                    total += m.total;
                    hits += m.hits;
                    count += 1;
                    rows.push(vec![
                        crate::time::format_datetime(rec.time),
                        rec.location.clone(),
                        format!("{} (ID {})", m.name, m.id),
                        m.total.to_string(),
                        m.hits.to_string(),
                        m.max.to_string(),
                        m.skills.len().to_string(),
                    ]);
                }
            }
            let header: Vec<String> = [
                "ВРЕМЯ",
                "ЛОКАЦИЯ",
                "МОНСТР",
                "УРОН",
                "УДАРОВ",
                "МАКС.",
                "НАВЫКОВ",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            self.client_grid.set_rows(header, rows);
            let summary = format!(
                "Боёв: {} · монстров: {} · урон: {} · ударов: {} · версия {} · игрок {}",
                log.records.len(),
                count,
                crate::fmt::num(total),
                crate::fmt::num(hits),
                log.version,
                player.map(|m| m.to_string()).unwrap_or_else(|| "—".into()),
            );
            let rest = log.rest_lines;

            let card_msg = Self::card(
                ui,
                &format!("Содержимое: {}", source_title),
                |ui| {
                    let mut snap = false;
                    let mut exp = false;
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("сделать снимок").clicked() {
                            snap = true;
                        }
                        if ui.button("в список разборов (CSV)").clicked() {
                            exp = true;
                        }
                        ui.label(RichText::new(&info).small().color(MUTED));
                    });
                    if snap {
                        snapshot = true;
                    }
                    if exp {
                        export = true;
                    }
                    ui.add_space(4.0);
                    ui.label(RichText::new(&summary).color(ACCENT));
                    ui.add_space(4.0);
                    let msg = Self::grid_settings_panel(
                        ui,
                        &mut self.client_grid,
                        "grid_clientlogs",
                        &mut self.client_grid_settings,
                        &workspace::table_layout_file(),
                    );
                    Self::show_grid(ui, &mut self.client_grid, "grid_clientlogs");
                    ui.collapsing(
                        format!("Не разобрано строк: {} (вклад других игроков и т.п.)", rest),
                        |ui| {
                            let mut raw = raw.clone();
                            egui::ScrollArea::vertical()
                                .max_height(200.0)
                                .show(ui, |ui| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut raw)
                                            .desired_rows(10)
                                            .clip_text(true)
                                            .interactive(false),
                                    );
                                });
                        },
                    );
                    msg
                },
            );
            if let Some(m) = card_msg {
                self.say(m);
            }
        } else {
            let shown_text = visible_text.clone();
            let total = visible_total;
            let cut = visible_cut;
            Self::card(
                ui,
                &format!("Содержимое: {}", source_title),
                |ui| {
                    let mut snap = false;
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("сделать снимок").clicked() {
                            snap = true;
                        }
                        ui.label(RichText::new(&info).small().color(MUTED));
                    });
                    if snap {
                        snapshot = true;
                    }
                    if cut {
                        ui.label(
                            RichText::new(format!(
                                "показаны последние {} строк из {}",
                                total, total
                            ))
                            .small()
                            .color(MUTED),
                        );
                    }
                    let mut shown = shown_text.clone();
                    ui.add_space(2.0);
                    egui::ScrollArea::vertical()
                        .max_height(460.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::TextEdit::multiline(&mut shown)
                                    .desired_rows(22)
                                    .clip_text(true)
                                    .interactive(false),
                            );
                        });
                },
            );
        }

        if refresh {
            self.client.reload();
        }
        if let Some(i) = picked {
            self.client.select(i);
        }

        if snapshot {
            match self.client.snapshot() {
                Ok(p) => {
                    self.say(format!("снимок лога: {}", p.display()));
                    self.refresh_reports(Some(&p));
                }
                Err(e) => self.say(format!("не удалось снять лог: {}", e)),
            }
        }
        if export {
            match self
                .client
                .export_fights(&self.monsters, &crate::characters::Book::load())
            {
                Ok(p) => {
                    self.saved_report(&p, "бои клиента");
                    self.refresh_reports(Some(&p));
                }
                Err(e) => self.say(format!("не удалось выгрузить бои: {}", e)),
            }
        }

        Self::card(
            ui,
            "Что это даёт и чего не даёт",
            |ui| {
                ui.label(
                    RichText::new(
                        "Полезно: FightStat подтверждает ID и имена монстров и суммы урона, \
                     Tasks.log — названия заданий, debugchat — текст чата. \
                     Это проверка и дополнение к разбору трафика.\n\
                     Не даёт: серверных команд и событий других игроков — их клиент не получает. \
                     Полный поток, адресованный клиенту, пишет pwcap (покрытие 99.6–100%).",
                    )
                    .color(MUTED),
                );
                ui.add_space(3.0);
                ui.label(
                RichText::new(
                    "debugchat_*.log появляется только после `d dumpchatlog` или bDumpChatLog=1; \
                     s2ccmd.log пишет лишь необработанные команды и обычно пуст.",
                )
                .small()
                .color(MUTED),
            );
            },
        );

        self.log_ui(ui);
    }

    /// Экран «клиент не найден»: ручной путь + автопоиск.
    /// Возвращает введённый путь, если пользователь нажал Enter.
    fn render_client_missing(&mut self, ui: &mut egui::Ui) -> Option<String> {
        let mut manual = self.client_missing.clone();
        let mut submit = None;
        Self::card(ui, "Клиент не найден", |ui| {
            ui.label(
                RichText::new(
                    "Не нашли папку element. Запустите игру (найдём по процессу), \
                     укажите путь вручную или задайте PWTOOL_CLIENT_DIR.",
                )
                .color(WARN),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Папка element:").color(MUTED));
                let w = (ui.available_width() - 220.0).max(160.0);
                let resp = ui.add_sized(
                    [w, 26.0],
                    egui::TextEdit::singleline(&mut manual)
                        .hint_text("Y:\\PW\\Perfect World\\element"),
                );
                if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    submit = Some(manual.trim().to_string());
                }
                if ui.button("найти автоматически").clicked() {
                    self.client.detect();
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Путь запоминается в {}",
                    clientlogs::setting_path().display()
                ))
                .small()
                .color(MUTED),
            );
        });
        self.client_missing = manual;
        submit
    }

    /// Все готовые разборы в одном месте. Список строится прямо из файлов
    /// PWtool\, поэтому новые отчёты не нужно добавлять вручную.
    /// Панель всех разборов. Вызывается с универсальной страницы.
    fn reports_panel(&mut self, ui: &mut egui::Ui) {
        enum View {
            None,
            Text(String),
            Table {
                header: Vec<String>,
                rows: Vec<Vec<String>>,
                truncated: bool,
            },
            Pdf,
            Error(String),
        }

        Self::card(ui, "Список разборов", |ui| {
            ui.label(
                RichText::new(
                    "Новые разборы появляются здесь сразу после сохранения. Ничего не нужно искать по папкам — список пересобирается из файлов.",
                )
                .small()
                .color(MUTED),
            );
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button("обновить список").clicked() {
                    let selected_path = self
                        .report_sel
                        .and_then(|i| self.reports.get(i))
                        .map(|r| r.path.clone());
                    self.refresh_reports(selected_path.as_deref());
                    self.say(format!("разборов в списке: {}", self.reports.len()));
                }
                if ui.button("папка Разбор боя").clicked() {
                    match actions::open_folder(&workspace::ensure_dir(&workspace::damage_out())) {
                        Ok(()) => self.say("открыта папка Разбор боя"),
                        Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                    }
                }
                ui.label(RichText::new("Тип:").color(MUTED));
                let mut picked = self.report_kind.clone();
                egui::ComboBox::from_id_salt("report_kind")
                    .width(100.0)
                    .selected_text(&picked)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut picked, "все".into(), "все");
                        ui.selectable_value(&mut picked, "MD".into(), "MD");
                        ui.selectable_value(&mut picked, "CSV".into(), "CSV");
                        ui.selectable_value(&mut picked, "PDF".into(), "PDF");
                    });
                if picked != self.report_kind {
                    self.report_kind = picked;
                }
                ui.label(RichText::new("Поиск:").color(MUTED));
                ui.add_sized(
                    [240.0, 24.0],
                    egui::TextEdit::singleline(&mut self.report_filter)
                        .hint_text("название, папка ..."),
                );
                Self::pill(ui, &format!("разборов: {}", self.reports.len()), ACCENT);
            });
        });

        let needle = self.report_filter.trim().to_lowercase();
        let kind = self.report_kind.clone();
        let indices: Vec<usize> = self
            .reports
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if kind != "все" && r.kind.label() != kind {
                    return false;
                }
                needle.is_empty()
                    || format!("{} {} {}", r.name, r.source, r.brief)
                        .to_lowercase()
                        .contains(&needle)
            })
            .map(|(i, _)| i)
            .collect();

        Self::card(ui, "Файлы", |ui| {
            let mut clicked = None;
            egui::ScrollArea::vertical()
                .max_height(320.0)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if indices.is_empty() {
                        Self::empty_state(
                            ui,
                            "▧",
                            "Разборов нет",
                            "Сохраните разбор на шагах «История», «Бой» или «Чат» — \
                             файл появится здесь сразу.",
                        );
                    }
                    for i in &indices {
                        let r = &self.reports[*i];
                        let selected = self.report_sel == Some(*i);
                        // Строка-списком: слева значок типа, потом имя,
                        // справа — папка, размер и время.
                        let (rect, resp) = ui.allocate_exact_size(
                            Vec2::new(ui.available_width(), 30.0),
                            egui::Sense::click(),
                        );
                        let fill = if selected {
                            tint(ACCENT, 38)
                        } else if resp.hovered() {
                            TILE_HOVER
                        } else {
                            Color32::TRANSPARENT
                        };
                        ui.painter().rect_filled(rect, R_CTRL, fill);
                        let kind_color = match r.kind {
                            reports::Kind::Markdown => ACCENT,
                            reports::Kind::Csv => GOOD,
                            reports::Kind::Pdf => BAD,
                        };
                        let mid = rect.center().y;
                        let font = FontId::proportional(FS_BODY);
                        let small = FontId::proportional(FS_TINY);
                        ui.painter().text(
                            rect.min + Vec2::new(8.0, mid),
                            Align2::LEFT_CENTER,
                            r.kind.icon(),
                            FontId::proportional(FS_BODY),
                            kind_color,
                        );
                        ui.painter().text(
                            rect.min + Vec2::new(28.0, mid),
                            Align2::LEFT_CENTER,
                            r.name.clone(),
                            font.clone(),
                            if selected { HEADING } else { TEXT },
                        );
                        let right = format!(
                            "{} · {} · {} КБ",
                            r.source,
                            time::format_datetime(r.modified),
                            r.size / 1024
                        );
                        ui.painter().text(
                            egui::Pos2::new(rect.max.x - 10.0, mid),
                            Align2::RIGHT_CENTER,
                            right,
                            small,
                            FAINT,
                        );
                        if resp.clicked() {
                            clicked = Some(*i);
                        }
                        resp.on_hover_text(r.path.to_string_lossy());
                    }
                });
            if let Some(i) = clicked {
                self.report_sel = Some(i);
                self.report_preview = None;
            }
        });

        let selected_path = self
            .report_sel
            .and_then(|i| self.reports.get(i))
            .map(|r| r.path.clone());
        if let Some(path) = &selected_path {
            let stale = self
                .report_preview
                .as_ref()
                .map(|(loaded, _)| loaded != path)
                .unwrap_or(true);
            if stale {
                let loaded = reports::preview(path);
                self.report_preview = Some((path.clone(), loaded));
            }
        }

        // Копируем данные наружу: дальше нужны изменяемые поля настроек таблицы.
        let mut view = View::None;
        if let Some((_, result)) = &self.report_preview {
            match result {
                Ok(reports::Preview::Text(text)) => view = View::Text(text.clone()),
                Ok(reports::Preview::Table {
                    header,
                    rows,
                    truncated,
                }) => {
                    view = View::Table {
                        header: header.clone(),
                        rows: rows.clone(),
                        truncated: *truncated,
                    }
                }
                Ok(reports::Preview::Pdf) => view = View::Pdf,
                Err(e) => view = View::Error(e.clone()),
            }
        }

        if let Some(path) = &selected_path {
            Self::card(ui, "Выбранный разбор", |ui| {
                ui.horizontal_wrapped(|ui| {
                    if let Some(r) = self.report_sel.and_then(|i| self.reports.get(i)) {
                        Self::pill(ui, r.kind.label(), ACCENT);
                        ui.label(RichText::new(&r.name).strong().color(HEADING));
                        ui.label(RichText::new(&r.source).small().color(MUTED));
                        ui.label(RichText::new(&r.brief).small().color(MUTED));
                    }
                });
                ui.add_space(4.0);
                ui.label(RichText::new(path.to_string_lossy()).small().color(MUTED));
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("перечитать").clicked() {
                        self.report_preview = None;
                    }
                    if ui.button("открыть файл").clicked() {
                        match reports::open_external(path) {
                            Ok(()) => self.say(format!("открыт файл: {}", path.display())),
                            Err(e) => self.say(format!("не удалось открыть: {}", e)),
                        }
                    }
                    if ui.button("папка файла").clicked() {
                        match reports::open_folder(path) {
                            Ok(()) => self.say("открыта папка разбора"),
                            Err(e) => self.say(format!("не удалось открыть папку: {}", e)),
                        }
                    }
                    if path.extension().and_then(|s| s.to_str()) == Some("md")
                        && ui.button("сделать PDF").clicked()
                    {
                        match reports::export_pdf(path) {
                            Ok(p) => {
                                self.say(format!("PDF: {}", p.display()));
                                self.refresh_reports(Some(&p));
                            }
                            Err(e) => self.say(format!("PDF не сделан: {}", e)),
                        }
                    }
                });
            });

            match view {
                View::Text(text) => {
                    Self::card(ui, "Текст отчёта", |ui| {
                        egui::ScrollArea::vertical()
                            .max_height(560.0)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.label(RichText::new(text).monospace());
                            });
                    });
                }
                View::Table {
                    mut header,
                    mut rows,
                    truncated,
                } => {
                    format_entity_timestamps(path, &mut header, &mut rows);
                    self.report_grid.set_rows(header, rows);
                    Self::card(ui, "Таблица отчёта", |ui| {
                        if truncated {
                            ui.label(
                                RichText::new(
                                    "Показаны первые 20 000 строк; полный файл откройте внешней программой.",
                                )
                                .small()
                                .color(WARN),
                            );
                        }
                        if let Some(m) = Self::grid_settings_panel(
                            ui,
                            &mut self.report_grid,
                            "grid_reports",
                            &mut self.report_grid_settings,
                            &workspace::table_layout_file(),
                        ) {
                            self.say(m);
                        }
                        ui.add_space(8.0);
                        Self::show_grid(ui, &mut self.report_grid, "grid_reports");
                    });
                }
                View::Pdf => {
                    Self::card(ui, "PDF", |ui| {
                        ui.label(
                            "PDF показывается системным просмотрщиком: в PWtool нет внешних зависимостей для его отрисовки.",
                        );
                        if ui.button("открыть PDF").clicked() {
                            match reports::open_external(path) {
                                Ok(()) => self.say(format!("открыт PDF: {}", path.display())),
                                Err(e) => self.say(format!("не удалось открыть PDF: {}", e)),
                            }
                        }
                    });
                }
                View::Error(e) => {
                    Self::card(ui, "Не удалось прочитать", |ui| {
                        ui.label(RichText::new(e).color(WARN));
                        if ui.button("открыть внешней программой").clicked()
                        {
                            match reports::open_external(path) {
                                Ok(()) => self.say("файл открыт внешней программой"),
                                Err(err) => self.say(format!("не удалось открыть: {}", err)),
                            }
                        }
                    });
                }
                View::None => {}
            }
        } else {
            Self::card(ui, "Пока нечего показывать", |ui| {
                ui.label(
                    RichText::new(
                        "Запишите и расшифруйте бой, историю гильдии или чат — готовые отчёты появятся здесь сами.",
                    )
                    .color(MUTED),
                );
            });
        }

        self.log_ui(ui);
    }

    /// Полоски урона по навыкам.
    /// Покрытие справочника навыков по этой записи.
    fn skills_fit(a: &damage::Analysis, names: &skill_names::Book) -> dictfit::Fit {
        let ids: Vec<u32> = a
            .skills
            .iter()
            .map(|s| s.skill)
            .chain(a.incoming_skills.iter().map(|s| s.skill))
            .collect();
        dictfit::fit(ids, |id| names.lookup(id).is_some())
    }

    /// Покрытие справочника монстров по этой записи.
    ///
    /// Справочник монстров знает ID монстра, а не WID цели. Поэтому
    /// сначала по снимку клиента переводим WID в ID монстра, и уже его
    /// ищем в справочнике. Цели без снимка (WID неизвестен) не считаем:
    /// про них не известно ничего, и это не говорит о свежести словаря.
    fn monsters_fit(
        a: &damage::Analysis,
        wids: &monsters::WidMap,
        monsters: &monsters::Book,
    ) -> dictfit::Fit {
        let targets: Vec<u32> = a
            .targets
            .iter()
            .map(|t| t.target)
            .chain(a.incoming_sources.iter().map(|s| s.wid))
            .collect();
        let ids: Vec<u32> = targets
            .iter()
            .filter_map(|wid| wids.get(*wid))
            .filter(|e| {
                // Игрок в справочнике монстров не значит, что он монстр:
                // номер персонажа и номер монстра могут совпадать.
                crate::namespace::Namespace::from_runtime_kind(&e.kind)
                    != crate::namespace::Namespace::Character
            })
            .map(|e| e.id)
            .filter(|id| *id != 0)
            .collect();
        dictfit::fit(ids, |id| monsters.name(id).is_some())
    }

    fn damage_bars(ui: &mut egui::Ui, a: &damage::Analysis, names: &skill_names::Book) {
        let top: Vec<&damage::SkillStat> = a.skills.iter().take(8).collect();
        if top.is_empty() {
            ui.label(RichText::new("ударов не найдено").color(MUTED));
            return;
        }
        let font = ui.style().text_styles[&egui::TextStyle::Body].clone();
        let row_h = 26.0;
        let height = top.len() as f32 * row_h + 10.0;
        let width = ui.available_width();
        let (rect, _) = ui.allocate_exact_size(Vec2::new(width, height), egui::Sense::hover());
        let max = top.iter().map(|s| s.total).max().unwrap_or(1).max(1);
        let label_w = 150.0;
        let value_w = 150.0;
        let bar_w = (rect.width() - label_w - value_w).max(40.0);
        for (i, s) in top.iter().enumerate() {
            let y = rect.min.y + 6.0 + i as f32 * row_h;
            let mut name = names.label(s.skill);
            if name.chars().count() > 20 {
                name = name.chars().take(19).collect::<String>() + "…";
            }
            let label = format!("{}  ×{}", name, s.hits);
            ui.painter().text(
                egui::Pos2::new(rect.min.x, y + 3.0),
                egui::Align2::LEFT_TOP,
                label,
                font.clone(),
                datagrid::TEXT,
            );
            let w = bar_w * (s.total as f32 / max as f32);
            let bar = egui::Rect::from_min_size(
                egui::Pos2::new(rect.min.x + label_w, y),
                Vec2::new(w, row_h - 12.0),
            );
            ui.painter().rect_filled(bar, 4.0, ACCENT);
            ui.painter().text(
                egui::Pos2::new(rect.min.x + label_w + w + 10.0, y + 3.0),
                egui::Align2::LEFT_TOP,
                fmt::num(s.total),
                font.clone(),
                datagrid::TEXT_DIM,
            );
        }
    }

    fn log_ui(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "Журнал", |ui| {
            if self.log.is_empty() {
                ui.label(
                    RichText::new(
                        "Пока пусто — запустите запись или расшифровку, здесь появятся события.",
                    )
                    .small()
                    .color(MUTED),
                );
                return;
            }
            egui::ScrollArea::vertical()
                .max_height(160.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for l in &self.log {
                        let low = l.to_lowercase();
                        let color = if low.contains("ошиб") || low.contains("не удалось")
                        {
                            BAD
                        } else if low.contains("ключ")
                            || low.contains("готово")
                            || low.contains("сохран")
                        {
                            GOOD
                        } else if low.contains("внимание") || low.contains("нужен") {
                            WARN
                        } else {
                            theme::LOG_TEXT
                        };
                        ui.horizontal(|ui| {
                            ui.label(RichText::new("›").color(MUTED));
                            // В горизонтальном ряду текст сам не переносится,
                            // поэтому перенос задаём явно.
                            ui.add(
                                egui::Label::new(RichText::new(l).small().monospace().color(color))
                                    .wrap(),
                            );
                        });
                    }
                });
        });
    }
}

#[cfg(test)]
mod table_time_tests {
    use super::{format_entity_timestamps, observation_display_value};
    use std::path::Path;

    #[test]
    fn entities_timestamp_is_formatted_but_other_tables_are_unchanged() {
        let mut header = vec!["id".into(), "Время".into()];
        let mut rows = vec![
            vec!["7".into(), "1735689600".into()],
            vec!["8".into(), "".into()],
        ];
        format_entity_timestamps(Path::new("entities.csv"), &mut header, &mut rows);
        assert_eq!(header[1], "Время (МСК)");
        assert_eq!(rows[0][1], "01.01.2025 03:00:00");
        assert_eq!(rows[1][1], "");

        let mut other_header = vec!["Время".into()];
        let mut other_rows = vec![vec!["1735689600".into()]];
        format_entity_timestamps(Path::new("guilds.csv"), &mut other_header, &mut other_rows);
        assert_eq!(other_header[0], "Время");
        assert_eq!(other_rows[0][0], "1735689600");
    }

    #[test]
    fn entity_observation_time_is_formatted_in_base_view() {
        let observation = crate::base::Observation {
            parser: "tables.entities".into(),
            field: "Время".into(),
            value: "1735689600".into(),
            ..Default::default()
        };
        assert_eq!(
            observation_display_value(&observation),
            "01.01.2025 03:00:00"
        );
    }
}
