// Рабочая папка PWtool: все файлы программы хранятся в одном месте.
//
// Структура:
//
//   <корень проекта>\
//     PWtool\                           <- ВСЁ, что создаёт программа
//       Ключи\
//         keys.txt                      <- ключи сеансов GNET (один файл, копится)
//       Настройки\
//         settings.ini                  <- общие настройки приложения
//         table_layout.ini              <- вид таблиц (ширины, порядок колонок)
//         client_path.txt               <- путь к папке клиента
//         client_offsets.ini            <- смещения в клиенте (probe)
//       Таблицы\
//         characters.csv                <- справочник персонажей
//         monsters.csv                  <- справочник монстров
//         clan.csv                      <- пользовательская выгрузка клана
//       Отчёты\
//         character_actions.csv         <- пользовательские правила действий
//         chat_channels.csv             <- пользовательские соответствия каналов
//       База\                           <- постоянная база (персонажи, гильдии, факты)
//       Записи\                         <- записи трафика, по папкам на сессию
//         2026-11-27_18-30-00\
//           запись.pcap                 <- исходная запись
//           s2c.bin, c2s.bin            <- расшифрованные потоки (основная сессия)
//           session.txt                 <- ключи и статистика
//           clan.csv, guilds.csv        <- таблицы
//           описание.txt                <- что это за запись
//           connections\...             <- каждое TCP-соединение отдельно
//       История гильдии\                <- выгрузки CSV по истории
//       Разбор боя\                     <- выгрузки CSV по бою
//       Снимки\                         <- сохранённые снимки таблиц
//       skills\                         <- названия навыков
//
// Важно: папка создаётся в КОРНЕ ПРОЕКТА, а не рядом с pwtool.exe и уж тем
// более не внутри `rust\target\debug`. Если программу собрали через cargo,
// .exe лежит глубоко в `rust\target\debug`, но файлы всё равно кладутся в
// корень проекта. Корень проекта ищется вверх по папкам от .exe и текущей
// папки по маркерам (`.git`, `tables.ini`, `keys.txt`, папка `rust`, `PWtool`).
//
// Переопределение: переменная окружения `PWTOOL_HOME` — туда класть файлы
// вместо автодетекта корня.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::actions;
use crate::time;

/// Имя корневой папки.
pub const DIR_NAME: &str = "PWtool";

/// Имя файла ключей.
pub const KEYS_NAME: &str = "keys.txt";

/// Подпапка с ключами сеансов.
pub const KEYS_DIR: &str = "Ключи";

/// Подпапка с настройками программы.
pub const SETTINGS_DIR: &str = "Настройки";

/// Подпапка со справочниками (персонажи, монстры, кланы).
pub const TABLES_DIR: &str = "Таблицы";

/// Подпапка с выгрузками разборов (чат, действия персонажа).
pub const REPORTS_DIR: &str = "Отчёты";

/// Переменная окружения для переопределения расположения файлов.
pub const HOME_ENV: &str = "PWTOOL_HOME";

/// Корень проекта: куда класть файлы программы.
///
/// Порядок:
/// 1. `PWTOOL_HOME`, если задана;
/// 2. ближайший вверх по папкам от .exe и от текущей папки каталог с маркером
///    проекта (`.git`, `tables.ini`, `keys.txt`, `rust`, `PWtool`, `pwtool.exe`);
/// 3. `actions::data_dir()` (текущая папка или папка программы).
pub fn project_root() -> PathBuf {
    if let Some(p) = env::var_os(HOME_ENV) {
        let p = PathBuf::from(p);
        if !p.as_os_str().is_empty() {
            return p;
        }
    }
    let mut starts: Vec<PathBuf> = Vec::new();
    starts.push(actions::app_dir());
    if let Ok(cwd) = env::current_dir() {
        starts.push(cwd);
    }
    // 1) `.git` — самый надёжный маркер корня репозитория; не внутри target/.
    for start in &starts {
        for anc in start.ancestors() {
            if !is_build_dir(anc) && anc.join(".git").exists() {
                return anc.to_path_buf();
            }
        }
    }
    // 2) остальные маркеры проекта, но не внутри папок сборки.
    for start in &starts {
        for anc in start.ancestors() {
            if !is_build_dir(anc) && is_project_root_weak(anc) {
                return anc.to_path_buf();
            }
        }
    }
    actions::app_dir()
}

/// Папка сборки (`target`, `debug`, `release`, ...) — не может быть корнем.
fn is_build_dir(p: &Path) -> bool {
    let name = p
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    if matches!(
        name.as_str(),
        "target" | "debug" | "release" | "deps" | "build" | ".fingerprint" | "incremental" | "out"
    ) {
        return true;
    }
    // внутри `target/` на любой глубине
    p.ancestors().skip(1).any(|a| {
        a.file_name()
            .map(|s| s.to_string_lossy().to_lowercase() == "target")
            .unwrap_or(false)
    })
}

fn is_project_root_weak(p: &Path) -> bool {
    p.join("tables.ini").exists() || p.join("rust").is_dir() || p.join(DIR_NAME).is_dir()
}

/// Корневая папка программы. Сама по себе ничего не создаёт.
///
/// Всегда `<корень проекта>\PWtool`, а не внутри `rust\target\debug`.
pub fn root() -> PathBuf {
    project_root().join(DIR_NAME)
}

/// Корневая папка, создана если её ещё нет.
pub fn ensure_root() -> PathBuf {
    let p = root();
    let _ = fs::create_dir_all(&p);
    p
}

/// Канонический файл ключей: `PWtool\Ключи\keys.txt`.
///
/// Один файл на всё. Старые копии (`<корень>\keys.txt`, `PWtool\keys.txt`)
/// при первом обращении переносятся на новое место, а копии рядом с
/// программой и в текущей папке читаются дополнительно при загрузке.
pub fn keys_file() -> PathBuf {
    data_file(
        &keys_dir(),
        KEYS_NAME,
        &[project_root().join(KEYS_NAME), root().join(KEYS_NAME)],
    )
}

/// Папка с ключами сеансов.
pub fn keys_dir() -> PathBuf {
    root().join(KEYS_DIR)
}

/// Папка с настройками программы.
pub fn settings_dir() -> PathBuf {
    root().join(SETTINGS_DIR)
}

/// Папка со справочниками.
pub fn tables_dir() -> PathBuf {
    root().join(TABLES_DIR)
}

/// Папка с выгрузками разборов.
pub fn reports_dir() -> PathBuf {
    root().join(REPORTS_DIR)
}

/// Путь к файлу данных внутри подпапки рабочего пространства.
///
/// Файла может ещё не быть. Если по одному из старых путей файл есть, а по
/// новому — нет, он переносится на новое место: после переезда данные не
/// теряются, а в корне проекта не остаётся мусора.
pub fn data_file(dir: &Path, name: &str, legacy: &[PathBuf]) -> PathBuf {
    let new = dir.join(name);
    if new.exists() {
        return new;
    }
    for old in legacy {
        if old == &new || !old.is_file() {
            continue;
        }
        let _ = fs::create_dir_all(dir);
        // Перенос: rename (быстро, атомарно), при неудаче — копия.
        if fs::rename(old, &new).is_ok() {
            return new;
        }
        if fs::copy(old, &new).is_ok() {
            return new;
        }
    }
    new
}

/// Папка с записями трафика.
pub fn recordings() -> PathBuf {
    root().join("Записи")
}

/// Папка для выгрузок истории гильдии.
pub fn history_out() -> PathBuf {
    root().join("История гильдии")
}

/// Папка для выгрузок разбора боя.
pub fn damage_out() -> PathBuf {
    root().join("Разбор боя")
}

/// Папка для сохранённых снимков таблиц.
pub fn snapshots() -> PathBuf {
    root().join("Снимки")
}

/// Файл настроек вида таблиц (порядок/ширина колонок, высота строк, шрифт).
/// Лежит рядом с другими настройками — в `PWtool\Настройки\`.
pub fn table_layout_file() -> PathBuf {
    data_file(
        &settings_dir(),
        "table_layout.ini",
        &[root().join("table_layout.ini")],
    )
}

/// Общие настройки приложения (поведение окна).
/// Лежит в `PWtool\Настройки\`.
pub fn settings_file() -> PathBuf {
    data_file(
        &settings_dir(),
        "settings.ini",
        &[root().join("settings.ini")],
    )
}

/// Прочитать флаг из `settings.ini`. Файл может отсутствовать или быть
/// повреждён — в этом случае возвращается значение по умолчанию.
pub fn read_setting(section: &str, key: &str, default: bool) -> bool {
    let text = fs::read_to_string(settings_file()).unwrap_or_default();
    let mut in_section = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_section = line[1..line.len() - 1].trim().eq_ignore_ascii_case(section);
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                let v = v.trim();
                return v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes");
            }
        }
    }
    default
}

/// Сохранить флаг в `settings.ini`, не трогая другие секции и ключи.
pub fn write_setting(section: &str, key: &str, value: bool) -> Result<(), String> {
    let path = settings_file();
    let _ = fs::create_dir_all(path.parent().unwrap_or_else(|| Path::new(".")));
    let old = fs::read_to_string(&path).unwrap_or_default();
    let mut lines: Vec<String> = old.lines().map(|s| s.to_owned()).collect();
    let mut in_section = false;
    let mut changed = false;
    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_section = trimmed[1..trimmed.len() - 1]
                .trim()
                .eq_ignore_ascii_case(section);
            continue;
        }
        if !in_section {
            continue;
        }
        if let Some((k, _)) = line.split_once('=') {
            if k.trim().eq_ignore_ascii_case(key) {
                *line = format!("{}={}", key, if value { 1 } else { 0 });
                changed = true;
            }
        }
    }
    if !changed {
        if !lines
            .iter()
            .any(|l| l.trim().eq_ignore_ascii_case(&format!("[{}]", section)))
        {
            if !lines.is_empty() && !lines.last().is_some_and(|l| l.is_empty()) {
                lines.push(String::new());
            }
            lines.push(format!("[{}]", section));
        }
        lines.push(format!("{}={}", key, if value { 1 } else { 0 }));
    }
    fs::write(&path, format!("{}\n", lines.join("\n"))).map_err(|e| e.to_string())
}

/// Имя папки сессии: дата и время, чтобы записи не путались.
pub fn session_stamp() -> String {
    let (y, mo, d, h, mi, s) = time::parts(time::now_unix());
    format!("{:04}-{:02}-{:02}_{:02}-{:02}-{:02}", y, mo, d, h, mi, s)
}

/// Папка сессии, запланированная на сейчас. Ничего не создаёт.
pub fn planned_session() -> PathBuf {
    recordings().join(session_stamp())
}

/// Файл записи, запланированный на сейчас. Папка создастся при старте записи.
pub fn planned_capture_path() -> PathBuf {
    planned_session().join("запись.pcap")
}

/// Создать папку сессии. Если такая уже есть — добавить номер.
pub fn new_session() -> PathBuf {
    let base = recordings();
    let _ = fs::create_dir_all(&base);
    let stamp = session_stamp();
    let mut dir = base.join(&stamp);
    let mut n = 1;
    loop {
        // АТОМАРНО: `create_dir` (не `create_dir_all`) — если два окна/процесса
        // берут одну папку, второй получит AlreadyExists и возьмёт номер.
        match fs::create_dir(&dir) {
            Ok(()) => return dir,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                dir = base.join(format!("{}_{}", stamp, n));
                n += 1;
            }
            Err(_) => {
                let _ = fs::create_dir_all(&dir);
                return dir;
            }
        }
    }
}

/// Создать папку (и родителей), если её ещё нет.
pub fn ensure_dir(dir: &Path) -> PathBuf {
    let _ = fs::create_dir_all(dir);
    dir.to_path_buf()
}

/// Записать в папку сессии короткое описание: что это и откуда.
pub fn describe(dir: &Path, source: &str, note: &str) {
    let mut s = String::new();
    s.push_str("PWtool — запись сессии\n");
    s.push_str("=====================\n\n");
    s.push_str(&format!(
        "Создано:   {}\n",
        time::format_stamp(time::now_unix())
    ));
    s.push_str(&format!("Источник:  {}\n", source));
    if !note.is_empty() {
        s.push_str(&format!("Заметка:   {}\n", note));
    }
    s.push_str("\nЧто здесь\n");
    s.push_str("----------\n");
    s.push_str("запись.pcap   исходная запись трафика (порт 29000)\n");
    s.push_str("s2c.bin       расшифрованный поток от сервера к клиенту (основная сессия)\n");
    s.push_str("c2s.bin       расшифрованный поток от клиента к серверу (основная сессия)\n");
    s.push_str("session.txt   ключи сеанса и статистика пакетов\n");
    s.push_str("connections\\  каждое TCP-соединение отдельно (новые ключи на новых серверах)\n");
    s.push_str("*.csv         таблицы, собранные из этого потока\n");
    let _ = fs::write(dir.join("описание.txt"), s);
}

/// Показать путь корневой папки в виде строки.
pub fn root_text() -> String {
    root().to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "pwtool_ws_{}_{}_{}",
            tag,
            std::process::id(),
            time::now_unix()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn data_file_moves_legacy_file_to_new_place() {
        let tmp = tmp_dir("move");
        let dir = tmp.join(KEYS_DIR);
        let old = tmp.join("keys.txt");
        fs::write(&old, "conn=старый").unwrap();

        let got = data_file(&dir, KEYS_NAME, &[old.clone()]);

        assert_eq!(got, dir.join(KEYS_NAME));
        assert!(got.is_file(), "файл должен оказаться на новом месте");
        assert_eq!(fs::read_to_string(&got).unwrap(), "conn=старый");
        assert!(!old.exists(), "старая копия не должна остаться в корне");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn data_file_keeps_new_file_and_leaves_legacy_alone() {
        let tmp = tmp_dir("keep");
        let dir = tmp.join(SETTINGS_DIR);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("settings.ini"), "новое").unwrap();
        let old = tmp.join("settings.ini");
        fs::write(&old, "старое").unwrap();

        let got = data_file(&dir, "settings.ini", &[old.clone()]);

        assert_eq!(fs::read_to_string(&got).unwrap(), "новое");
        assert!(old.exists(), "пока новое место есть, старое не трогаем");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn data_file_without_legacy_points_to_new_place() {
        let tmp = tmp_dir("none");
        let dir = tmp.join(TABLES_DIR);

        let got = data_file(&dir, "characters.csv", &[tmp.join("characters.csv")]);

        assert_eq!(got, dir.join("characters.csv"));
        assert!(!got.exists(), "файла ещё нет — это нормально");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn workspace_folders_live_inside_pwtool() {
        let root = root();
        for dir in [keys_dir(), settings_dir(), tables_dir(), reports_dir()] {
            assert!(
                dir.starts_with(&root),
                "папка {} должна быть внутри {}",
                dir.display(),
                root.display()
            );
        }
        // Имя файла ключей не должно совпадать с папкой, где он лежит.
        assert_eq!(keys_file().file_name().unwrap(), KEYS_NAME);
        assert_eq!(keys_file().parent().unwrap(), keys_dir());
    }
}
