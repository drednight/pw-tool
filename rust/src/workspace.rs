// Рабочая папка PWtool: все файлы программы хранятся в одном месте.
//
// Структура:
//
//   PWtool\
//     Записи\                       <- записи трафика, по папкам на сессию
//       2026-11-27_18-30-00\
//         запись.pcap               <- исходная запись
//         s2c.bin, c2s.bin          <- расшифрованные потоки
//         session.txt               <- ключи и статистика
//         clan.csv, guilds.csv      <- таблицы
//         описание.txt              <- что это за запись
//     История гильдии\              <- выгрузки CSV по истории
//     Разбор боя\                   <- выгрузки CSV по бою
//     Снимки\                       <- сохранённые снимки таблиц
//
// Папка создаётся рядом с программой (или в текущей папке, если там
// лежат файлы проекта) — так программа не разбрасывает файлы по диску.

use std::fs;
use std::path::{Path, PathBuf};

use crate::actions;
use crate::time;

/// Имя корневой папки.
pub const DIR_NAME: &str = "PWtool";

/// Корневая папка программы. Сама по себе ничего не создаёт.
///
/// Всегда рядом с программой (`pwtool.exe`), а не в текущей папке —
/// чтобы файлы не терялись, куда бы ни запустили программу.
pub fn root() -> PathBuf {
    actions::app_dir().join(DIR_NAME)
}

/// Корневая папка, создана если её ещё нет.
pub fn ensure_root() -> PathBuf {
    let p = root();
    let _ = fs::create_dir_all(&p);
    p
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
    while dir.exists() {
        dir = base.join(format!("{}_{}", stamp, n));
        n += 1;
    }
    let _ = fs::create_dir_all(&dir);
    dir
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
    s.push_str(&format!("Создано:   {}\n", time::format_stamp(time::now_unix())));
    s.push_str(&format!("Источник:  {}\n", source));
    if !note.is_empty() {
        s.push_str(&format!("Заметка:   {}\n", note));
    }
    s.push_str("\nЧто здесь\n");
    s.push_str("----------\n");
    s.push_str("запись.pcap   исходная запись трафика (порт 29000)\n");
    s.push_str("s2c.bin       расшифрованный поток от сервера к клиенту\n");
    s.push_str("c2s.bin       расшифрованный поток от клиента к серверу\n");
    s.push_str("session.txt   ключи сеанса и статистика пакетов\n");
    s.push_str("*.csv         таблицы, собранные из этого потока\n");
    let _ = fs::write(dir.join("описание.txt"), s);
}

/// Показать путь корневой папки в виде строки.
pub fn root_text() -> String {
    root().to_string_lossy().into_owned()
}
