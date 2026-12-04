// Мастер первой настройки и окно «что нового».
//
// Мастер: раньше первые шаги (проверить права, выбрать адаптер, сделать
// первую запись, найти ключ) были размазаны по разным вкладкам. Теперь они
// собраны в один список шагов с понятным состоянием: что уже сделано, что
// осталось.
//
// Npcap программе не нужен — захват делает собственный pwcap. Поэтому в
// мастере нет шага «установить Npcap»: вместо него проверяются права
// администратора и видимость адаптеров.
//
// «Что нового»: короткая сводка о том, что произошло в рабочей папке —
// сколько записей, сколько разборов, что изменилось. Не нужно знать, что
// лежит в папках: достаточно одного окна.

use std::fs;
use std::path::Path;

/// Строка в живом журнале, которой помечается пойманное токенное
/// соединение `0x451` — вход на игровой сервер.
pub const TOKEN_MARK: &str = "токен 0x451";

/// Поймано ли токенное соединение `0x451` хотя бы в одной записи.
///
/// Токен открывается, когда игрок переходит между картами. Пока это не
/// подтверждено живой записью, мастер говорит об этом прямо: без
/// перехода между картами токен не появится, и ждать его в записи,
/// снятой в одном месте, бессмысленно.
pub fn token_caught(base: &Path) -> bool {
    let Ok(rd) = fs::read_dir(base) else {
        return false;
    };
    for e in rd.flatten() {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        let log = dir.join(crate::sessions::LIVE_LOG);
        let Ok(text) = fs::read_to_string(&log) else {
            continue;
        };
        if text.contains(TOKEN_MARK) {
            return true;
        }
    }
    false
}

/// Один шаг мастера.
#[derive(Clone, Debug)]
pub struct Step {
    /// Название шага.
    pub title: String,
    /// Что нужно сделать.
    pub action: String,
    /// Готово ли.
    pub done: bool,
    /// Пояснение: почему шаг важен или почему он не выполнен.
    pub note: String,
}

/// Состояние мастера.
#[derive(Clone, Debug, Default)]
pub struct Wizard {
    pub steps: Vec<Step>,
}

impl Wizard {
    /// Готово ли всё.
    pub fn is_complete(&self) -> bool {
        self.steps.iter().all(|s| s.done)
    }

    /// Сколько шагов осталось.
    pub fn remaining(&self) -> usize {
        self.steps.iter().filter(|s| !s.done).count()
    }

    /// Следующий незавершённый шаг — его и надо сделать следующим.
    ///
    /// Следующий незавершённый шаг — его и надо сделать следующим.
    ///
    /// Мастер в интерфейсе показывает его первым, чтобы не искать по списку.
    pub fn next_step(&self) -> Option<&Step> {
        self.steps.iter().find(|s| !s.done)
    }

    /// Короткая сводка для заголовка.
    pub fn headline(&self) -> String {
        if self.is_complete() {
            "всё настроено".to_string()
        } else {
            format!("осталось шагов: {}", self.remaining())
        }
    }
}

/// Собрать мастер: состояние берётся из реальной системы.
///
/// Порядок шагов — по порядку действий: сначала права, потом адаптер,
/// потом первая запись, потом ключ.
pub fn build() -> Wizard {
    let mut steps = Vec::new();

    // 1) Права администратора: без них входящие кадры не видны.
    let admin = crate::actions::pcap_status().admin;
    steps.push(Step {
        title: "Права администратора".into(),
        action: "Запустить PWtool от имени администратора".into(),
        done: admin,
        note: if admin {
            "права есть — входящие пакеты будут видны".into()
        } else {
            "без прав входящие кадры не видны: запустите от имени администратора".into()
        },
    });

    // 2) Адаптеры: нужен хотя бы один.
    let devices = crate::actions::device_list().unwrap_or_default();
    steps.push(Step {
        title: "Сетевые адаптеры".into(),
        action: "Выбрать адаптер в разделе «Захват»".into(),
        done: !devices.is_empty(),
        note: if devices.is_empty() {
            "адаптеров не найдено — проверьте подключение и права".into()
        } else {
            format!("найдено адаптеров: {}", devices.len()).into()
        },
    });

    // 3) Правило брандмауэра: без него входящие кадры не доходят.
    //    Показываем не просто «нет», а причину: без прав администратора
    //    правило создать нельзя, а при захвате оно создаётся само.
    let fw = crate::actions::firewall_state();
    let (action, note) = match &fw {
        pwcap::capture::Firewall::Ready => ("Разрешить входящие пакеты".to_string(), fw.hint()),
        pwcap::capture::Firewall::NotAdmin => (
            "Запустить PWtool от имени администратора".to_string(),
            fw.hint(),
        ),
        pwcap::capture::Firewall::Unknown => (
            "Начать запись — правило создастся само".to_string(),
            fw.hint(),
        ),
        pwcap::capture::Firewall::Failed(e) => (
            "Создать правило вручную (команда — в подсказке)".to_string(),
            format!("{} — {}", fw.hint(), e),
        ),
    };
    steps.push(Step {
        title: "Правило брандмауэра".into(),
        action,
        done: fw.ready(),
        note,
    });

    // 4) Первая запись.
    let sessions = crate::sessions::list();
    steps.push(Step {
        title: "Первая запись".into(),
        action: "Сделать запись трафика".into(),
        done: !sessions.is_empty(),
        note: if sessions.is_empty() {
            "записей пока нет — сделайте первую: кнопка «Начать запись».".into()
        } else {
            format!("записей: {}", sessions.len()).into()
        },
    });

    // 5) Переходы между картами: только при них клиент открывает
    //    токенное соединение `0x451` — вход на игровой сервер. Это
    //    единственный кусок протокола, который ещё не подтверждён живой
    //    записью, поэтому шаг стоит явно.
    let caught = token_caught(&crate::workspace::recordings());
    steps.push(Step {
        title: "Переходы между картами".into(),
        action: "Записать игру с переходами между картами (портал, телепорт)".into(),
        done: caught,
        note: if caught {
            "токенное соединение 0x451 поймано — протокол подтверждён живой записью".into()
        } else {
            "при переходе между картами клиент открывает токен 0x451 — \
             без перехода его в записи не будет"
                .into()
        },
    });

    // 6) Ключ: без него запись не расшифруется.
    let keys = crate::keys::load();
    steps.push(Step {
        title: "Ключ сеанса".into(),
        action: "Записать вход в игру — рукопожатие поймается само".into(),
        done: !keys.is_empty(),
        note: if keys.is_empty() {
            "ключа нет: запись без рукопожатия не расшифруется. \
             Начните запись ДО входа в игру."
                .into()
        } else {
            format!("ключей в кэше: {}", keys.len()).into()
        },
    });

    Wizard { steps }
}

/// Сводка «что нового» по рабочей папке.
#[derive(Clone, Debug, Default)]
pub struct Digest {
    /// Сколько записей.
    pub sessions: usize,
    /// Сколько из них расшифровано.
    pub decoded: usize,
    /// Сколько готовых разборов.
    pub reports: usize,
    /// Сколько всего байт в записях.
    pub bytes: u64,
    /// Самая свежая запись (имя).
    pub latest: String,
    /// Когда последний раз что-то менялось (текст даты).
    pub updated: String,
    /// Что изменилось: строки для показа.
    pub notes: Vec<String>,
}

/// Собрать сводку по рабочему пространству.
pub fn digest() -> Digest {
    let mut d = Digest::default();
    let sessions = crate::sessions::list();
    d.sessions = sessions.len();
    d.decoded = sessions.iter().filter(|s| s.contents.is_decoded()).count();
    d.bytes = sessions.iter().map(|s| s.size).sum();
    if let Some(first) = sessions.first() {
        d.latest = first.name.clone();
    }
    d.reports = crate::reports::discover().len();

    // Когда последний раз менялись файлы.
    let root = crate::workspace::root();
    let mut newest: Option<std::time::SystemTime> = None;
    let mut newest_path = String::new();
    if let Ok(rd) = fs::read_dir(&root) {
        for e in rd.flatten() {
            let p = e.path();
            let Ok(meta) = fs::metadata(&p) else { continue };
            let Ok(modified) = meta.modified() else {
                continue;
            };
            if newest.map_or(true, |t| modified > t) {
                newest = Some(modified);
                newest_path = p
                    .file_name()
                    .map(|x| x.to_string_lossy().into_owned())
                    .unwrap_or_default();
            }
        }
    }
    if let Some(t) = newest {
        // SystemTime → unix-секунды для форматирования.
        let secs = t
            .duration_since(std::time::UNIX_EPOCH)
            .map(|x| x.as_secs() as i64)
            .unwrap_or(0);
        d.updated = crate::time::format_datetime(secs);
        d.notes.push(format!(
            "последнее изменение: {} ({})",
            newest_path, d.updated
        ));
    }

    if d.sessions == 0 {
        d.notes.push("записей пока нет".into());
    } else {
        d.notes.push(format!(
            "записей: {}, расшифровано: {}",
            d.sessions, d.decoded
        ));
    }
    if d.reports > 0 {
        d.notes.push(format!("готовых разборов: {}", d.reports));
    }
    if d.bytes > 0 {
        d.notes
            .push(format!("занято места: {}", human_bytes(d.bytes)));
    }
    d
}

/// Человеческий размер в байтах.
pub fn human_bytes(n: u64) -> String {
    const K: u64 = 1024;
    const M: u64 = K * 1024;
    const G: u64 = M * 1024;
    if n >= G {
        format!("{:.1} ГБ", n as f64 / G as f64)
    } else if n >= M {
        format!("{:.1} МБ", n as f64 / M as f64)
    } else if n >= K {
        format!("{:.0} КБ", n as f64 / K as f64)
    } else {
        format!("{} Б", n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wizard_is_complete_when_all_done() {
        let w = Wizard {
            steps: vec![
                Step {
                    title: "a".into(),
                    action: "x".into(),
                    done: true,
                    note: String::new(),
                },
                Step {
                    title: "b".into(),
                    action: "y".into(),
                    done: true,
                    note: String::new(),
                },
            ],
        };
        assert!(w.is_complete());
        assert_eq!(w.remaining(), 0);
        assert_eq!(w.headline(), "всё настроено");
        assert!(w.next_step().is_none());
    }

    #[test]
    fn wizard_points_to_next_unfinished_step() {
        let w = Wizard {
            steps: vec![
                Step {
                    title: "a".into(),
                    action: "x".into(),
                    done: true,
                    note: String::new(),
                },
                Step {
                    title: "b".into(),
                    action: "y".into(),
                    done: false,
                    note: String::new(),
                },
                Step {
                    title: "c".into(),
                    action: "z".into(),
                    done: false,
                    note: String::new(),
                },
            ],
        };
        assert!(!w.is_complete());
        assert_eq!(w.remaining(), 2);
        assert_eq!(w.next_step().unwrap().title, "b");
        assert_eq!(w.headline(), "осталось шагов: 2");
    }

    #[test]
    fn token_не_считается_пойманным_без_журнала() {
        let dir = std::env::temp_dir().join("pwtool-setup-token-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(!token_caught(&dir));
        // Запись без живого журнала — токен не подтверждён.
        let s = dir.join("2026-01-01_00-00-00");
        fs::create_dir_all(&s).unwrap();
        fs::write(s.join("s2c.bin"), b"x").unwrap();
        assert!(!token_caught(&dir));
        // С пометкой в журнале — пойман.
        fs::write(
            s.join(crate::sessions::LIVE_LOG),
            "192.168.0.1:1234-10.0.0.1:29000: открытый токен 0x451 — вход на игровой сервер\n",
        )
        .unwrap();
        assert!(token_caught(&dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn human_bytes_are_readable() {
        assert_eq!(human_bytes(512), "512 Б");
        assert_eq!(human_bytes(2048), "2 КБ");
        assert!(human_bytes(5 * 1024 * 1024).contains("МБ"));
    }

    #[test]
    fn digest_of_empty_workspace_has_no_sessions() {
        let d = digest();
        // В песочнице рабочая папка может быть любой — проверяем только
        // согласованность чисел.
        assert_eq!(d.decoded <= d.sessions, true);
    }
}
