// Единая лента событий записи и детектор аномалий.
//
// Разбор боя, чат и журнал клиента лежат в разных местах и смотрятся по
// отдельности. Но в записи это один поток событий: сначала убили монстра,
// потом кто-то написал в чат, потом сменилась зона. Лента собирает всё
// в один список по времени — с переходом к месту в потоке.
//
// Аномалии — второе: места, которые стоит посмотреть. Резкий рост пакетов,
// один и тот же пакет тысячу раз подряд, поток неизвестного типа. Ничего
// не «исправляется»: подозрительное место помечается и попадает в список.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::damage::{self, Side};
use crate::timeline::TimeMap;

/// Вид события в ленте.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Удар по цели.
    Hit,
    /// Сообщение в чате.
    Chat,
    /// Смена зоны или состояния.
    Zone,
}

impl Kind {
    pub fn title(self) -> &'static str {
        match self {
            Kind::Hit => "удар",
            Kind::Chat => "чат",
            Kind::Zone => "зона",
        }
    }

    /// Цвет значка в интерфейсе (индекс в палитре темы).
    pub fn badge(self) -> &'static str {
        match self {
            Kind::Hit => "урон",
            Kind::Chat => "чат",
            Kind::Zone => "зона",
        }
    }
}

/// Одно событие ленты.
#[derive(Clone, Debug)]
pub struct Event {
    /// Время в секундах от начала записи (если привязка есть).
    pub time: Option<f64>,
    /// Вид события.
    pub kind: Kind,
    /// Смещение в расшифрованном потоке — чтобы перейти к месту.
    pub offset: usize,
    /// Текст события.
    pub text: String,
    /// Дополнительная деталь (урон, автор).
    pub detail: String,
}

/// Собрать ленту событий по записи.
///
/// Учитываются удары из разбора боя и сообщения чата; время берётся из
/// привязки к pcap, если она есть.
pub fn build(dir: &Path) -> Vec<Event> {
    let mut out = Vec::new();

    // Удары.
    if let Ok(a) = damage::analyze_dir(dir) {
        for h in &a.hits {
            let dir_name = match h.direction {
                Side::Outgoing => "наш",
                Side::Incoming => "по нам",
                Side::Unknown => "чей-то",
            };
            out.push(Event {
                time: h.time,
                kind: Kind::Hit,
                offset: h.offset,
                text: format!("{} удар навыком {}: {} урона", dir_name, h.skill, h.damage),
                detail: format!("цель {}", h.target),
            });
        }
    }

    // Чат. Файл извлекается в папку записи (`чат_весь.csv` рядом с
    // `s2c.bin`); старый путь `Разборы\чат_весь.csv` тоже проверяем.
    for chat_csv in [
        dir.join(crate::chatextract::FILE_NAME),
        dir.join("Разборы").join(crate::chatextract::FILE_NAME),
    ] {
        if !chat_csv.is_file() {
            continue;
        }
        if let Ok(log) = crate::chat::Log::load(&chat_csv) {
            for m in &log.messages {
                out.push(Event {
                    time: None,
                    kind: Kind::Chat,
                    offset: m.offset.parse().unwrap_or(0),
                    text: format!("{}: {}", m.author, m.text),
                    detail: m.channel.clone(),
                });
            }
        }
        break;
    }

    // Потерянные участки: их видно в потоке, и в ленте они тоже нужны —
    // дыра в потоке объясняет пропуск событий.
    let s2c = dir.join("s2c.bin");
    if let Ok(buf) = fs::read(&s2c) {
        let map = crate::timeline::load(dir);
        let scan = crate::gnet::scan(&buf);
        for g in &scan.gaps {
            out.push(Event {
                time: map.as_ref().and_then(|m| time_at(m, g.offset)),
                kind: Kind::Zone,
                offset: g.offset,
                text: format!("потеряно {} байт потока", g.len),
                detail: "разбор пропустил этот участок".to_string(),
            });
        }
    }

    // Порядок: сначала по времени, потом по смещению.
    out.sort_by(|a, b| {
        a.time
            .unwrap_or(f64::MAX)
            .partial_cmp(&b.time.unwrap_or(f64::MAX))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.offset.cmp(&b.offset))
    });
    out
}

/// Отфильтровать ленту по виду события и тексту.
pub fn filter(events: &[Event], kind: Option<Kind>, query: &str) -> Vec<Event> {
    let q = query.trim().to_lowercase();
    events
        .iter()
        .filter(|e| kind.map_or(true, |k| e.kind == k))
        .filter(|e| {
            q.is_empty()
                || e.text.to_lowercase().contains(&q)
                || e.detail.to_lowercase().contains(&q)
        })
        .cloned()
        .collect()
}

/// Вид аномалии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnomalyKind {
    /// Один и тот же пакет повторяется много раз подряд.
    Repetition,
    /// Резкий рост числа пакетов.
    Burst,
    /// Поток пакета неизвестного типа.
    UnknownType,
    /// Участок, потерянный при разборе.
    Lost,
}

impl AnomalyKind {
    pub fn title(self) -> &'static str {
        match self {
            AnomalyKind::Repetition => "повтор пакета",
            AnomalyKind::Burst => "всплеск трафика",
            AnomalyKind::UnknownType => "неизвестный тип",
            AnomalyKind::Lost => "потерянный участок",
        }
    }
}

/// Подозрительное место.
#[derive(Clone, Debug)]
pub struct Anomaly {
    pub kind: AnomalyKind,
    /// Смещение в потоке.
    pub offset: usize,
    /// Что именно найдено.
    pub detail: String,
    /// Насколько это заметно: чем больше, тем интереснее.
    pub weight: usize,
}

/// Найти аномалии в расшифрованном потоке.
pub fn anomalies(s2c: &[u8]) -> Vec<Anomaly> {
    let mut out = Vec::new();
    if s2c.is_empty() {
        return out;
    }
    let scan = crate::gnet::scan(s2c);

    // Повторы: один и тот же тип пакета подряд много раз.
    let mut run_kind: Option<u32> = None;
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for p in &scan.packets {
        if run_kind == Some(p.kind) {
            run_len += 1;
        } else {
            if run_len >= 50 {
                out.push(Anomaly {
                    kind: AnomalyKind::Repetition,
                    offset: run_start,
                    detail: format!("тип {} повторён {} раз подряд", run_kind.unwrap(), run_len),
                    weight: run_len,
                });
            }
            run_kind = Some(p.kind);
            run_start = p.offset;
            run_len = 1;
        }
    }
    if run_len >= 50 {
        out.push(Anomaly {
            kind: AnomalyKind::Repetition,
            offset: run_start,
            detail: format!("тип {} повторён {} раз подряд", run_kind.unwrap(), run_len),
            weight: run_len,
        });
    }

    // Всплески: интервалы, где пакетов заметно больше среднего.
    let window = 64 * 1024usize;
    let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
    for p in &scan.packets {
        *counts.entry(p.offset / window).or_insert(0) += 1;
    }
    if counts.len() >= 4 {
        let avg: f64 = counts.values().sum::<usize>() as f64 / counts.len() as f64;
        for (bucket, n) in &counts {
            if avg > 0.0 && (*n as f64) > avg * 4.0 && *n > 200 {
                out.push(Anomaly {
                    kind: AnomalyKind::Burst,
                    offset: bucket * window,
                    detail: format!(
                        "{} пакетов в {} КБ (в {} раз больше среднего)",
                        n,
                        window / 1024,
                        (*n as f64 / avg).round() as i64
                    ),
                    weight: *n,
                });
            }
        }
    }

    // Неизвестные типы: поток пакетов одного типа, которого нет в списке
    // известных. Не «ошибка», а повод посмотреть.
    let mut by_type: BTreeMap<u32, (usize, usize)> = BTreeMap::new();
    for p in &scan.packets {
        let e = by_type.entry(p.kind).or_insert((0, p.offset));
        e.0 += 1;
        e.1 = e.1.min(p.offset);
    }
    for (kind, (n, offset)) in by_type {
        if n >= 100 && !crate::dump::known_type(kind) {
            out.push(Anomaly {
                kind: AnomalyKind::UnknownType,
                offset,
                detail: format!("тип {} встречается {} раз и не разобран", kind, n),
                weight: n,
            });
        }
    }

    // Потери: участки, которые не разобрались.
    for g in &scan.gaps {
        out.push(Anomaly {
            kind: AnomalyKind::Lost,
            offset: g.offset,
            detail: format!("потеряно {} байт", g.len),
            weight: g.len,
        });
    }

    // Самое интересное — сверху.
    out.sort_by(|a, b| b.weight.cmp(&a.weight));
    out
}

/// Отчёт об аномалиях в Markdown.
pub fn markdown(list: &[Anomaly]) -> String {
    let mut s = String::from("# Что стоит посмотреть\n\n");
    if list.is_empty() {
        s.push_str("Подозрительных мест не найдено.\n");
        return s;
    }
    s.push_str(&format!("Всего: {}\n\n", list.len()));
    s.push_str("| вид | смещение | что |\n|---|---|---|\n");
    for a in list {
        s.push_str(&format!(
            "| {} | {} | {} |\n",
            a.kind.title(),
            a.offset,
            a.detail
        ));
    }
    s
}

/// Привязать время к смещению (если карта времени есть).
pub fn time_at(map: &TimeMap, offset: usize) -> Option<f64> {
    crate::timeline::time_for(map, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_by_kind_keeps_only_that_kind() {
        let events = vec![
            Event {
                time: Some(1.0),
                kind: Kind::Hit,
                offset: 10,
                text: "удар".into(),
                detail: String::new(),
            },
            Event {
                time: Some(2.0),
                kind: Kind::Chat,
                offset: 20,
                text: "привет".into(),
                detail: String::new(),
            },
        ];
        let only_chat = filter(&events, Some(Kind::Chat), "");
        assert_eq!(only_chat.len(), 1);
        assert_eq!(only_chat[0].kind, Kind::Chat);
    }

    #[test]
    fn filter_by_query_matches_text() {
        let events = vec![Event {
            time: None,
            kind: Kind::Chat,
            offset: 0,
            text: "Ник: привет".into(),
            detail: "общий".into(),
        }];
        assert_eq!(filter(&events, None, "ПРИВЕТ").len(), 1);
        assert_eq!(filter(&events, None, "нетакого").len(), 0);
    }

    #[test]
    fn empty_stream_has_no_anomalies() {
        assert!(anomalies(&[]).is_empty());
    }

    #[test]
    fn anomalies_of_clean_stream_are_quiet() {
        // Ровный поток без повторов и потерь.
        // Типы меньше 0x80: их заголовок — один байт (остальные требуют
        // многобайтового varint, и данные были бы собраны неверно).
        let mut buf = Vec::new();
        for i in 0..40 {
            let kind = [10u8, 20, 30][i % 3];
            buf.push(kind);
            buf.push(16);
            buf.extend(std::iter::repeat(0u8).take(16));
        }
        let list = anomalies(&buf);
        assert!(
            !list.iter().any(|a| a.kind == AnomalyKind::Repetition),
            "в ровном потоке не должно быть повторов: {:?}",
            list
        );
    }

    #[test]
    fn repetition_is_detected() {
        let mut buf = Vec::new();
        for _ in 0..80 {
            buf.push(42);
            buf.push(8);
            buf.extend(std::iter::repeat(0u8).take(8));
        }
        let list = anomalies(&buf);
        assert!(list.iter().any(|a| a.kind == AnomalyKind::Repetition));
    }

    #[test]
    fn markdown_lists_anomalies() {
        let list = vec![Anomaly {
            kind: AnomalyKind::Lost,
            offset: 100,
            detail: "потеряно 5 байт".into(),
            weight: 5,
        }];
        let md = markdown(&list);
        assert!(md.contains("потерянный участок"));
        assert!(md.contains("потеряно 5 байт"));
    }
}
