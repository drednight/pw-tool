// Разбор чатовых пакетов GNET.
//
// Источник наблюдений — записи `PWtool/Записи/2026-12-03_16-18-06`
// и `examples/session`. Чат приходит тремя типами пакетов: 133, 4803 и 80.
// Раньше они числились «неизвестными» и занимали 59% всех неразобранных
// байт потока — больше, чем всё остальное вместе.
//
// ГЛАВНОЕ ОТКРЫТИЕ: длины строк внутри тела — это `cuint` (та же
// переменная длина, что и в заголовке пакета), а не «голый байт».
// Это объясняет «маркер 0x80», который раньше выглядел загадкой:
// 0x80 — это 2-байтовая форма cuint, старший байт которого равен нулю,
// поэтому значение берётся из следующего байта.
//
// Вёрстка подтверждена на всех пакетах записи:
//   133 (канал 1):  [1]=набор смайлов, [6]=cuint длины ника, ник UTF-16LE,
//                    затем cuint длины текста, текст UTF-16LE.
//   4803:            [1]=набор смайлов, [6]=cuint длины текста, текст UTF-16LE.
//   80:              [1]=набор смайлов, [6]=cuint длины текста, текст UTF-16LE.
//
// ВАЖНО: [1] — это НЕ канал чата, а набор смайлов (`emotion`). В записи
// 2026-12-03_16-18-06 все 135 маркеров `<set:index>` совпали с [1] и ни
// разу не совпали с [0]. Поэтому `channel` и `emotion` хранятся отдельно:
// путать их — значит показывать набор смайлов как канал.
//
// Смысл остальных полей не додумывается. Канал и автор выводятся только
// там, где вёрстка это доказывает; где доказать нельзя — остаётся пусто.
// Никаких «названий каналов по догадке»: коды каналов остаются числами.

use crate::gnet;

/// Тип пакета: сообщение в общий канал от игрока.
pub const T_PLAYER: u32 = 133;
/// Тип пакета: короткое сообщение / реплика без подписи.
pub const T_SHORT: u32 = 4803;
/// Тип пакета: системное сообщение (подсказка, реплика NPC, анонс).
pub const T_SYSTEM: u32 = 80;

/// Одна распознанная реплика.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    /// Тип пакета GNET, в котором пришла реплика.
    pub kind: u32,
    /// Смещение начала пакета в потоке.
    pub offset: usize,
    /// Поле `channel` из тела пакета. Число, без придуманного названия.
    pub channel: u32,
    /// Набор смайлов (`emotion`), к которому относится реплика.
    ///
    /// Это тот же номер, что в клиентском маркере `<set:index>` и в
    /// `Surfaces\InGame\Emotions<set>.txt`. Не канал чата.
    pub emotion: u32,
    /// Ник автора, если вёрстка его подтверждает.
    pub author: String,
    /// ID автора, если он есть в пакете (для 4803 и 133 — `[2:6]` big-endian).
    pub author_id: Option<u32>,
    /// Текст реплики.
    pub text: String,
}

/// Байты строки в UTF-16LE.
#[cfg(test)]
fn utf16_bytes(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for c in s.encode_utf16() {
        out.extend_from_slice(&c.to_le_bytes());
    }
    out
}

/// Декодировать UTF-16LE.
///
/// Возвращает `None`, если строка не разбирается или в ней есть символы
/// управления: такие «строки» — это не текст, а мусор вёрстки.
/// Хвостовые нули отбрасываются: в длине строки они участвуют.
fn decode_utf16(b: &[u8]) -> Option<String> {
    if b.is_empty() || b.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16(&units).ok()?;
    let s = s.trim_end_matches('\0').to_string();
    if s.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(s)
}

/// Прочитать строку: сначала `cuint` с длиной, затем UTF-16LE.
///
/// `at` — позиция байта длины. Возвращает `(текст, позиция за строкой)`.
fn string_at(body: &[u8], at: usize) -> Option<(String, usize)> {
    let (len, pos) = gnet::cuint(body, at)?;
    let len = len as usize;
    if len == 0 {
        return None;
    }
    let end = pos.checked_add(len)?;
    if end > body.len() {
        return None;
    }
    let s = decode_utf16(&body[pos..end])?;
    Some((s, end))
}

/// Разобрать одно тело пакета.
///
/// `kind` — тип GNET, `body` — тело пакета, `offset` — смещение пакета
/// в потоке (для отчёта о происхождении).
pub fn parse_body(kind: u32, body: &[u8], offset: usize) -> Option<Line> {
    match kind {
        // Сообщение игрока: канал, набор смайлов, roleid, ник, затем текст.
        T_PLAYER => {
            if body.len() < 8 {
                return None;
            }
            let channel = body[0] as u32;
            let emotion = body[1] as u32;
            let author_id = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
            let (author, after) = string_at(body, 6)?;
            if author.trim().is_empty() {
                return None;
            }
            let (text, _) = string_at(body, after)?;
            if text.trim().is_empty() {
                return None;
            }
            Some(Line {
                kind,
                offset,
                channel,
                emotion,
                author,
                author_id: (author_id > 0).then_some(author_id),
                text,
            })
        }
        // Короткая реплика: [0]=канал, [1]=набор смайлов, [2:6]=ID автора
        // (big-endian), [6]=cuint длины текста, текст UTF-16LE. Ника в пакете
        // нет: клиент подставляет его по ID автора.
        T_SHORT => {
            if body.len() < 8 {
                return None;
            }
            let channel = body[0] as u32;
            let emotion = body[1] as u32;
            let author_id = u32::from_be_bytes([body[2], body[3], body[4], body[5]]);
            let (text, _) = string_at(body, 6)?;
            if text.trim().is_empty() {
                return None;
            }
            Some(Line {
                kind,
                offset,
                channel,
                emotion,
                author: String::new(),
                author_id: (author_id > 0).then_some(author_id),
                text,
            })
        }
        // Системное сообщение: та же длина в байтах, текст UTF-16LE.
        // Поле перед текстом у системных сообщений — не ID автора (там 0, 1
        // или служебное число), поэтому автора у них нет.
        T_SYSTEM => {
            if body.len() < 8 {
                return None;
            }
            let channel = body[0] as u32;
            let emotion = body[1] as u32;
            let (text, _) = string_at(body, 6)?;
            if text.trim().is_empty() {
                return None;
            }
            Some(Line {
                kind,
                offset,
                channel,
                emotion,
                author: String::new(),
                author_id: None,
                text,
            })
        }
        _ => None,
    }
}

/// Разобрать поток и собрать все распознанные реплики.
pub fn extract(s2c: &[u8]) -> Vec<Line> {
    let scan = gnet::scan(s2c);
    let mut out = Vec::new();
    for p in &scan.packets {
        if !matches!(p.kind, T_PLAYER | T_SHORT | T_SYSTEM) {
            continue;
        }
        let body = &s2c[p.body..p.body + p.len];
        if let Some(line) = parse_body(p.kind, body, p.offset) {
            out.push(line);
        }
    }
    out
}

/// Сколько байт потока приходится на распознанный чат.
pub fn covered_bytes(s2c: &[u8]) -> usize {
    let scan = gnet::scan(s2c);
    let mut n = 0usize;
    for p in &scan.packets {
        if !matches!(p.kind, T_PLAYER | T_SHORT | T_SYSTEM) {
            continue;
        }
        let body = &s2c[p.body..p.body + p.len];
        if parse_body(p.kind, body, p.offset).is_some() {
            n += p.len;
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Собрать тело пакета типа 133: канал, набор смайлов, ник, текст.
    fn player_body(channel: u8, emotion: u8, author: &str, text: &str) -> Vec<u8> {
        let mut b = vec![channel, emotion, 0, 0, 0, 0, 0];
        b[6] = (author.chars().count() * 2) as u8;
        b.extend(utf16_bytes(author));
        b.push((text.chars().count() * 2) as u8);
        b.extend(utf16_bytes(text));
        b
    }

    #[test]
    fn player_message_has_author_and_text() {
        let body = player_body(1, 0, "Sonker", "Продам Император");
        let line = parse_body(T_PLAYER, &body, 100).expect("реплика должна разобраться");
        assert_eq!(line.kind, T_PLAYER);
        assert_eq!(line.offset, 100);
        assert_eq!(line.author, "Sonker");
        assert_eq!(line.text, "Продам Император");
        assert_eq!(line.channel, 1);
        assert_eq!(line.emotion, 0);
    }

    /// Длина строки больше 127 байт кодируется 2-байтовым cuint:
    /// в старшем байте 0x80, в младшем — значение.
    #[test]
    fn long_length_uses_two_byte_cuint() {
        let author = "A";
        let text = "я".repeat(70); // 140 байт — больше 127
        let mut body = vec![1u8, 0, 0, 0, 0, 0, 0];
        body[6] = 2;
        body.extend(utf16_bytes(author));
        body.push(0x80);
        body.push((text.chars().count() * 2) as u8);
        body.extend(utf16_bytes(&text));
        let line = parse_body(T_PLAYER, &body, 0).expect("2-байтовая длина должна разбираться");
        assert_eq!(line.author, "A");
        assert_eq!(line.text, text);
        assert_eq!(line.channel, 1);
        assert_eq!(line.emotion, 0);
    }

    #[test]
    fn short_message_has_text_without_author() {
        let text = "капец вы";
        let mut body = vec![0u8, 3, 0, 0, 0, 0, 0];
        body[6] = (text.chars().count() * 2) as u8;
        body.extend(utf16_bytes(text));
        let line = parse_body(T_SHORT, &body, 0).expect("короткая реплика должна разобраться");
        assert_eq!(line.text, "капец вы");
        assert_eq!(line.channel, 0);
        assert_eq!(line.emotion, 3);
        assert!(line.author.is_empty());
    }

    #[test]
    fn system_message_has_text() {
        let text = "А вот и добыча!";
        let mut body = vec![0u8, 0, 0x80, 0, 0, 0, 0];
        body[6] = (text.chars().count() * 2) as u8;
        body.extend(utf16_bytes(text));
        body.extend_from_slice(&[0, 0, 0, 0, 0]);
        let line = parse_body(T_SYSTEM, &body, 0).expect("системное сообщение должно разобраться");
        assert_eq!(line.text, text);
        assert_eq!(line.channel, 0);
        assert_eq!(line.emotion, 0);
    }

    #[test]
    fn broken_body_is_rejected() {
        assert!(parse_body(T_PLAYER, &[], 0).is_none());
        assert!(parse_body(T_PLAYER, &[1, 0, 0, 0, 0, 0, 0], 0).is_none());
        // Длина больше тела.
        assert!(parse_body(T_SHORT, &[0, 0, 0, 0, 0, 0, 200, 0], 0).is_none());
        assert!(parse_body(T_SYSTEM, &[0, 0], 0).is_none());
        // Пустая длина ника — не чат (это пакеты присутствия игроков).
        assert!(parse_body(T_PLAYER, &[8, 0, 0, 0, 0, 0, 0, 0], 0).is_none());
    }

    /// Набор смайлов из `body[1]` должен совпадать с `<set:index>`.
    ///
    /// Это независимая проверка: разметку ставит клиент, а номер набора
    /// лежит в пакете. В записи 2026-12-03_16-18-06 таких маркеров 135,
    /// и все они совпали с `emotion`.
    #[test]
    fn emotion_set_matches_client_markup() {
        let path = crate::workspace::project_root()
            .join("PWtool")
            .join("Записи")
            .join("2026-12-03_16-18-06")
            .join("s2c.bin");
        let Ok(bytes) = std::fs::read(&path) else {
            return;
        };
        let mut checked = 0usize;
        let mut mismatched = 0usize;
        for line in extract(&bytes) {
            for part in line.text.split('<').skip(1) {
                let Some(digits) = part.split(':').next() else {
                    continue;
                };
                let Ok(code) = digits.parse::<u32>() else {
                    continue;
                };
                checked += 1;
                if code != line.emotion {
                    mismatched += 1;
                }
            }
        }
        assert!(checked >= 50, "мало проверенных разметок: {}", checked);
        assert_eq!(
            mismatched, 0,
            "набор смайлов разошёлся с разметкой клиента (проверено {})",
            checked
        );
    }

    /// Настоящая запись: чат должен извлекаться, а вёрстка — совпадать.
    #[test]
    fn real_recording_yields_chat() {
        let path = crate::workspace::project_root()
            .join("PWtool")
            .join("Записи")
            .join("2026-12-03_16-18-06")
            .join("s2c.bin");
        let Ok(bytes) = std::fs::read(&path) else {
            // Записи может не быть — проверка не должна падать без неё.
            return;
        };
        let lines = extract(&bytes);
        // 218 реплик игроков + 66 коротких + 12 системных.
        assert!(
            lines.len() >= 290,
            "ожидалось не меньше 290 реплик, получили {}",
            lines.len()
        );
        for l in &lines {
            assert!(!l.text.trim().is_empty(), "пустой текст в {:?}", l);
        }
        // Известные реплики из этой записи. Разметка клиента сохраняется
        // как есть: её показывает и прячет сам просмотрщик.
        let texts: Vec<&str> = lines.iter().map(|l| l.text.as_str()).collect();
        assert!(
            texts.iter().any(|t| t.contains("Продам Император")),
            "не найдена известная реплика"
        );
        assert!(
            texts.iter().any(|t| t.contains("капец вы")),
            "не найдена известная короткая реплика"
        );
        assert!(
            texts.iter().any(|t| t.contains("А вот и добыча!")),
            "не найдено известное системное сообщение"
        );
        // Авторы из этой записи.
        let authors: Vec<&str> = lines.iter().map(|l| l.author.as_str()).collect();
        assert!(authors.iter().any(|a| a.contains("Sonker")));
    }
}
