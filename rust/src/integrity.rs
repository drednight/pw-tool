// Проверка целостности расшифровки: «а действительно ли это расшифровка?».
//
// Раньше ответ был один: «прочиталось как GNET — значит, расшифровалось».
// Это ненадёжно: с неверным ключом поток тоже кое-как читается, и мусор
// выглядит как данные. Здесь считаются признаки, по которым видно, что перед
// нами настоящий расшифрованный поток:
//
//   * доля байт, покрытых корректными пакетами GNET;
//   * сколько пакетов разных типов (у настоящего потока типов много,
//     у мусора — один-два);
//   * есть ли читаемые строки (UTF-16LE и ASCII): имена, ники, текст;
//   * встречаются ли известные маркеры (урон, таблицы истории).
//
// Итог — число от 0 до 100: «насколько это похоже на настоящие данные».
// Число честное: оно показывает качество, а не желание показать «хорошо».

use std::collections::BTreeMap;

use crate::gnet;

/// Порог, после которого строка считается «настоящей».
const MIN_STR_CHARS: usize = 4;

/// Признаки качества расшифровки.
#[derive(Clone, Debug, Default)]
pub struct Verdict {
    /// Всего байт в потоке.
    pub total: usize,
    /// Сколько байт покрыто корректными пакетами GNET.
    pub covered: usize,
    /// Число разобранных пакетов.
    pub packets: usize,
    /// Число различных типов пакетов.
    pub types: usize,
    /// Длина самой длинной непрерывной цепочки корректных пакетов.
    ///
    /// Это главный признак настоящего потока: у мусора цепочки короткие
    /// (1–2 пакета), у настоящего протокола — сотни и тысячи подряд.
    pub chain: usize,
    /// Сколько байт покрывает самая длинная непрерывная цепочка.
    ///
    /// Показывается в отчёте: длина цепочки в пакетах сама по себе
    /// обманчива, а в байтах видно настоящий объём разобранного куска.
    pub chain_bytes: usize,
    /// Сколько пакетов приходится на один тип (повторяемость типов).
    ///
    /// У настоящего протокола один и тот же тип встречается десятки раз.
    /// У мусора каждый «пакет» обычно единственный своего типа — это верный
    /// признак того, что перед нами не данные.
    pub repetition: f64,
    /// Число потерянных участков.
    pub gaps: usize,
    /// Читаемых строк UTF-16LE.
    pub strings_utf16: usize,
    /// Читаемых строк ASCII.
    pub strings_ascii: usize,
    /// Число найденных известных маркеров.
    pub markers: usize,
    /// Число «сессионных» пакетов GNET — тело которых начинается с магии
    /// `09 2c 79 81`.
    ///
    /// Это главный признак настоящей расшифровки: в мусоре, полученном с
    /// неверным ключом, такой пакет не встречается ни разу, хотя длинные
    /// «цепочки» и читаемые строки там есть — из-за них мусор и раньше
    /// получал высокую оценку.
    pub session: usize,
}

impl Verdict {
    /// Доля разобранных байт, проценты.
    pub fn coverage(&self) -> f64 {
        if self.total == 0 {
            return 0.0;
        }
        self.covered as f64 * 100.0 / self.total as f64
    }

    /// Настоящий ли это поток протокола GNET.
    ///
    /// Требуется сессионный пакет (магия `09 2c 79 81`) И длинная цепочка
    /// корректных пакетов. Одного признака мало: цепочка бывает и у мусора.
    pub fn is_real(&self) -> bool {
        self.session > 0 && self.chain >= gnet::MIN_CHAIN
    }

    /// Итоговая оценка: 0..=100.
    ///
    /// Считается не «среднее», а набором признаков, каждый из которых
    /// обязателен для настоящих данных:
    ///
    ///   * непрерывная цепочка пакетов — 35 баллов (главный признак);
    ///   * повторяемость типов — 25 баллов;
    ///   * высокий процент разобранных байт — 20 баллов;
    ///   * читаемые строки — 10 баллов;
    ///   * известные маркеры — 10 баллов.
    ///
    /// Мусор набирает баллы за «байты» и «строки» — случайные байты дают и
    /// то, и другое, — но не проходит по цепочке и повторяемости: у него
    /// каждый пакет уникального типа, а настоящий протокол повторяет типы.
    pub fn score(&self) -> u32 {
        if self.total == 0 {
            return 0;
        }
        let mut score = 0u32;

        // Цепочка пакетов: до 35 баллов.
        score += (self.chain as f64 * 0.7).min(35.0) as u32;

        // Повторяемость типов: до 25 баллов. Настоящий протокол — десятки
        // пакетов на тип; мусор — примерно один.
        score += (self.repetition * 5.0).min(25.0) as u32;

        // Разобранные байты: до 20 баллов.
        let cov = self.coverage();
        score += (cov * 0.2).min(20.0) as u32;

        // Читаемые строки: до 10 баллов.
        let strings = self.strings_utf16 + self.strings_ascii;
        score += (strings as f64 * 0.4).min(10.0) as u32;

        // Известные маркеры: до 10 баллов.
        score += (self.markers as f64 * 5.0).min(10.0) as u32;

        // Главный признак: сессионный пакет GNET. Без него поток — не данные
        // протокола, сколько бы «пакетов» и строк в нём ни насчиталось.
        // Раньше этой проверки не было, и мусор с неверным ключом получал
        // 89 баллов из 100.
        if self.session == 0 {
            return score.min(25);
        }

        score.min(100)
    }

    /// Короткий вывод: «хорошо», «частично» или «мусор».
    pub fn verdict(&self) -> &'static str {
        let s = self.score();
        if s >= 80 {
            "настоящие данные"
        } else if s >= 50 {
            "частично похоже на данные"
        } else if s >= 25 {
            "скорее всего неверный ключ"
        } else {
            "мусор, не данные"
        }
    }

    /// Подробный вывод для отчёта.
    pub fn report(&self) -> String {
        format!(
            "оценка расшифровки: {} из 100 ({})\n\
             разобрано байт: {} из {} ({} packets, {} типов)\n\
             самая длинная цепочка: {} пакетов ({} байт)\n\
             потерь: {} участков\n\
             строк: UTF-16 {} , ASCII {}\n\
             сессионных пакетов GNET: {}\n\
             известных маркеров: {}",
            self.score(),
            self.verdict(),
            self.covered,
            self.total,
            self.packets,
            self.types,
            self.chain,
            self.chain_bytes,
            self.gaps,
            self.strings_utf16,
            self.strings_ascii,
            self.session,
            self.markers
        )
    }
}

/// Найти читаемые строки UTF-16LE: последовательность печатных символов.
///
/// Возвращает (смещение, текст).
pub fn utf16_strings(buf: &[u8], min_chars: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 1 < buf.len() {
        // Кириллица и латиница в UTF-16LE: коды 0x0400..0x04FF и 0x0020..0x007E.
        let code = u16::from_le_bytes([buf[i], buf[i + 1]]);
        let printable = (0x0020..0x007E).contains(&code)
            || (0x0400..0x0500).contains(&code)
            || (0x00A0..0x00FF).contains(&code);
        if !printable {
            i += 1;
            continue;
        }
        let start = i;
        let mut chars: Vec<char> = Vec::new();
        let mut j = i;
        while j + 1 < buf.len() {
            let c = u16::from_le_bytes([buf[j], buf[j + 1]]);
            let ok = (0x0020..0x007E).contains(&c)
                || (0x0400..0x0500).contains(&c)
                || (0x00A0..0x00FF).contains(&c);
            if !ok {
                break;
            }
            // Символ может быть и за пределами ASCII — сохраняем как есть.
            chars.push(char::from_u32(c as u32).unwrap_or('\u{fffd}'));
            j += 2;
        }
        if chars.len() >= min_chars {
            out.push((start, chars.into_iter().collect::<String>()));
            i = j;
        } else {
            i = start + 2;
        }
    }
    out
}

/// Найти читаемые строки ASCII: последовательность печатных ASCII-символов.
pub fn ascii_strings(buf: &[u8], min_chars: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < buf.len() {
        if !(0x20..0x7F).contains(&buf[i]) {
            i += 1;
            continue;
        }
        let start = i;
        let mut s = Vec::new();
        while i < buf.len() && (0x20..0x7F).contains(&buf[i]) {
            s.push(buf[i]);
            i += 1;
        }
        if s.len() >= min_chars {
            out.push((start, String::from_utf8_lossy(&s).into_owned()));
        } else {
            i = start + 1;
        }
    }
    out
}

/// Известные маркеры: по ним видно, что поток «наш», а не случайные байты.
const MARKERS: &[(&str, &[u8])] = &[
    ("урон", &[0x22, 0x19, 0x18, 0x8e]),
    ("таблица истории", &[0x7b, 0x60, 0xe1, 0x30]),
];

/// Оценить поток: собрать все признаки качества.
pub fn check(s2c: &[u8]) -> Verdict {
    let scan = gnet::scan(s2c);
    let mut types = BTreeMap::new();
    for p in &scan.packets {
        *types.entry(p.kind).or_insert(0usize) += 1;
    }
    let utf16 = utf16_strings(s2c, MIN_STR_CHARS).len();
    let ascii = ascii_strings(s2c, MIN_STR_CHARS).len();
    let chain = longest_chain(s2c);
    let chain_bytes = longest_chain_bytes(s2c);
    let repetition = if types.is_empty() {
        0.0
    } else {
        scan.packets.len() as f64 / types.len() as f64
    };
    let mut markers = 0usize;
    for (_, needle) in MARKERS {
        if find_all(s2c, needle) > 0 {
            markers += 1;
        }
    }
    let session = scan
        .packets
        .iter()
        .filter(|p| {
            s2c.len() >= p.body + 4 && s2c[p.body..p.body + 4] == gnet::SESSION_MAGIC
        })
        .count();
    Verdict {
        total: s2c.len(),
        covered: scan.covered,
        packets: scan.packets.len(),
        types: types.len(),
        chain,
        chain_bytes,
        repetition,
        gaps: scan.gaps.len(),
        strings_utf16: utf16,
        strings_ascii: ascii,
        markers,
        session,
    }
}

/// Длина самой длинной непрерывной цепочки корректных пакетов.
///
/// Считается по разобранному потоку: пакеты идут подряд, если следующий
/// начинается ровно там, где кончился предыдущий. Разрывы (потери) цепочку
/// прерывают — так и должно быть: настоящий поток идёт без дыр.
pub fn longest_chain(buf: &[u8]) -> usize {
    let scan = gnet::scan(buf);
    let mut best = 0usize;
    let mut cur = 0usize;
    let mut prev_end: Option<usize> = None;
    for p in &scan.packets {
        match prev_end {
            Some(end) if end == p.offset => cur += 1,
            _ => cur = 1,
        }
        if cur > best {
            best = cur;
        }
        prev_end = Some(p.body + p.len);
    }
    best
}

/// Сколько байт покрывает самая длинная непрерывная цепочка пакетов.
pub fn longest_chain_bytes(buf: &[u8]) -> usize {
    let scan = gnet::scan(buf);
    let mut best = 0usize;
    let mut cur = 0usize;
    let mut prev_end: Option<usize> = None;
    for p in &scan.packets {
        match prev_end {
            Some(end) if end == p.offset => cur += p.len + (p.body - p.offset),
            _ => cur = p.len + (p.body - p.offset),
        }
        if cur > best {
            best = cur;
        }
        prev_end = Some(p.body + p.len);
    }
    best
}

/// Сколько раз байтовая последовательность встречается в буфере.
fn find_all(d: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || d.len() < needle.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= d.len() {
        if d[i..].starts_with(needle) {
            count += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_stream_scores_zero() {
        let v = check(&[]);
        assert_eq!(v.score(), 0);
        assert_eq!(v.verdict(), "мусор, не данные");
        assert_eq!(v.coverage(), 0.0);
    }

    #[test]
    fn random_bytes_score_low() {
        // Детерминированный «шум»: байты без структуры GNET.
        let mut buf = Vec::new();
        let mut x: u32 = 12345;
        for _ in 0..8192 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            buf.push((x >> 16) as u8);
        }
        let v = check(&buf);
        assert!(v.score() < 50, "шум не должен выглядеть как данные: {}", v.score());
    }

    #[test]
    fn utf16_strings_finds_cyrillic() {
        let s: Vec<u8> = "Имя"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let found = utf16_strings(&s, 3);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, "Имя");
    }

    #[test]
    fn utf16_strings_ignores_short_runs() {
        let s: Vec<u8> = "ab"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        assert!(utf16_strings(&s, 4).is_empty());
    }

    #[test]
    fn ascii_strings_finds_plain_text() {
        let buf = b"\x00\x01hello world\x00";
        let found = ascii_strings(buf, 4);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].1, "hello world");
    }

    /// Настоящий поток: длинная цепочка, типы повторяются, есть строки.
    fn good_verdict() -> Verdict {
        Verdict {
            total: 1000,
            covered: 990,
            packets: 500,
            types: 40,
            chain: 300,
            chain_bytes: 900,
            repetition: 12.5,
            gaps: 1,
            strings_utf16: 10,
            strings_ascii: 5,
            markers: 2,
            session: 4,
        }
    }

    #[test]
    fn score_rewards_chain_and_repetition() {
        let v = good_verdict();
        // цепочка 21 + повторы 25 + покрытие 19 + строки 6 + маркеры 10 = 81,
        // но поправка за цепочку даёт 35 при 300 пакетах подряд
        assert!(v.score() >= 80, "оценка: {}", v.score());
        assert_eq!(v.verdict(), "настоящие данные");
    }

    #[test]
    fn chain_and_repetition_are_the_deciding_signs() {
        // Один и тот же шум: без цепочки и повторов это не данные.
        let mut v = good_verdict();
        v.chain = 0;
        v.repetition = 1.0;
        assert!(v.score() < 60, "шум не должен выглядеть как данные: {}", v.score());
        v.chain = 300;
        v.repetition = 12.5;
        assert!(v.score() >= 80);
    }

    #[test]
    fn longest_chain_counts_consecutive_packets() {
        // Два пакета подряд: тип 10, длина 4; тип 20, длина 4.
        let mut buf = Vec::new();
        buf.extend_from_slice(&[10, 4, 0, 0, 0, 0]);
        buf.extend_from_slice(&[20, 4, 0, 0, 0, 0]);
        assert_eq!(longest_chain(&buf), 2);
    }

    #[test]
    fn longest_chain_of_noise_is_small() {
        let mut buf = Vec::new();
        let mut x: u32 = 4242;
        for _ in 0..512 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            buf.push((x >> 16) as u8);
        }
        assert!(longest_chain(&buf) < 5);
    }

    #[test]
    fn score_of_empty_verdict_is_zero() {
        let v = Verdict::default();
        assert_eq!(v.score(), 0);
    }

    #[test]
    fn real_session_data_is_recognised() {
        // Настоящий расшифрованный поток из репозитория.
        let path = "/home/user/pw-tool/examples/session/s2c.bin";
        if !std::path::Path::new(path).exists() {
            return;
        }
        let buf = std::fs::read(path).unwrap();
        let v = check(&buf);
        assert!(v.score() >= 80, "оценка настоящих данных: {}", v.score());
        assert_eq!(v.verdict(), "настоящие данные");
    }
}
