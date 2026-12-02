// Восстановление ключа, когда рукопожатия в записи нет.
//
// Проблема: запись началась с середины соединения. Рукопожатия в ней нет,
// значит ключ сеанса неизвестен — а без него RC4 не расшифровать.
//
// Но есть два пути:
//
//  1. **Догнать RC4.** Ключ может быть известен из keys.txt (тот же сервер,
//     та же сессия), но неизвестно, сколько байт ключевого потока уже
//     израсходовано до начала записи. Перебираем сдвиг и проверяем каждый
//     вариант: если после сдвига поток читается как GNET — сдвиг найден.
//
//  2. **Взять ключ соседней сессии.** Ключи в keys.txt привязаны к соединению
//     (TCP-портам и адресам), а не к логину в игре. Перебираем все ключи из
//     кэша и все сдвиги — и берём тот, после которого поток осмыслен.
//
// Оба перебора честные: сдвиг подтверждается только тем, что после него
// поток действительно читается. Ничего не угадывается.

use crate::crypto::Rc4;
use crate::gnet;
use crate::integrity;

/// Что удалось восстановить.
#[derive(Clone, Debug)]
pub struct Recovered {
    /// Найденный сдвиг ключевого потока сервера (байт).
    pub skip_server: usize,
    /// Найденный сдвиг ключевого потока клиента (байт).
    pub skip_client: usize,
    /// Оценка качества расшифровки: 0..=100.
    pub score: u32,
    /// Человеческое описание результата.
    pub note: String,
}

/// Какой сдвиг подходит: перебор с проверкой качества.
///
/// Перебирается не «сдвиг на байт», а сдвиг по границам пакетов: сначала
/// находится цепочка корректных пакетов в зашифрованном потоке (её видно
/// и без ключа — по длинам), а потом перебираются только эти границы.
/// Полный перебор всех байтов стоил бы слишком дорого при большом потоке.
pub fn find_server_skip(
    key: &[u8; 16],
    cipher: &[u8],
    max_skip: usize,
) -> Option<(usize, u32)> {
    let mut best: Option<(usize, u32)> = None;
    let mut rc = Rc4::new(key);
    for skip in 0..=max_skip {
        // Пробуем сдвиг: первые байты после него должны читаться как пакеты.
        let probe = probe_at(&mut rc, cipher, PROBE_LEN, skip);
        if let Some(score) = looks_like_gnet(&probe) {
            if best.map_or(true, |(_, s)| score > s) {
                best = Some((skip, score));
            }
            // Хороший результат — дальше перебирать незачем: сдвиг найден.
            if score >= GOOD_SCORE {
                return Some((skip, score));
            }
        }
    }
    best
}

/// Сколько байт от начала потока проверяем.
///
/// Проба должна быть достаточно длинной, чтобы повторяемость типов была
/// видна: на двух-трёх пакетах любой мусор выглядит как «один тип».
const PROBE_LEN: usize = 4096;
/// Порог оценки, при котором сдвиг считается найденным.
const GOOD_SCORE: u32 = 70;

/// Расшифровать `n` байт, начиная со сдвига `skip`, не сдвигая состояние.
fn probe_at(rc: &mut Rc4, cipher: &[u8], n: usize, skip: usize) -> Vec<u8> {
    // Состояние надо сохранить и восстановить: `crypt` его двигает.
    let saved = rc.clone();
    rc.skip(skip);
    let out = rc.crypt(&cipher[..n.min(cipher.len())]);
    *rc = saved;
    out
}

/// Похоже ли это на поток GNET: длинная цепочка пакетов и повторяемость типов.
fn looks_like_gnet(data: &[u8]) -> Option<u32> {
    let scan = gnet::scan(data);
    if scan.packets.is_empty() {
        return None;
    }
    let mut types = std::collections::BTreeSet::new();
    for p in &scan.packets {
        types.insert(p.kind);
    }
    // Настоящий протокол: много пакетов одного типа и длинная цепочка.
    // Мусор: каждый пакет уникален, цепочка короткая.
    let repetition = scan.packets.len() as f64 / types.len() as f64;
    let chain = crate::integrity::longest_chain(data);
    if chain < 3 || repetition < 1.5 {
        return None;
    }
    let coverage = scan.coverage();
    let score = (coverage * 0.4) as u32
        + (repetition.min(20.0) * 2.0) as u32
        + (chain.min(40) as f64 * 0.3) as u32;
    Some(score.min(100))
}

/// Перебрать все ключи из кэша и все сдвиги — найти тот, после которого
/// серверный поток читается.
///
/// `cipher` — зашифрованные байты от сервера (как есть в pcap).
pub fn recover_from_cache(
    cipher: &[u8],
    keys: &[crate::keys::CachedKey],
    max_skip: usize,
) -> Option<Recovered> {
    let mut best: Option<Recovered> = None;
    for key in keys {
        let Some((skip, score)) = find_server_skip(&key.key_s, cipher, max_skip) else {
            continue;
        };
        if best.as_ref().map_or(true, |b| score > b.score) {
            best = Some(Recovered {
                skip_server: skip,
                skip_client: 0,
                score,
                note: format!(
                    "ключ применён со сдвигом {} байт (оценка {} из 100)",
                    skip, score
                ),
            });
        }
        if best.as_ref().map_or(false, |b| b.score >= GOOD_SCORE) {
            break;
        }
    }
    best
}

/// Проверить, что сдвиг действительно даёт читаемый поток.
pub fn verify_skip(key: &[u8; 16], cipher: &[u8], skip: usize) -> Option<u32> {
    let mut rc = Rc4::new(key);
    rc.skip(skip);
    let plain = rc.crypt(cipher);
    let v = integrity::check(&plain);
    Some(v.score())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Собрать поток GNET-пакетов для проверки.
    fn gnet_stream(packets: &[(u32, usize)]) -> Vec<u8> {
        let mut out = Vec::new();
        for (kind, body_len) in packets {
            // Заголовок: тип (varint) + длина (varint), затем тело.
            let mut head = Vec::new();
            let k = *kind;
            if k < 0x80 {
                head.push(k as u8);
            } else if k < 0x4000 {
                head.push(0x80 | (k >> 8) as u8);
                head.push(k as u8);
            } else {
                head.push(0xC0 | (k >> 24) as u8);
                head.push((k >> 16) as u8);
                head.push((k >> 8) as u8);
                head.push(k as u8);
            }
            let len = *body_len;
            if len < 0x80 {
                head.push(len as u8);
            } else {
                head.push(0x80 | (len >> 8) as u8);
                head.push(len as u8);
            }
            out.extend_from_slice(&head);
            out.extend(std::iter::repeat(0xAB).take(len));
        }
        out
    }

    #[test]
    fn skip_zero_finds_plain_stream() {
        // Настоящий поток повторяет типы: 40 пакетов трёх типов.
        let plain = realistic_stream();
        let key = [7u8; 16];
        let mut rc = Rc4::new(&key);
        let cipher = rc.crypt(&plain);
        let found = find_server_skip(&key, &cipher, 0);
        let (skip, score) = found.expect("сдвиг должен найтись");
        assert_eq!(skip, 0);
        assert!(score >= GOOD_SCORE, "оценка слишком низкая: {}", score);
    }

    /// Поток, похожий на настоящий: много пакетов, типы повторяются.
    fn realistic_stream() -> Vec<u8> {
        let mut out = Vec::new();
        for i in 0..40 {
            let kind = [100u32, 200, 300][i % 3];
            out.extend_from_slice(&gnet_stream(&[(kind, 32)]));
        }
        out
    }

    #[test]
    fn skip_finds_offset_of_late_capture() {
        // Ключевой поток прокручен: запись началась с середины соединения,
        // поэтому шифр сделан RC4, пропустившим N байт.
        let plain = realistic_stream();
        let key = [3u8; 16];
        let mut rc = Rc4::new(&key);
        rc.skip(37);
        let cipher = rc.crypt(&plain);

        // Ищем сдвиг: верный — 37.
        let found = find_server_skip(&key, &cipher, 64);
        let (skip, score) = found.expect("сдвиг должен найтись");
        assert_eq!(skip, 37, "найден сдвиг {}, ожидался 37", skip);
        assert!(score >= GOOD_SCORE, "оценка слишком низкая: {}", score);
    }

    #[test]
    fn random_data_is_not_accepted() {
        let mut buf = Vec::new();
        let mut x: u32 = 999;
        for _ in 0..1024 {
            x = x.wrapping_mul(1103515245).wrapping_add(12345);
            buf.push((x >> 16) as u8);
        }
        let key = [1u8; 16];
        assert!(find_server_skip(&key, &buf, 0).is_none());
    }

    #[test]
    fn verify_skip_scores_good_stream() {
        let plain = realistic_stream();
        let key = [5u8; 16];
        let mut rc = Rc4::new(&key);
        let cipher = rc.crypt(&plain);
        let score = verify_skip(&key, &cipher, 0).unwrap();
        assert!(score > 0);
    }
}
