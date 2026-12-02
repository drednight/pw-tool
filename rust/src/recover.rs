// Восстановление ключа сессии, когда рукопожатия в записи нет.
//
// Проблема: запись началась с середины соединения. Рукопожатия в ней нет,
// значит ключ сессии неизвестен — а без него RC4 не расшифровать.
//
// Но есть два пути:
//
//  1. **Догнать RC4.** Ключ может быть известен из keys.txt (тот же сервер,
//     та же сессия), но неизвестно, сколько байт ключевого потока уже
//     израсходовано до начала записи. Перебираем сдвиг и проверяем каждый
//     вариант: если после сдвига поток читается — сдвиг найден.
//
//  2. **Взять ключ соседней сессии.** Ключи в keys.txt привязаны к соединению
//     (TCP-портам и адресам), а не к логину в игре. Перебираем все ключи из
//     кэша и все сдвиги — и берём тот, после которого поток осмыслен.
//
// ГЛАВНОЕ ПРАВИЛО: кандидат подтверждается СТРОГО, а не «похоже».
//
//  * Клиентский поток после RC4 — это обычный GNET. Разобранные подряд
//    пакеты образуют длинную цепочку. У мусора цепочка обрывается сразу,
//    у настоящего потока в реальной записи — 146 пакетов подряд.
//    Одного «похожего» пакета мало: цепочка из десятков пакетов подряд —
//    признак настоящего ключа.
//
//  * Серверный поток после RC4 — это MPPC (сжатие словарём), а не GNET.
//    Проверять его как GNET бессмысленно: правильный ключ даёт «мусор».
//    Правильный признак: блоки MPPC разбираются без сбоя ПОСЛЕ первых
//    удачных блоков, а распакованный поток снова читается как GNET.
//
// Перебор линейный. Ключевой поток RC4 не зависит от данных, поэтому он
// генерируется ОДИН раз на весь перебор, а сдвиг берётся срезом. Раньше для
// каждого сдвига заново создавался RC4 и пропускалось N байт — квадратичная
// работа (при пределе 4 МБ сдвига это часы молчания вместо секунд).
//
// И проверка тоже инкрементальная: чтобы понять, что цепочка пакетов идёт
// подряд, расшифровываются только те байты, до которых цепочка дошла.
// На мусоре это первые десятки байт — перебор миллиона сдвигов занимает
// секунды, а не минуты.

use std::collections::BTreeSet;

use crate::crypto::Rc4;
use crate::gnet;
use crate::mppc;

/// Направление потока: что находится в открытом виде после RC4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Клиент → сервер: обычный GNET, без сжатия.
    Client,
    /// Сервер → клиент: MPPC — сжатый словарём поток.
    Server,
}

/// Найденный сдвиг ключевого потока и качество расшифровки.
#[derive(Clone, Debug)]
pub struct SkipHit {
    /// Сдвиг: сколько байт ключевого потока уже израсходовано.
    pub skip: usize,
    /// Оценка качества расшифровки: 0..=100.
    pub score: u32,
    /// Подробности для отчёта.
    pub detail: String,
}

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

/// Максимальный сдвиг ключевого потока: больше 4 МБ до начала записи не бывает.
pub const MAX_SKIP: usize = 4 * 1024 * 1024;

/// Минимальная цепочка пакетов, чтобы сдвиг попал в кандидаты.
const MIN_CHAIN: usize = 8;

/// Минимальная цепочка для строгого подтверждения ключа.
const STRICT_CHAIN: usize = 20;

/// Сколько пакетов просматриваем при дешёвой проверке.
const WALK_PACKETS: usize = 64;

/// Размер окна, в котором идёт цепочка при дешёвой проверке.
const WALK_BUF: usize = 16 * 1024;

/// Насколько далеко от начала потока искать границу пакетов.
const ALIGN_WINDOW: usize = 32;

/// Длина пробы для серверной проверки (MPPC).
const SRV_PROBE: usize = 64;

/// Минимум байт, которые должен распаковать MPPC, чтобы сдвиг считался
/// кандидатом. На мусоре распаковывается обычно 0..3 байта.
const SRV_MIN_LITERALS: usize = 32;

/// Минимум зашифрованных данных, иначе искать нечего.
const MIN_CIPHER: usize = 256;

/// Сколько кандидатов проверять полностью.
const MAX_FULL_CHECKS: usize = 256;

/// Оценка, при которой расшифровка считается удачной.
const ACCEPT_SCORE: u32 = 70;

/// Насколько лучший кандидат должен быть от второго. Если разница меньше,
/// выбрать нельзя: значит, критерий не различает варианты.
const MARGIN: u32 = 15;

/// Найти сдвиг ключевого потока, при котором данные читаются.
///
/// `cipher` — зашифрованные байты потока (как есть в pcap), `dir` — что там
/// находится после RC4. Возвращает лучший подтверждённый сдвиг.
pub fn find_skip(
    key: &[u8; 16],
    cipher: &[u8],
    max_skip: usize,
    dir: Direction,
) -> Option<SkipHit> {
    if cipher.len() < MIN_CIPHER {
        return None;
    }
    // Ключевой поток не зависит от данных: генерируем один раз на весь
    // перебор, сдвиг берётся срезом. Линейная работа вместо квадратичной.
    let mut rc = Rc4::new(key);
    let stream = rc.keystream(max_skip + cipher.len());

    // Сначала дешёвый проход: поток выровнен по границе пакета.
    if let Some(hit) = best_hit(cipher, &stream, max_skip, dir, false) {
        return Some(hit);
    }
    if dir == Direction::Server {
        // Серверный поток выравнивается по границам блоков MPPC, а не пакетов
        // GNET, — искать границу рядом не нужно.
        return None;
    }
    // Дешёвый проход ничего не дал: запись началась с середины пакета,
    // граница рядом с началом. Этот проход в несколько раз дороже, поэтому
    // идёт только когда дешёвый не справился.
    best_hit(cipher, &stream, max_skip, dir, true)
}

/// Отобрать лучший подтверждённый сдвиг.
///
/// `align` — искать ли границу пакета рядом с началом потока.
fn best_hit(
    cipher: &[u8],
    stream: &[u8],
    max_skip: usize,
    dir: Direction,
    align: bool,
) -> Option<SkipHit> {
    let mut cands = match dir {
        Direction::Client => client_candidates(cipher, stream, max_skip, align),
        Direction::Server => server_candidates(cipher, stream, max_skip),
    };
    if cands.is_empty() {
        return None;
    }
    // Лучшие по дешёвой оценке идут первыми: настоящий кандидат обычно
    // сразу выделяется длиной цепочки.
    cands.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    // Полная проверка лучших кандидатов.
    let mut scored: Vec<(usize, u32, String)> = Vec::new();
    for (skip, _) in cands.iter().take(MAX_FULL_CHECKS) {
        let plain = xor_all(cipher, &stream[*skip..*skip + cipher.len()]);
        let Some((score, detail)) = evaluate(&plain, dir) else {
            continue;
        };
        scored.push((*skip, score, detail));
    }
    if scored.is_empty() {
        return None;
    }
    scored.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    let (skip, score, detail) = scored[0].clone();
    if score < ACCEPT_SCORE {
        return None;
    }
    // Если второй кандидат почти такой же — выбрать нельзя.
    if let Some(second) = scored.get(1) {
        if score < second.1 + MARGIN {
            return None;
        }
    }
    Some(SkipHit {
        skip,
        score,
        detail,
    })
}

/// Сдвиг клиентского потока: строгий признак — цепочка GNET-пакетов.
///
/// Проверочные функции: ими пользуются тесты, сам поиск ключа идёт
/// другим путём (перебором RC4 по всем сдвигам разом).
#[allow(dead_code)]
pub fn find_client_skip(key: &[u8; 16], cipher: &[u8], max_skip: usize) -> Option<SkipHit> {
    find_skip(key, cipher, max_skip, Direction::Client)
}

/// Сдвиг серверного потока: строгий признак — блоки MPPC без сбоев.
///
/// Проверочная функция — см. `find_client_skip`.
#[allow(dead_code)]
pub fn find_server_skip(key: &[u8; 16], cipher: &[u8], max_skip: usize) -> Option<SkipHit> {
    find_skip(key, cipher, max_skip, Direction::Server)
}

/// Кандидаты клиентского направления: длина цепочки GNET-пакетов.
///
/// Поток расшифровывается на ходу, по мере продвижения цепочки, — на мусоре
/// это первые десятки байт. `align` — искать ли границу пакета рядом с
/// началом потока (запись могла начаться с середины пакета).
fn client_candidates(
    cipher: &[u8],
    stream: &[u8],
    max_skip: usize,
    align: bool,
) -> Vec<(usize, u32)> {
    let mut buf = vec![0u8; WALK_BUF];
    let mut out = Vec::new();
    for skip in 0..=max_skip {
        let ks = &stream[skip..];
        let mut best = 0usize;
        if align {
            for start in 0..=ALIGN_WINDOW {
                let n = chain_probe(cipher, ks, &mut buf, WALK_PACKETS, start);
                if n > best {
                    best = n;
                }
            }
        } else {
            best = chain_probe(cipher, ks, &mut buf, WALK_PACKETS, 0);
        }
        if best >= MIN_CHAIN {
            out.push((skip, best as u32));
        }
    }
    out
}

/// Кандидаты серверного направления: сколько байт распаковал MPPC.
///
/// При неверном сдвиге декодер отрывается на первом же испорченном блоке,
/// то есть распаковывает 0..3 байта. Настоящий ключ распаковывает поток
/// байт за байтом.
fn server_candidates(cipher: &[u8], stream: &[u8], max_skip: usize) -> Vec<(usize, u32)> {
    let probe_len = SRV_PROBE.min(cipher.len());
    let mut probe = vec![0u8; probe_len];
    let mut decoded: Vec<u8> = Vec::with_capacity(1024);
    let mut out = Vec::new();
    for skip in 0..=max_skip {
        let ks = &stream[skip..];
        for i in 0..probe_len {
            probe[i] = cipher[i] ^ ks[i];
        }
        decoded.clear();
        let (_blocks, bad) = mppc::decode_chunk(&probe, &mut decoded);
        if bad > 0 || decoded.len() < SRV_MIN_LITERALS {
            continue;
        }
        out.push((skip, decoded.len() as u32));
    }
    out
}

/// Пройти по цепочке пакетов от начала потока, расшифровывая на ходу.
///
/// Возвращает число пакетов в цепочке. Окно `buf` расшифровывается
/// лениво: сначала заголовок, потом тело, — чтобы на мусоре тратилось
/// несколько байт, а не весь буфер.
fn chain_probe(
    cipher: &[u8],
    ks: &[u8],
    buf: &mut [u8],
    max_packets: usize,
    start: usize,
) -> usize {
    let mut filled = 0usize;
    let mut off = start;
    let mut n = 0usize;
    while n < max_packets {
        // Заголовок пакета — максимум 9 байт (тип + длина).
        let need = off + 9;
        if need > buf.len() {
            break;
        }
        xor_window(buf, &mut filled, cipher, ks, need);
        let Some((_kind, body, len)) = gnet::header_at(&buf[..filled], off) else {
            break;
        };
        let end = body + len;
        if end > buf.len() {
            break;
        }
        // Тело нужно расшифровать, иначе следующий заголовок — мусор.
        xor_window(buf, &mut filled, cipher, ks, end);
        off = end;
        n += 1;
    }
    n
}

/// Полная проверка кандидата: подтверждает ли сдвиг ключ.
fn evaluate(plain: &[u8], dir: Direction) -> Option<(u32, String)> {
    match dir {
        Direction::Client => evaluate_client(plain),
        Direction::Server => evaluate_server(plain),
    }
}

/// Оценка клиентского потока (обычный GNET после RC4).
///
/// Строгие признаки:
///   * длинная цепочка пакетов подряд — у мусора она обрывается сразу;
///   * покрытие — сколько байт потока разобралось;
///   * повторяемость типов — в настоящем потоке типы повторяются.
fn evaluate_client(plain: &[u8]) -> Option<(u32, String)> {
    let (chain, off) = best_chain(plain, ALIGN_WINDOW);
    if chain < strict_chain(plain.len()) {
        return None;
    }
    let scan = gnet::scan(&plain[off..]);
    let mut types = BTreeSet::new();
    for p in &scan.packets {
        types.insert(p.kind);
    }
    let repetition = if types.is_empty() {
        0.0
    } else {
        scan.packets.len() as f64 / types.len() as f64
    };
    // Цепочка — главный признак, но короткий поток из сорока пакетов тоже
    // вполне настоящий, поэтому вклад цепочки насыщается на 60 пакетах.
    let chain_part = (chain.min(60) as f64 * 50.0 / 60.0) as u32;
    let cover_part = (scan.coverage() * 0.30) as u32;
    let rep_part = (repetition.min(8.0) * 2.5) as u32;
    let score = (chain_part + cover_part + rep_part).min(100);
    let detail = format!(
        "пакетов {}, цепочка {}, покрытие {:.1}%, типов {}",
        scan.packets.len(),
        chain,
        scan.coverage(),
        types.len()
    );
    Some((score, detail))
}

/// Оценка серверного потока (MPPC после RC4).
///
/// Строгие признаки:
///   * блоки MPPC разбираются; сбоя ПОСЛЕ первых удачных блоков быть не
///     должно — это признак неверного ключа или неверного выравнивания;
///   * распакованный поток читается как GNET — значит, это настоящие данные.
fn evaluate_server(plain: &[u8]) -> Option<(u32, String)> {
    let mut out = Vec::new();
    let st = mppc::decode_chunk_resync_stats(plain, &mut out);
    if st.blocks == 0 {
        return None;
    }
    if st.bad_after_good > 0 {
        return None;
    }
    let chain = gnet::chain_len(&out);
    if chain < strict_chain(out.len()) {
        return None;
    }
    let blocks_part = (st.blocks.min(500) as f64 * 40.0 / 500.0) as u32;
    let chain_part = (chain.min(300) as f64 * 30.0 / 300.0) as u32;
    let score = (blocks_part + chain_part + 30).min(100);
    let detail = format!(
        "блоков MPPC {}, плохих {}, цепочка {}, распаковано {} байт",
        st.blocks,
        st.bad,
        chain,
        out.len()
    );
    Some((score, detail))
}

/// Порог цепочки для строгого подтверждения.
///
/// В коротком потоке и два десятка пакетов — уже много, поэтому порог
/// снижается пропорционально размеру.
fn strict_chain(len: usize) -> usize {
    STRICT_CHAIN.min((len / 32).max(4))
}

/// Самая длинная цепочка пакетов, начинающаяся не дальше `window` байт
/// от начала буфера. Возвращает (длина цепочки, смещение).
fn best_chain(buf: &[u8], window: usize) -> (usize, usize) {
    let limit = window.min(buf.len().saturating_sub(1));
    let mut best = (0usize, 0usize);
    for off in 0..=limit {
        let n = gnet::chain_len(&buf[off..]);
        if n > best.0 {
            best = (n, off);
        }
    }
    best
}

/// Расшифровать окно `[filled, need)` потока.
fn xor_window(buf: &mut [u8], filled: &mut usize, cipher: &[u8], ks: &[u8], need: usize) {
    let need = need.min(buf.len()).min(cipher.len());
    for i in *filled..need {
        buf[i] = cipher[i] ^ ks[i];
    }
    *filled = need;
}

/// Расшифровать поток целиком по ключевому потоку.
fn xor_all(cipher: &[u8], ks: &[u8]) -> Vec<u8> {
    cipher
        .iter()
        .zip(ks.iter())
        .map(|(a, b)| a ^ b)
        .collect()
}

/// Перебрать все ключи из кэша и все сдвиги — найти тот, после которого
/// поток читается.
///
/// `client_cipher` — зашифрованные байты клиента (после RC4 — GNET),
/// `server_cipher` — зашифрованные байты сервера (после RC4 — MPPC).
///
/// Клиентское направление — строгий критерий: подтверждает ключ цепочка
/// GNET-пакетов. Серверное оценивается через MPPC: блоки должны разбираться
/// без сбоя после первых удачных.
pub fn recover_from_cache(
    client_cipher: &[u8],
    server_cipher: &[u8],
    keys: &[crate::keys::CachedKey],
    max_skip: usize,
) -> Option<Recovered> {
    let mut best: Option<Recovered> = None;
    for key in keys {
        // Строгий признак: клиентский поток — обычный GNET.
        let hit_c = find_skip(&key.key_c, client_cipher, max_skip, Direction::Client);
        // Сервер проверяем, только если клиент уже подтвердил ключ: иначе
        // тратим секунды перебора впустую. Если клиентских данных в записи
        // нет — сервер становится единственным источником.
        let hit_s = if hit_c.is_some() || client_cipher.len() < MIN_CIPHER {
            find_skip(&key.key_s, server_cipher, max_skip, Direction::Server)
        } else {
            None
        };
        if hit_c.is_none() && hit_s.is_none() {
            continue;
        }
        let score = match (&hit_c, &hit_s) {
            (Some(c), Some(s)) => (c.score + s.score) / 2,
            (Some(c), None) => c.score,
            (None, Some(s)) => s.score,
            (None, None) => 0,
        };
        if best.as_ref().map_or(true, |b| score > b.score) {
            let mut note = String::new();
            match &hit_c {
                Some(c) => note.push_str(&format!(
                    "клиент: сдвиг {} байт, {} (оценка {} из 100); ",
                    c.skip, c.detail, c.score
                )),
                None => note.push_str("клиент: подтверждения нет; "),
            }
            match &hit_s {
                Some(s) => note.push_str(&format!(
                    "сервер: сдвиг {} байт, {} (оценка {} из 100)",
                    s.skip, s.detail, s.score
                )),
                None => note.push_str("сервер: выравнивание не найдено"),
            }
            best = Some(Recovered {
                skip_server: hit_s.as_ref().map(|s| s.skip).unwrap_or(0),
                skip_client: hit_c.as_ref().map(|c| c.skip).unwrap_or(0),
                score,
                note,
            });
        }
    }
    best
}

/// Проверить, что сдвиг действительно даёт читаемый поток.
///
/// Проверочная функция — см. `find_client_skip`.
#[allow(dead_code)]
pub fn verify_skip(key: &[u8; 16], cipher: &[u8], skip: usize) -> Option<u32> {
    let mut rc = Rc4::new(key);
    rc.skip(skip);
    let plain = rc.crypt(cipher);
    let (score, _) = evaluate(&plain, Direction::Client)?;
    Some(score)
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
    fn skip_zero_finds_plain_stream() {
        let plain = realistic_stream();
        let key = [7u8; 16];
        let mut rc = Rc4::new(&key);
        let cipher = rc.crypt(&plain);
        let hit = find_client_skip(&key, &cipher, 0).expect("сдвиг должен найтись");
        assert_eq!(hit.skip, 0);
        assert!(hit.score >= 70, "оценка слишком низкая: {}", hit.score);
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
        let hit = find_client_skip(&key, &cipher, 64).expect("сдвиг должен найтись");
        assert_eq!(hit.skip, 37, "найден сдвиг {}, ожидался 37", hit.skip);
        assert!(hit.score >= 70, "оценка слишком низкая: {}", hit.score);
    }

    #[test]
    fn random_data_is_not_accepted() {
        let mut buf = Vec::new();
        let mut x: u32 = 999;
        for _ in 0..4096 {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            buf.push((x >> 16) as u8);
        }
        let key = [1u8; 16];
        assert!(find_client_skip(&key, &buf, 0).is_none());
        assert!(find_server_skip(&key, &buf, 0).is_none());
    }

    #[test]
    fn wrong_key_is_not_accepted() {
        // Тот же поток, но ключ другой: цепочки быть не должно.
        let plain = realistic_stream();
        let key = [3u8; 16];
        let other = [4u8; 16];
        let mut rc = Rc4::new(&key);
        let cipher = rc.crypt(&plain);
        assert!(find_client_skip(&other, &cipher, 64).is_none());
    }

    #[test]
    fn server_stream_is_not_judged_as_gnet() {
        // Серверный поток после RC4 — MPPC, а не GNET. Обычный GNET-поток
        // серверным критерием не подтверждается.
        let plain = realistic_stream();
        let key = [9u8; 16];
        let mut rc = Rc4::new(&key);
        let cipher = rc.crypt(&plain);
        assert!(find_client_skip(&key, &cipher, 0).is_some());
        assert!(find_server_skip(&key, &cipher, 0).is_none());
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

    #[test]
    fn unaligned_capture_is_still_found() {
        // Запись началась с середины пакета: цепочка с нуля не идёт, но
        // граница рядом — и сдвиг всё равно находится.
        let plain = realistic_stream();
        let key = [11u8; 16];
        let mut rc = Rc4::new(&key);
        rc.skip(13);
        let cipher = rc.crypt(&plain);
        // Обрезаем первые 7 байт: поток начинается с середины пакета, а
        // ключевой поток сдвинулся ещё на 7 байт.
        let cut = &cipher[7..];
        let hit = find_client_skip(&key, cut, 32).expect("сдвиг должен найтись");
        assert_eq!(hit.skip, 20, "найден сдвиг {}, ожидался 20", hit.skip);
        assert!(hit.score >= 70, "оценка слишком низкая: {}", hit.score);
    }
}
