// Разбор таблиц объектов мира: типы 6319, 6313, 6320, 6322, 6311.
//
// До этого разбора эти типы были самыми массовыми неизвестными в главной
// записи: 6320 — 2 890 байт, 6322 — 2 711, 6313 — 698, 6319 — 522,
// 6311 — 55. Вместе это больше четверти всех «нераспознанных» байт.
//
// ЧТО ДОКАЗАНО (проверено на трёх независимых записях: главная запись
// `PWtool/Записи/2026-12-03_16-18-06`, запись `2026-12-03_14-23-49` и
// эталонная `examples/session`; по ВСЕМ экземплярам каждого типа):
//
//   * тип 6319 (клиент -> сервер) — таблица пар «идентификатор, значение»:
//         7b 60 e1 30 | u8 count | count × (u32be id, u32be value)
//     count в наблюдениях: 24 и 40;
//
//   * тип 6313 (сервер -> клиент) — та же таблица пар, но без маркера,
//     а с ID сессии:
//         ID сессии | u8 count | count × (u32be id, u32be value)
//     count в наблюдениях: 24 и 62;
//
//   * тип 6320 (сервер -> клиент) — список объектов по 45 байт:
//         u32be(0) | u8 count | count × 45 байт
//     count в наблюдениях: 24 и 40;
//
//   * тип 6322 (сервер -> клиент) — список объектов по 45 байт с
//     префиксом и суффиксом:
//         u32be(0) | u16 | u8 count | count × 45 байт | 4 байта
//     count в наблюдениях: 60;
//
//   * тип 6311 (сервер -> клиент) — та же рамка, что и 6320:
//         u32be(0) | u8 count | count × 45 байт
//     count в наблюдениях: 0 и 1.
//
//   * запись объекта (45 байт) устроена одинаково во всех трёх типах:
//         @0  u32be id          — тот же идентификатор, что в паре таблицы
//         @4  u32be value       — то же значение, что в паре таблицы
//         @8  u32be object_id   — идентификатор объекта в мире,
//                                  старший байт 0x6b (у всех, кроме одной
//                                  записи типа 6311, где он нулевой)
//         @12 u32be field12     — смысл не доказан; в 6320 значения
//                                  не убывают (кандидат на расстояние)
//         @16 u32be mark        — метка: в 6320 у всех записей пакета она
//                                  одна и та же и совпадает с меткой из
//                                  пакета 6312 клиента
//         @20 25 байт хвоста    — смысл не доказан
//
//   * СВЯЗИ, проверенные на настоящих записях:
//         — пары (id, value) из 6320 совпадают по порядку с парами из
//           соответствующего запроса 6319;
//         — последние N строк ответа 6313 (N — размер запроса 6319)
//           совпадают с запросом, взятым в обратном порядке;
//         — ответ 6313 может содержать дополнительные строки сверху:
//           в наблюдениях 0 (count 24) и 22 (count 62) при запросе в 40.
//
// ЧЕГО НЕ ДОКАЗАНО, и потому НЕ НАЗВАНО: смысл поля @12, смысл 25 байт
// хвоста записи и смысл 16-битного поля между префиксом и count в 6322.
// Имена полей оставлены по назначению, а не выдуманы.

use crate::gnet;

/// Тип пакета с запросом таблицы пар (клиент -> сервер).
pub const T_CLIENT_TABLE: u32 = 6319;

/// Тип пакета с ответом таблицы пар (сервер -> клиент).
pub const T_SERVER_TABLE: u32 = 6313;

/// Тип пакета со списком объектов по 45 байт.
pub const T_OBJECT_LIST: u32 = 6320;

/// Тип пакета со списком объектов по 45 байт с префиксом и суффиксом.
pub const T_OBJECT_SCENE: u32 = 6322;

/// Тип пакета со списком объектов по 45 байт (короткая форма).
pub const T_OBJECT_MARK: u32 = 6311;

/// Маркер группы объектов: `7b60e130`.
pub const GROUP_MARKER: [u8; 4] = [0x7b, 0x60, 0xe1, 0x30];

/// Маркер протокола: `092c7981`.
pub const PROTOCOL_MARKER: [u8; 4] = [0x09, 0x2c, 0x79, 0x81];

/// Длина записи объекта в списках типов 6320, 6322 и 6311.
pub const ENTRY_LEN: usize = 45;

/// Длина хвоста записи объекта (всё после поля метки).
pub const TAIL_LEN: usize = 25;

/// Пара «идентификатор, значение» из таблиц типов 6319 и 6313.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pair {
    /// Идентификатор объекта.
    pub id: u32,
    /// Значение при этом идентификаторе.
    pub value: u32,
}

/// Одна запись объекта (45 байт) из типов 6320, 6322 и 6311.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Идентификатор объекта: тот же, что в паре таблицы.
    pub id: u32,
    /// Значение при этом идентификаторе: то же, что в паре таблицы.
    pub value: u32,
    /// Идентификатор объекта в мире; старший байт 0x6b.
    pub object_id: u32,
    /// Поле по смещению 12. Смысл не доказан; в 6320 значения не убывают.
    pub field12: u32,
    /// Метка пакета: у всех записей одного пакета 6320 она одна.
    pub mark: u32,
    /// Хвост записи (25 байт). Смысл не доказан.
    pub tail: [u8; TAIL_LEN],
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Разобрать пару из восьми байт.
fn pair_at(b: &[u8]) -> Pair {
    Pair {
        id: be32(&b[0..4]),
        value: be32(&b[4..8]),
    }
}

/// Разобрать запись объекта из 45 байт.
fn entry_at(b: &[u8]) -> Entry {
    let mut tail = [0u8; TAIL_LEN];
    tail.copy_from_slice(&b[20..45]);
    Entry {
        id: be32(&b[0..4]),
        value: be32(&b[4..8]),
        object_id: be32(&b[8..12]),
        field12: be32(&b[12..16]),
        mark: be32(&b[16..20]),
        tail,
    }
}

/// Разобрать таблицу пар из тела пакета 6319.
///
/// Тело должно начинаться с маркера `7b60e130`, а длина — точно
/// соответствовать объявленному числу строк. Несовпадение — это не
/// «примерно похожая» таблица, а другой формат: такое тело не разбирается.
pub fn parse_client_table(body: &[u8]) -> Option<Vec<Pair>> {
    if body.len() < 5 || body[0..4] != GROUP_MARKER {
        return None;
    }
    let count = body[4] as usize;
    if body.len() != 5 + count * 8 {
        return None;
    }
    Some(
        (0..count)
            .map(|j| pair_at(&body[5 + j * 8..13 + j * 8]))
            .collect(),
    )
}

/// Разобрать таблицу пар из тела пакета 6313.
///
/// Тело начинается с ID сессии; если `session` задано, он проверяется.
pub fn parse_server_table(body: &[u8], session: Option<u32>) -> Option<Vec<Pair>> {
    if body.len() < 5 {
        return None;
    }
    if let Some(sid) = session {
        if be32(&body[0..4]) != sid {
            return None;
        }
    }
    let count = body[4] as usize;
    if body.len() != 5 + count * 8 {
        return None;
    }
    Some(
        (0..count)
            .map(|j| pair_at(&body[5 + j * 8..13 + j * 8]))
            .collect(),
    )
}

/// Разобрать список объектов из тела пакета 6320 или 6311.
///
/// Число записей берётся из тела и обязано совпадать с длиной.
pub fn parse_object_list(body: &[u8]) -> Option<Vec<Entry>> {
    if body.len() < 5 || be32(&body[0..4]) != 0 {
        return None;
    }
    let count = body[4] as usize;
    if body.len() != 5 + count * ENTRY_LEN {
        return None;
    }
    Some(
        (0..count)
            .map(|j| entry_at(&body[5 + j * ENTRY_LEN..5 + (j + 1) * ENTRY_LEN]))
            .collect(),
    )
}

/// Разобрать список объектов из тела пакета 6322.
///
/// Рамка: `u32be(0) | u16 | u8 count | count × 45 байт | 4 байта`.
/// Байт со смещением 6 обязан совпадать с числом записей.
pub fn parse_object_scene(body: &[u8]) -> Option<Vec<Entry>> {
    if body.len() < 12 || be32(&body[0..4]) != 0 {
        return None;
    }
    let count = body[6] as usize;
    if body.len() != 11 + count * ENTRY_LEN {
        return None;
    }
    Some(
        (0..count)
            .map(|j| entry_at(&body[7 + j * ENTRY_LEN..7 + (j + 1) * ENTRY_LEN]))
            .collect(),
    )
}

/// ID сессии из пакета типа 4 (объявление онлайн).
///
/// Тело типа 4 устроено так:
///     09 2c 79 81 | ID сессии | ...
/// поэтому ID сессии лежит по смещению 4.
pub fn session_id(body: &[u8]) -> Option<u32> {
    if body.len() < 8 || body[0..4] != PROTOCOL_MARKER {
        return None;
    }
    Some(be32(&body[4..8]))
}

/// Найти ID сессии в потоке: первый пакет типа 4.
pub fn session_id_in_stream(buf: &[u8]) -> Option<u32> {
    for p in &gnet::scan(buf).packets {
        if p.kind == 4 {
            if p.body + p.len > buf.len() {
                continue;
            }
            if let Some(sid) = session_id(&buf[p.body..p.body + p.len]) {
                return Some(sid);
            }
        }
    }
    None
}

/// Совпадают ли пары списка объектов с парами запроса по порядку.
///
/// Именно так ведёт себя настоящий сервер: на запрос 6319 он отвечает
/// списком 6320, где те же идентификаторы и те же значения, но каждый
/// дополнен остальными полями объекта.
pub fn entries_match_pairs(entries: &[Entry], pairs: &[Pair]) -> bool {
    entries.len() == pairs.len()
        && entries
            .iter()
            .zip(pairs.iter())
            .all(|(e, p)| e.id == p.id && e.value == p.value)
}

/// Является ли ответ таблицы развёрнутым запросом.
///
/// Доказано на настоящих записях: последние N строк ответа 6313 совпадают
/// с запросом 6319, взятым в обратном порядке (N — число строк запроса).
/// Ответ может содержать и дополнительные строки сверху.
pub fn reply_is_reversed_request(reply: &[Pair], request: &[Pair]) -> bool {
    if reply.len() < request.len() {
        return false;
    }
    let tail = &reply[reply.len() - request.len()..];
    tail.iter()
        .rev()
        .zip(request.iter())
        .all(|(a, b)| a.id == b.id && a.value == b.value)
}

/// Проверка «хвост ответа — развёрнутый запрос» для настоящих пакетов.
///
/// Возвращает `false`, если ни одна пара не подтвердилась: тогда
/// предположение о перестановке не подтверждено и называть её нельзя.
pub fn confirm_reversal(reply: &[Pair], request: &[Pair]) -> bool {
    reply_is_reversed_request(reply, request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

    /// Разобрать шестнадцатеричную строку в байты.
    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
            .collect()
    }

    /// Корень репозитория: переменная нужна проверяющему крейту, который
    /// собирает эти же файлы из другого места.
    fn repo_root() -> PathBuf {
        if let Ok(dir) = std::env::var("PWTOOL_REPO") {
            return PathBuf::from(dir);
        }
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_default()
    }

    fn capture(rel: &str) -> Option<Vec<u8>> {
        let path = repo_root().join(rel);
        if !path.exists() {
            return None;
        }
        fs::read(path).ok()
    }

    /// Настоящая запись: главная.
    fn main_record() -> Option<Vec<u8>> {
        capture("PWtool/Записи/2026-12-03_16-18-06/s2c.bin")
    }

    fn main_request() -> Option<Vec<u8>> {
        capture("PWtool/Записи/2026-12-03_16-18-06/c2s.bin")
    }

    /// Тело пакета указанного типа из потока.
    fn bodies_of(buf: &[u8], kind: u32) -> Vec<Vec<u8>> {
        gnet::scan(buf)
            .packets
            .iter()
            .filter(|p| p.kind == kind)
            .map(|p| buf[p.body..p.body + p.len].to_vec())
            .collect()
    }

    #[test]
    fn client_table_is_parsed() {
        // 7b60e130 | count=2 | две пары (id, value) по 8 байт.
        let body = hex("7b60e130 02 7b7e0ce0 00000000 7c1d49e4 00000001");
        let t = parse_client_table(&body).expect("таблица должна разбираться");
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].id, 0x7b7e0ce0);
        assert_eq!(t[0].value, 0);
        assert_eq!(t[1].id, 0x7c1d49e4);
        assert_eq!(t[1].value, 1);
    }

    #[test]
    fn foreign_client_table_is_rejected() {
        // Без маркера — не наша таблица.
        let body = hex("00000000 02 7b7e0ce0 00000000 7c1d49e4 00000001");
        assert!(parse_client_table(&body).is_none());
        // С маркером, но с чужим числом строк.
        let body = hex("7b60e130 03 7b7e0ce0 00000000 7c1d49e4 00000001");
        assert!(parse_client_table(&body).is_none());
        // Обрезанное тело — тоже не таблица.
        let body = hex("7b60e130 02 7b7e0ce0 00000000");
        assert!(parse_client_table(&body).is_none());
    }

    #[test]
    fn server_table_checks_session() {
        let body = hex("0009478a 02 0001e8f0 00000005 7ff69890 00000000");
        let t = parse_server_table(&body, Some(0x0009478a)).expect("таблица должна разбираться");
        assert_eq!(t.len(), 2);
        assert_eq!(t[0].id, 0x0001e8f0);
        assert_eq!(t[0].value, 5);
        assert_eq!(t[1].id, 0x7ff69890);
        // С чужим ID сессии — не разбирается.
        assert!(parse_server_table(&body, Some(0x00093dea)).is_none());
        // Без проверки сессии — разбирается.
        assert_eq!(parse_server_table(&body, None).map(|t| t.len()), Some(2));
    }

    #[test]
    fn object_list_is_parsed() {
        // Настоящая запись 6320: u32be(0) | count=1 | одна запись 45 байт.
        let body = hex(
            "00000000 01 \
             7b7e0ce0 00000000 6b11734c 000004b0 000f6aad \
             000000000f5a00000400000000000000000000000000000000",
        );
        assert_eq!(body.len(), 5 + ENTRY_LEN);
        let e = parse_object_list(&body).expect("список должен разбираться");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].id, 0x7b7e0ce0);
        assert_eq!(e[0].value, 0);
        assert_eq!(e[0].object_id, 0x6b11734c);
        assert_eq!(e[0].field12, 0x4b0);
        assert_eq!(e[0].mark, 0x000f6aad);
        // Число записей не совпадает с длиной — не разбирается.
        let mut bad = body.clone();
        bad[4] = 2;
        assert!(parse_object_list(&bad).is_none());
    }

    #[test]
    fn object_scene_is_parsed() {
        // Настоящая запись 6322: u32be(0) | u16 | u8 count=1 | запись | 4 байта.
        let body = hex(
            "00000000 8a8d 01 \
             008630c2 00000000 6b11740d 00000059 000f6b09 \
             000000000f500000040f4d0004000000000000000000000000 \
             000028c1",
        );
        assert_eq!(body.len(), 11 + ENTRY_LEN);
        let e = parse_object_scene(&body).expect("список должен разбираться");
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].id, 0x008630c2);
        assert_eq!(e[0].value, 0);
        assert_eq!(e[0].object_id, 0x6b11740d);
        assert_eq!(e[0].field12, 0x59);
        assert_eq!(e[0].mark, 0x000f6b09);
        // Число записей в префиксе не совпадает с длиной — не разбирается.
        let mut bad = body.clone();
        bad[6] = 2;
        assert!(parse_object_scene(&bad).is_none());
    }

    /// Настоящая запись: 6320 повторяет пары запроса 6319 по порядку.
    #[test]
    fn real_capture_pairs_match_request() {
        let (Some(s2c), Some(c2s)) = (main_record(), main_request()) else {
            return;
        };
        let requests = bodies_of(&c2s, T_CLIENT_TABLE);
        let lists = bodies_of(&s2c, T_OBJECT_LIST);
        assert_eq!(requests.len(), 2, "запросов 6319: {}", requests.len());
        assert_eq!(lists.len(), 2, "списков 6320: {}", lists.len());
        for (req, list) in requests.iter().zip(lists.iter()) {
            let pairs = parse_client_table(req).expect("запрос должен разбираться");
            let entries = parse_object_list(list).expect("список должен разбираться");
            assert_eq!(pairs.len(), entries.len());
            assert!(
                entries_match_pairs(&entries, &pairs),
                "пары 6320 должны совпадать с запросом по порядку"
            );
        }
    }

    /// Настоящая запись: хвост ответа 6313 — развёрнутый запрос 6319.
    #[test]
    fn real_capture_reply_is_reversed_request() {
        let (Some(s2c), Some(c2s)) = (main_record(), main_request()) else {
            return;
        };
        let sid = session_id_in_stream(&s2c).expect("ID сессии должен находиться");
        let requests = bodies_of(&c2s, T_CLIENT_TABLE);
        let replies = bodies_of(&s2c, T_SERVER_TABLE);
        assert_eq!(requests.len(), replies.len());
        for (req, rep) in requests.iter().zip(replies.iter()) {
            let pairs = parse_client_table(req).expect("запрос должен разбираться");
            let answer = parse_server_table(rep, Some(sid)).expect("ответ должен разбираться");
            assert!(
                reply_is_reversed_request(&answer, &pairs),
                "хвост ответа 6313 должен быть развёрнутым запросом"
            );
            assert!(answer.len() >= pairs.len());
        }
        // Во втором обмене сервер добавил строки сверху.
        let extra = replies[1][4] as usize - requests[1][4] as usize;
        assert_eq!(extra, 22, "серверных строк сверху: {}", extra);
    }

    /// Настоящая запись: 6322 — 60 записей по 45 байт.
    #[test]
    fn real_capture_scene_has_proven_size() {
        let Some(s2c) = main_record() else {
            return;
        };
        let scenes = bodies_of(&s2c, T_OBJECT_SCENE);
        assert_eq!(scenes.len(), 1);
        let e = parse_object_scene(&scenes[0]).expect("список должен разбираться");
        assert_eq!(e.len(), 60);
        assert_eq!(scenes[0].len(), 11 + 60 * ENTRY_LEN);
    }

    /// Настоящая запись: метка 6320 совпадает с меткой из 6312 клиента.
    #[test]
    fn real_capture_mark_matches_client_request() {
        let (Some(s2c), Some(c2s)) = (main_record(), main_request()) else {
            return;
        };
        let marks: Vec<u32> = bodies_of(&c2s, 6312)
            .iter()
            .filter_map(|b| {
                if b.len() == 8 && b[0..4] == GROUP_MARKER {
                    Some(be32(&b[4..8]))
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(marks.len(), 2, "пакетов 6312: {}", marks.len());
        let lists = bodies_of(&s2c, T_OBJECT_LIST);
        for (mark, list) in marks.iter().zip(lists.iter()) {
            let entries = parse_object_list(list).expect("список должен разбираться");
            assert!(!entries.is_empty());
            for e in &entries {
                assert_eq!(e.mark, *mark, "метка записи должна совпадать с 6312");
            }
        }
    }

    /// Настоящая запись: у всех объектов, кроме одной записи типа 6311,
    /// старший байт идентификатора объекта равен 0x6b.
    #[test]
    fn real_capture_object_ids_share_prefix() {
        let Some(s2c) = main_record() else {
            return;
        };
        let mut total = 0usize;
        let mut with_prefix = 0usize;
        let mut zero = 0usize;
        for kind in [T_OBJECT_LIST, T_OBJECT_SCENE, T_OBJECT_MARK] {
            for body in bodies_of(&s2c, kind) {
                let entries = if kind == T_OBJECT_SCENE {
                    parse_object_scene(&body).expect("список должен разбираться")
                } else {
                    parse_object_list(&body).expect("список должен разбираться")
                };
                for e in entries {
                    total += 1;
                    if e.object_id >> 24 == 0x6b {
                        with_prefix += 1;
                    }
                    if e.object_id == 0 {
                        zero += 1;
                    }
                }
            }
        }
        assert_eq!(total, 125, "записей всего: {}", total);
        assert_eq!(with_prefix, 124, "с префиксом 6b: {}", with_prefix);
        assert_eq!(zero, 1, "с нулевым идентификатором: {}", zero);
    }
}
