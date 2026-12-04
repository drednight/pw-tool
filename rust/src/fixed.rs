// Разбор пакетов с доказанной фиксированной вёрсткой.
//
// Эти типы недавно были «неизвестными»: они не разбирались, поэтому
// попадали в отчёт как нераспознанные байты. Теперь вёрстка каждого
// из них доказана на настоящих записях — на ВСЕХ экземплярах каждого
// типа в трёх независимых записях:
//
//   * главная запись `PWtool/Записи/2026-12-03_16-18-06`;
//   * запись `PWtool/Записи/2026-12-03_14-23-49`;
//   * эталонная `examples/session`.
//
// ЧТО ДОКАЗАНО:
//
//   103   u32(0) | 7b60e130 | u32(0)                    — 12 байт
//   116   7b60e130 | u32(1) | u16 | u32                 — 14 байт
//   117   u32(0) | 7b60e130 | u32(0) | u32(id) | cuint | блок
//   214   7c1d3080 | u8(1) | u32(0)                      —  9 байт
//   851   u32 | u32 | u8(52) | 52 × 19 байт | 16 байт | ID сессии
//   866   7b60e130 | u32(1)                              —  8 байт
//   867   55 байт префикса | ID сессии                    — 59 байт
//   925   u32(0) | ID сессии | начинка                   — длина разная
//   927   ID сессии | cuint счётчика | счётчик × 16 байт   — 10326 байт
//   952   14 байт префикса | ID сессии                   — 18 байт
//   4352  байт `00` | ID сессии                         —  5 байт
//   4356  9 нулей | ID сессии                            — 13 байт
//   4435  ffffffff00 | ID сессии                         —  9 байт
//   5664  7b60e130 | u32                                —  8 байт
//   6310  7b60e130                                      —  4 байта
//   6312  7b60e130 | u32(метка)                         —  8 байт
//   6314  092c7981                                      —  4 байта
//   6315  8 нулей                                        —  8 байт
//   6321  7b60e130                                      —  4 байта
//   30500 u32(счётчик) | 7b60e130                        —  8 байт
//   30503 7b60e130 | u32(1) | u32 | u32                  — 16 байт
//   30514 u32(0) | ID сессии | 00                        —  9 байт
//
// Запись типа 851 (19 байт) устроена так:
//     счётчик (u8) | вид (u16) | значение (u32) | 12 байт
// Счётчик идёт подряд 1, 2, 3, …, N. Виды и значения различаются,
// поэтому назвать их «характеристиками» или «навыками» без доказательства
// нельзя — названы по назначению.
//
// Запись типа 927 устроена так:
//     ID записи (u32) | 2 байта | 2 байта | ID объекта (u32) | 2 байта | 2 байта
// Во всех 645 записях сессии 0006da45 байты @4 равны нулю, байты @12 —
// тоже нулю, байты @6 — число от 0 до 7, а последние два байта — 1, 2 или
// 3. Смысл полей не доказан, поэтому названы по смещению.
//
// ЧЕГО НЕ ДОКАЗАНО, и потому НЕ НАЗВАНО: смысл полей у большинства
// типов; содержимое начинки типа 925 (разобрано только начало: четыре
// нуля, ID сессии и длина остатка). У типа 927 доказана рамка (ID сессии,
// счётчик, ровно счётчик записей по 16 байт) и разобраны сами записи, но
// границы записей доказаны не для всех сессий: см. примечания в `parse`.
//
// Тип 117 разобран частично: доказана рамка (маркер группы, ID объекта и
// блок с префиксом длины `cuint`), но содержимое блока не разобрано. Блок
// типа 117 побайтово совпадает с блоком из хвоста записи типа 92 для
// того же ID объекта, поэтому его содержимое — те же 180 байт, что в
// записи типа 92; границы полей внутри них не доказаны.

/// Маркер группы объектов: `7b60e130`.
pub const GROUP_MARKER: [u8; 4] = [0x7b, 0x60, 0xe1, 0x30];

/// Маркер протокола: `092c7981`.
pub const PROTOCOL_MARKER: [u8; 4] = [0x09, 0x2c, 0x79, 0x81];

/// Длина записи в списке типа 851.
pub const ATTR_LEN: usize = 19;

/// Длина записи в списке типа 927.
pub const SCENE_927_ITEM: usize = 16;

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

/// Запись списка типа 851.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attr {
    /// Порядковый номер записи: идёт подряд с единицы.
    pub index: u8,
    /// Вид записи. Смысл не доказан.
    pub kind: u16,
    /// Значение записи. Смысл не доказан.
    pub value: u32,
    /// Хвост записи (12 байт). У всех, кроме одной, нулевой.
    pub tail: [u8; 12],
}

/// Запись списка типа 927 (16 байт).
///
/// Вёрстка записи доказана на 645 записях сессии `0006da45`: первые два
/// байта после ID записи равны нулю, шестые — тоже нулю, а последние два
/// байта равны 1, 2 или 3.
///
/// Границы записей доказаны не для всех сессий: у сессии `0005d255` после
/// 545-й записи настоящие границы смещены на два байта (см. примечание
/// в `parse`). Поэтому значения полей здесь — «номинальные»: для сессии,
/// где границы доказаны, они точные.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SceneItem {
    /// ID записи (4 байта). Смысл не доказан.
    pub id: u32,
    /// Поле после ID записи (2 байта). Смысл не доказан.
    pub f4: u16,
    /// Следующее поле (2 байта). Смысл не доказан.
    pub f6: u16,
    /// ID объекта (4 байта). Смысл не доказан.
    pub obj: u32,
    /// Поле перед последним (2 байта). Смысл не доказан.
    pub f12: u16,
    /// Последнее поле (2 байта). Смысл не доказан.
    pub f14: u16,
}

/// Разобранное содержимое пакета с доказанной вёрсткой.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Content {
    /// Только маркер группы объектов (6310, 6321).
    GroupMarker,
    /// Только маркер протокола (6314).
    ProtocolMarker,
    /// Только нули (6315).
    Zeroes,
    /// Маркер группы и 32-битное значение (5664, 6312, 866).
    MarkerValue {
        /// Значение после маркера.
        value: u32,
    },
    /// Счётчик и маркер группы (30500).
    CountMarker {
        /// Число перед маркером.
        count: u32,
    },
    /// Маркер группы, единица и два поля (116, 30503).
    MarkerFields {
        /// Первое поле после единицы.
        first: u32,
        /// Второе поле.
        second: u32,
    },
    /// Четыре нуля, маркер группы и четыре нуля (103).
    ZeroMarkerZero,
    /// Фиксированная сигнатура и единица (214).
    SignatureOne,
    /// Префикс фиксированной длины и ID сессии в конце.
    SessionTail {
        /// ID сессии.
        session: u32,
        /// Длина префикса перед ID сессии.
        prefix_len: usize,
    },
    /// Список записей типа 851.
    Attributes {
        /// Первое поле заголовка.
        head0: u32,
        /// Второе поле заголовка.
        head1: u32,
        /// Записи списка.
        items: Vec<Attr>,
        /// Хвост перед ID сессии (16 байт).
        tail: [u8; 16],
        /// ID сессии.
        session: u32,
    },
    /// Тип 925: четыре нуля, ID сессии и непонятная начинка.
    Scene {
        /// ID сессии.
        session: u32,
        /// Длина начинки.
        payload_len: usize,
    },
    /// Тип 927: ID сессии, счётчик и список записей по 16 байт.
    SceneList {
        /// ID сессии.
        session: u32,
        /// Счётчик записей.
        count: u32,
        /// Записи списка.
        items: Vec<SceneItem>,
    },
    /// Тип 117: маркер группы, ID объекта и блок с префиксом длины.
    EntityBlock {
        /// ID объекта, которому принадлежит блок.
        id: u32,
        /// Длина блока (без префикса `cuint`).
        payload_len: usize,
    },
}

/// Разобрать тело пакета указанного типа.
///
/// `session` — ожидаемый ID сессии; если он задан, проверяется там, где
/// ID сессии стоит в доказанном месте. Несовпадение означает, что это
/// не тот формат, и тело не принимается.
pub fn parse(kind: u32, body: &[u8], session: Option<u32>) -> Option<Content> {
    match kind {
        6310 | 6321 => {
            if body == GROUP_MARKER {
                Some(Content::GroupMarker)
            } else {
                None
            }
        }
        6314 => {
            if body == PROTOCOL_MARKER {
                Some(Content::ProtocolMarker)
            } else {
                None
            }
        }
        6315 => {
            if body.len() == 8 && body.iter().all(|b| *b == 0) {
                Some(Content::Zeroes)
            } else {
                None
            }
        }
        5664 | 6312 => {
            if body.len() != 8 || body[0..4] != GROUP_MARKER {
                return None;
            }
            Some(Content::MarkerValue {
                value: be32(&body[4..8]),
            })
        }
        866 => {
            if body.len() != 8 || body[0..4] != GROUP_MARKER || be32(&body[4..8]) != 1 {
                return None;
            }
            Some(Content::MarkerValue { value: 1 })
        }
        30500 => {
            if body.len() != 8 || body[4..8] != GROUP_MARKER {
                return None;
            }
            Some(Content::CountMarker {
                count: be32(&body[0..4]),
            })
        }
        116 => {
            if body.len() != 14 || body[0..4] != GROUP_MARKER || be32(&body[4..8]) != 1 {
                return None;
            }
            Some(Content::MarkerFields {
                first: be16(&body[8..10]) as u32,
                second: be32(&body[10..14]),
            })
        }
        30503 => {
            if body.len() != 16 || body[0..4] != GROUP_MARKER || be32(&body[4..8]) != 1 {
                return None;
            }
            Some(Content::MarkerFields {
                first: be32(&body[8..12]),
                second: be32(&body[12..16]),
            })
        }
        103 => {
            if body.len() != 12
                || be32(&body[0..4]) != 0
                || body[4..8] != GROUP_MARKER
                || be32(&body[8..12]) != 0
            {
                return None;
            }
            Some(Content::ZeroMarkerZero)
        }
        214 => {
            if body.len() != 9
                || body[0..4] != [0x7c, 0x1d, 0x30, 0x80]
                || body[4] != 1
                || be32(&body[5..9]) != 0
            {
                return None;
            }
            Some(Content::SignatureOne)
        }
        867 => session_at(body, 55, 0, session),
        952 => session_at(body, 14, 0, session),
        4352 => session_at(body, 1, 0, session),
        4356 => session_at(body, 9, 0, session),
        4435 => {
            if body.len() != 9 || body[0..5] != [0xff, 0xff, 0xff, 0xff, 0x00] {
                return None;
            }
            session_at(body, 5, 0, session)
        }
        30514 => {
            if body.len() != 9 || be32(&body[0..4]) != 0 || body[8] != 0 {
                return None;
            }
            session_at(body, 4, 1, session)
        }
        851 => parse_attributes(body, session),
        925 => {
            if body.len() < 8 || be32(&body[0..4]) != 0 {
                return None;
            }
            let sid = be32(&body[4..8]);
            if let Some(want) = session {
                if sid != want {
                    return None;
                }
            }
            Some(Content::Scene {
                session: sid,
                payload_len: body.len() - 8,
            })
        }
        927 => {
            // Рамка типа 927 доказана на всех пяти физических вхождениях
            // типа (три записи, два уникальных тела):
            //     ID сессии (u32) | cuint счётчика | счётчик × 16 байт
            // Счётчик во всех вхождениях один и тот же — 645, поэтому длина
            // тела всегда 10326 байт. Длина проверяется строго: тело с
            // чужим счётчиком не принимается.
            //
            // ОГРАНИЧЕНИЕ: записи внутри тела разобраны по вёрстке из 16
            // байт. Для сессии `0006da45` (645 записей) границы доказаны
            // целиком; у сессии `0005d255` после 545-й записи настоящие
            // границы смещены на два байта, поэтому там значения полей
            // «номинальные». Рамка тела при этом доказана для обеих.
            if body.len() < 6 {
                return None;
            }
            let sid = be32(&body[0..4]);
            if let Some(want) = session {
                if sid != want {
                    return None;
                }
            }
            // `cuint` возвращает позицию за прочитанным числом, а не его длину.
            let Some((count, after)) = crate::gnet::cuint(body, 4) else {
                return None;
            };
            let payload = &body[after..];
            let want = (count as usize).checked_mul(SCENE_927_ITEM);
            if want != Some(payload.len()) {
                return None;
            }
            let mut items = Vec::with_capacity(count as usize);
            for rec in payload.chunks_exact(SCENE_927_ITEM) {
                items.push(SceneItem {
                    id: be32(&rec[0..4]),
                    f4: be16(&rec[4..6]),
                    f6: be16(&rec[6..8]),
                    obj: be32(&rec[8..12]),
                    f12: be16(&rec[12..14]),
                    f14: be16(&rec[14..16]),
                });
            }
            Some(Content::SceneList {
                session: sid,
                count,
                items,
            })
        }
        117 => {
            // Рамка типа 117 доказана на всех трёх экземплярах типа во
            // ВСЕХ файлах репозитория (три пакета в главной записи; в двух
            // других записях и в эталонной тип не встречается):
            //     u32(0) | 7b60e130 | u32(0) | u32(id объекта) | cuint | блок
            // Первые 12 байт — ровно рамка типа 103 (см. ветку `103`).
            // Длина блока задаётся `cuint` и в точности равна остатку тела,
            // поэтому тело с чужим префиксом длины не принимается.
            //
            // ОГРАНИЧЕНИЕ: содержимое блока не разобрано — это те же 180
            // байт, что в хвосте записи типа 92 для того же ID объекта,
            // но границы полей внутри них не доказаны. ID объекта в типе
            // 117 совпадает с ID объекта в записи типа 92 (0x007f8552).
            if body.len() < 18 || be32(&body[0..4]) != 0 || body[4..8] != GROUP_MARKER {
                return None;
            }
            if be32(&body[8..12]) != 0 {
                return None;
            }
            let id = be32(&body[12..16]);
            let Some((len, after)) = crate::gnet::cuint(body, 16) else {
                return None;
            };
            if (len as usize) != body.len() - after {
                return None;
            }
            Some(Content::EntityBlock {
                id,
                payload_len: len as usize,
            })
        }
        _ => None,
    }
}

/// Тело с префиксом фиксированной длины и ID сессии в конце.
///
/// `offset` — где стоит ID сессии, `suffix_len` — сколько байт после него.
fn session_at(
    body: &[u8],
    offset: usize,
    suffix_len: usize,
    session: Option<u32>,
) -> Option<Content> {
    if body.len() != offset + 4 + suffix_len {
        return None;
    }
    let sid = be32(&body[offset..offset + 4]);
    if let Some(want) = session {
        if sid != want {
            return None;
        }
    }
    Some(Content::SessionTail {
        session: sid,
        prefix_len: offset,
    })
}

/// Тело типа 851: заголовок, список записей, хвост и ID сессии.
fn parse_attributes(body: &[u8], session: Option<u32>) -> Option<Content> {
    if body.len() < 9 + 16 + 4 {
        return None;
    }
    let count = body[8] as usize;
    let end = 9 + count * ATTR_LEN;
    if body.len() != end + 16 + 4 {
        return None;
    }
    let mut items = Vec::with_capacity(count);
    for j in 0..count {
        let rec = &body[9 + j * ATTR_LEN..9 + (j + 1) * ATTR_LEN];
        let mut tail = [0u8; 12];
        tail.copy_from_slice(&rec[7..19]);
        items.push(Attr {
            index: rec[0],
            kind: be16(&rec[1..3]),
            value: be32(&rec[3..7]),
            tail,
        });
    }
    // Счётчики идут подряд с единицы.
    if items
        .iter()
        .enumerate()
        .any(|(j, a)| a.index as usize != j + 1)
    {
        return None;
    }
    let mut tail = [0u8; 16];
    tail.copy_from_slice(&body[end..end + 16]);
    let sid = be32(&body[end + 16..end + 20]);
    if let Some(want) = session {
        if sid != want {
            return None;
        }
    }
    Some(Content::Attributes {
        head0: be32(&body[0..4]),
        head1: be32(&body[4..8]),
        items,
        tail,
        session: sid,
    })
}

/// Типы с доказанной вёрсткой, которые разбирает этот модуль.
pub fn is_fixed_type(kind: u32) -> bool {
    matches!(
        kind,
        103 | 116
            | 117
            | 214
            | 851
            | 866
            | 867
            | 925
            | 927
            | 952
            | 4352
            | 4356
            | 4435
            | 5664
            | 6310
            | 6312
            | 6314
            | 6315
            | 6321
            | 30500
            | 30503
            | 30514
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gnet;
    use std::fs;
    use std::path::{Path, PathBuf};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
            .collect()
    }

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

    fn bodies_of(buf: &[u8], kind: u32) -> Vec<Vec<u8>> {
        gnet::scan(buf)
            .packets
            .iter()
            .filter(|p| p.kind == kind)
            .map(|p| buf[p.body..p.body + p.len].to_vec())
            .collect()
    }

    /// Записи и их ID сессии.
    fn streams() -> Vec<(&'static str, Option<Vec<u8>>, Option<Vec<u8>>, u32)> {
        vec![
            (
                "PWtool/Записи/2026-12-03_16-18-06",
                capture("PWtool/Записи/2026-12-03_16-18-06/s2c.bin"),
                capture("PWtool/Записи/2026-12-03_16-18-06/c2s.bin"),
                0x0009478a,
            ),
            (
                "PWtool/Записи/2026-12-03_14-23-49",
                capture("PWtool/Записи/2026-12-03_14-23-49/s2c.bin"),
                capture("PWtool/Записи/2026-12-03_14-23-49/c2s.bin"),
                0x00093dea,
            ),
            (
                "examples/session",
                capture("examples/session/s2c.bin"),
                capture("examples/session/c2s.bin"),
                0x0006da45,
            ),
        ]
    }

    #[test]
    fn simple_markers_are_parsed() {
        assert_eq!(
            parse(6310, &hex("7b60e130"), None),
            Some(Content::GroupMarker)
        );
        assert_eq!(
            parse(6321, &hex("7b60e130"), None),
            Some(Content::GroupMarker)
        );
        assert_eq!(
            parse(6314, &hex("092c7981"), None),
            Some(Content::ProtocolMarker)
        );
        assert_eq!(
            parse(6315, &hex("0000000000000000"), None),
            Some(Content::Zeroes)
        );
        // Чужие байты не принимаются.
        assert!(parse(6310, &hex("7b60e131"), None).is_none());
        assert!(parse(6314, &hex("092c7982"), None).is_none());
        assert!(parse(6315, &hex("0000000000000001"), None).is_none());
        assert!(parse(6315, &hex("00000000"), None).is_none());
    }

    #[test]
    fn marker_values_are_parsed() {
        assert_eq!(
            parse(6312, &hex("7b60e130000f6aad"), None),
            Some(Content::MarkerValue { value: 0x000f6aad })
        );
        assert_eq!(
            parse(5664, &hex("7b60e1307c0b09f0"), None),
            Some(Content::MarkerValue { value: 0x7c0b09f0 })
        );
        assert_eq!(
            parse(866, &hex("7b60e13000000001"), None),
            Some(Content::MarkerValue { value: 1 })
        );
        // У 866 значение всегда единица.
        assert!(parse(866, &hex("7b60e13000000002"), None).is_none());
        assert!(parse(5664, &hex("7b60e130"), None).is_none());
    }

    #[test]
    fn counts_and_fields_are_parsed() {
        assert_eq!(
            parse(30500, &hex("000000047b60e130"), None),
            Some(Content::CountMarker { count: 4 })
        );
        assert!(parse(30500, &hex("000000047b60e131"), None).is_none());
        assert_eq!(
            parse(103, &hex("000000007b60e13000000000"), None),
            Some(Content::ZeroMarkerZero)
        );
        assert!(parse(103, &hex("000000017b60e13000000000"), None).is_none());
        assert_eq!(
            parse(214, &hex("7c1d30800100000000"), None),
            Some(Content::SignatureOne)
        );
        assert!(parse(214, &hex("7c1d30800200000000"), None).is_none());
        let f = parse(116, &hex("7b60e1300000000101007f855200"), None);
        assert_eq!(
            f,
            Some(Content::MarkerFields {
                first: 0x0100,
                second: 0x7f855200
            })
        );
        let f = parse(30503, &hex("7b60e1300000000100b8662600000004"), None);
        assert_eq!(
            f,
            Some(Content::MarkerFields {
                first: 0x00b86626,
                second: 4
            })
        );
    }

    #[test]
    fn session_tails_are_parsed() {
        let body = hex("000000000009478a00");
        assert_eq!(
            parse(30514, &body, Some(0x0009478a)),
            Some(Content::SessionTail {
                session: 0x0009478a,
                prefix_len: 4
            })
        );
        // С чужим ID сессии — не принимается.
        assert!(parse(30514, &body, Some(0x00093dea)).is_none());
        // Лишний нулевой байт в конце — тоже не тот формат.
        let mut bad = body.clone();
        bad[8] = 1;
        assert!(parse(30514, &bad, None).is_none());
    }

    /// Настоящие записи: каждый разбираемый тип должен разбираться.
    ///
    /// Не все типы встречаются во всех записях — поэтому проверяется
    /// каждый найденный экземпляр, а не наличие в каждой записи.
    #[test]
    fn real_captures_are_fully_parsed() {
        let mut total = 0usize;
        for (name, s2c, c2s, sid) in streams() {
            for buf in [s2c.as_ref(), c2s.as_ref()] {
                let Some(buf) = buf else { continue };
                for p in gnet::scan(buf).packets {
                    if !is_fixed_type(p.kind) {
                        continue;
                    }
                    let body = &buf[p.body..p.body + p.len];
                    let got = parse(p.kind, body, Some(sid));
                    assert!(
                        got.is_some(),
                        "{name}: тип {} не разобран ({} Б)",
                        p.kind,
                        body.len()
                    );
                    total += 1;
                }
            }
        }
        assert!(total > 0, "нечего проверять");
    }

    /// Настоящие записи: у 851 счётчики идут подряд, записи разбираются.
    #[test]
    fn real_capture_attributes_are_ordered() {
        for (name, s2c, _, sid) in streams() {
            let Some(s2c) = s2c else { continue };
            for body in bodies_of(&s2c, 851) {
                let Some(Content::Attributes { items, session, .. }) =
                    parse(851, &body, Some(sid))
                else {
                    panic!("{name}: 851 должен разбираться");
                };
                assert_eq!(session, sid);
                assert_eq!(items.len(), 52, "{name}: записей {}", items.len());
                for (j, a) in items.iter().enumerate() {
                    assert_eq!(a.index as usize, j + 1, "{name}: счётчик сбился");
                }
            }
        }
    }

    /// Настоящие записи: 925 и 927 несут ID сессии в доказанном месте.
    #[test]
    fn real_capture_scenes_carry_session() {
        for (name, s2c, _, sid) in streams() {
            let Some(s2c) = s2c else { continue };
            for body in bodies_of(&s2c, 925) {
                match parse(925, &body, Some(sid)) {
                    Some(Content::Scene {
                        session,
                        payload_len,
                    }) => {
                        assert_eq!(session, sid);
                        assert!(payload_len > 0);
                    }
                    _ => panic!("{name}: 925 должен разбираться"),
                }
            }
            for body in bodies_of(&s2c, 927) {
                match parse(927, &body, Some(sid)) {
                    Some(Content::SceneList {
                        session,
                        count,
                        items,
                    }) => {
                        assert_eq!(session, sid);
                        assert_eq!(count as usize, items.len());
                        assert_eq!(items.len(), 645, "{name}: записей {}", items.len());
                    }
                    _ => panic!("{name}: 927 должен разбираться"),
                }
            }
        }
    }

    /// Рамка типа 927: ID сессии, cuint счётчика и ровно счётчик записей
    /// по 16 байт. Проверяется на настоящей записи сессии 0006da45.
    #[test]
    fn scene_list_frame_is_exact() {
        let Some(buf) = capture("examples/session/s2c.bin") else {
            return;
        };
        let bodies = bodies_of(&buf, 927);
        assert_eq!(bodies.len(), 2, "в примере два вхождения 927");
        for body in &bodies {
            assert_eq!(body.len(), 10326, "длина тела 927");
            // ID сессии, затем cuint 645 (`82 85`), затем 645 × 16 байт.
            assert_eq!(&body[0..4], &[0x00, 0x06, 0xda, 0x45]);
            assert_eq!(&body[4..6], &[0x82, 0x85]);
            assert_eq!(body.len() - 6, 645 * SCENE_927_ITEM);
            let Some(Content::SceneList {
                session,
                count,
                items,
            }) = parse(927, body, Some(0x0006da45))
            else {
                panic!("927 должен разбираться");
            };
            assert_eq!(session, 0x0006da45);
            assert_eq!(count, 645);
            assert_eq!(items.len(), 645);
        }
    }

    /// Записи типа 927 у сессии 0006da45: вёрстка доказана целиком.
    #[test]
    fn scene_items_follow_proven_layout() {
        let Some(buf) = capture("examples/session/s2c.bin") else {
            return;
        };
        for body in bodies_of(&buf, 927) {
            let Some(Content::SceneList { items, .. }) = parse(927, &body, Some(0x0006da45))
            else {
                panic!("927 должен разбираться");
            };
            for (j, it) in items.iter().enumerate() {
                assert_eq!(it.f4, 0, "запись {j}: @4 не ноль");
                assert_eq!(it.f12, 0, "запись {j}: @12 не ноль");
                assert!(
                    it.f6 <= 7,
                    "запись {j}: @6 = {}, а должно быть 0..7",
                    it.f6
                );
                assert!(
                    matches!(it.f14, 1 | 2 | 3),
                    "запись {j}: @14 = {}",
                    it.f14
                );
            }
        }
    }

    /// Рамка типа 927 проверяется на второй уникальной сессии — 0005d255.
    /// Тело там другое, но рамка (счётчик и длина) та же.
    #[test]
    fn scene_list_frame_is_same_in_other_session() {
        let Some(buf) = capture("examples/out/s2c.bin") else {
            return;
        };
        let bodies = bodies_of(&buf, 927);
        assert_eq!(bodies.len(), 1, "одно вхождение 927");
        let body = &bodies[0];
        assert_eq!(body.len(), 10326);
        assert_eq!(&body[4..6], &[0x82, 0x85]);
        let Some(Content::SceneList { session, count, items }) =
            parse(927, body, Some(0x0005d255))
        else {
            panic!("927 должен разбираться");
        };
        assert_eq!(session, 0x0005d255);
        assert_eq!(count, 645);
        assert_eq!(items.len(), 645);
    }

    /// Чужое тело типа 927 не принимается: и длина, и ID сессии, и счётчик.
    #[test]
    fn scene_list_rejects_foreign_bodies() {
        let Some(buf) = capture("examples/session/s2c.bin") else {
            return;
        };
        let body = bodies_of(&buf, 927).remove(0);
        // Обрезанное тело.
        assert!(parse(927, &body[..body.len() - 1], Some(0x0006da45)).is_none());
        // Тело с лишним байтом.
        let mut longer = body.clone();
        longer.push(0);
        assert!(parse(927, &longer, Some(0x0006da45)).is_none());
        // Чужой ID сессии.
        assert!(parse(927, &body, Some(0x00093dea)).is_none());
        // Чужой счётчик: `82 84` = 644, а записей 645.
        let mut wrong = body.clone();
        wrong[5] = 0x84;
        assert!(parse(927, &wrong, Some(0x0006da45)).is_none());
        // Одно-байтовый счётчик: 1 запись, а начинка на 10 320 байт.
        let mut one = body.clone();
        one[4] = 0x01;
        one[5] = 0x00;
        assert!(parse(927, &one, Some(0x0006da45)).is_none());
    }

    /// Тела типа 117 во всех файлах репозитория.
    ///
    /// Тип встречается только в главной записи: три пакета, все с одним и
    /// тем же телом. Ни в одной другой записи типа 117 нет.
    fn entity_block_bodies() -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for (name, buf, _, _) in streams() {
            let Some(buf) = buf else { continue };
            let bodies = bodies_of(&buf, 117);
            if name.contains("16-18-06") {
                assert_eq!(bodies.len(), 3, "в главной записи три пакета типа 117");
            } else {
                assert!(bodies.is_empty(), "в {name} типа 117 быть не должно");
            }
            out.extend(bodies);
        }
        out
    }

    /// Рамка типа 117: маркер группы, ID объекта, `cuint` и блок ровно
    /// указанной длины. Проверяется на всех трёх экземплярах типа.
    #[test]
    fn entity_block_frame_is_proven() {
        let bodies = entity_block_bodies();
        assert_eq!(bodies.len(), 3, "три экземпляра типа 117");
        for body in &bodies {
            assert_eq!(body.len(), 198, "тело типа 117 — 198 байт");
            assert_eq!(&body[0..4], &[0, 0, 0, 0]);
            assert_eq!(&body[4..8], &GROUP_MARKER);
            assert_eq!(&body[8..12], &[0, 0, 0, 0]);
            let Some(Content::EntityBlock { id, payload_len }) = parse(117, body, None) else {
                panic!("117 должен разбираться");
            };
            assert_eq!(id, 0x007f8552, "ID объекта");
            assert_eq!(payload_len, 180, "длина блока");
            // Префикс длины — `cuint`: `80 b4` = 180.
            assert_eq!(&body[16..18], &[0x80, 0xb4]);
        }
    }

    /// Блок типа 117 побайтово совпадает с блоком из хвоста записи типа 92
    /// для того же ID объекта. Это единственная связь 117 и 92, которая
    /// доказана байт в байт.
    #[test]
    fn entity_block_matches_type_92_tail() {
        let Some(buf) = capture("PWtool/Записи/2026-12-03_16-18-06/s2c.bin") else {
            return;
        };
        let block = bodies_of(&buf, 117).remove(0);
        // Блок типа 92: маркер | u32 | u8 | id | u8 длина ника | ник,
        // затем три поля (u32 | u32 | u8) и сам блок с префиксом `cuint`.
        let mut found = None;
        for body in bodies_of(&buf, 92) {
            if body.len() < 18 || &body[4..8] != &GROUP_MARKER {
                continue;
            }
            if &body[13..17] != &block[12..16] {
                continue;
            }
            // Хвост записи типа 92: длина ника, ник, три поля, затем блок.
            let nick_len = body[17] as usize;
            let start = 18 + nick_len + 9;
            if body.len() < start + 2 || &body[start..start + 2] != &block[16..18] {
                continue;
            }
            if &body[start..start + 2 + 180] != &block[16..198] {
                continue;
            }
            found = Some(body.len());
            break;
        }
        assert!(found.is_some(), "блок типа 117 должен найтись в записи типа 92");
    }

    /// Чужое тело типа 117 не принимается: и префикс, и маркер, и длина.
    #[test]
    fn entity_block_rejects_foreign_bodies() {
        let bodies = entity_block_bodies();
        let body = &bodies[0];
        // Обрезанное тело.
        assert!(parse(117, &body[..body.len() - 1], None).is_none());
        // Тело с лишним байтом.
        let mut longer = body.clone();
        longer.push(0);
        assert!(parse(117, &longer, None).is_none());
        // Ненулевое первое поле.
        let mut head = body.clone();
        head[3] = 1;
        assert!(parse(117, &head, None).is_none());
        // Чужой маркер группы.
        let mut marker = body.clone();
        marker[4] = 0x00;
        assert!(parse(117, &marker, None).is_none());
        // Ненулевое поле после маркера.
        let mut mid = body.clone();
        mid[8] = 0x01;
        assert!(parse(117, &mid, None).is_none());
        // Чужая длина блока: `80 b5` = 181 вместо 180.
        let mut len = body.clone();
        len[17] = 0xb5;
        assert!(parse(117, &len, None).is_none());
    }
}
