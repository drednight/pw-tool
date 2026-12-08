// Разбор боёв Арены Авроры по расшифрованным потокам.
//
// Что доказано протоколом (проверено на реальных записях):
//   * пакет типа 34 длиной 95 байт в конце боевого контейнера содержит
//     названия двух команд: две строки UTF-16LE по 36 байт;
//   * пакеты типа 5622 и 5665 содержат название команды и список WID
//     участников (записи `03 00 03 <WID> 00 00`);
//   * WID участников совпадают с ID из `entities.csv`, поэтому имена
//     подставляются из уже собранных таблиц записи.
//
// Что НЕ доказано: смысл числового поля рядом с названиями (в интерфейсе
// подписано «±», то есть возможное изменение рейтинга), итоговый счёт,
// убийства/смерти и урон по каждому участнику. Для них нужна ещё одна
// запись с известным результатом боя, иначе это было бы угадывание.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::gnet;

/// Наша команда по умолчанию (сравнение без учёта регистра).
pub const OUR_TEAM: &str = "Не_Ойкай";
/// Команды противников, которые обычно интересны.
pub const OPPONENTS: &[&str] = &[
    "bomjdance",
    "Смешарики",
    "mixFIGHT",
    "пушинки",
    "йцукен",
    "Упсс",
];

/// Магия клановых/командных пакетов: её не считаем игроком.
const TEAM_MAGIC: u32 = 0x7b60_e130;

/// Участник команды из пакета состава.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Member {
    /// Игровой WID.
    pub wid: u32,
    /// Имя из `entities.csv` (пусто, если не встретился в записи).
    pub name: String,
}

/// Один бой: две команды и то, что удалось доказать.
#[derive(Clone, Debug, Default)]
pub struct Fight {
    /// Имя записи.
    pub session: String,
    /// Папка соединения, откуда разобраны пакеты.
    pub connection: String,
    pub team_a: String,
    pub team_b: String,
    /// Числовое поле рядом с названиями; смысл не подтверждён.
    pub rating: Option<i32>,
    pub members_a: Vec<Member>,
    pub members_b: Vec<Member>,
}

impl Fight {
    /// Есть ли такая команда в бою (без учёта регистра).
    pub fn has_team(&self, name: &str) -> bool {
        same(&self.team_a, name) || same(&self.team_b, name)
    }

    /// Противник нашей команды.
    pub fn opponent_of(&self, ours: &str) -> Option<&str> {
        if same(&self.team_a, ours) {
            Some(&self.team_b)
        } else if same(&self.team_b, ours) {
            Some(&self.team_a)
        } else {
            None
        }
    }

    /// Участники нашей команды.
    pub fn our_members(&self, ours: &str) -> &[Member] {
        if same(&self.team_a, ours) {
            &self.members_a
        } else if same(&self.team_b, ours) {
            &self.members_b
        } else {
            &[]
        }
    }

    /// Участники команды противника.
    pub fn their_members(&self, ours: &str) -> &[Member] {
        if same(&self.team_a, ours) {
            &self.members_b
        } else if same(&self.team_b, ours) {
            &self.members_a
        } else {
            &[]
        }
    }
}

/// Сравнить названия команд: без регистра и лишних пробелов.
pub fn same(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}

/// Найти бои в папке записи.
pub fn scan_session(dir: &Path) -> Vec<Fight> {
    let session = dir
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let names = entity_names(dir);
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir.join("connections")) else {
        return out;
    };
    let mut conns: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    conns.sort();
    // Сначала собираем всё по записи целиком: составы команд и результаты
    // боёв приходят в РАЗНЫХ соединениях, поэтому привязывать их по одному
    // соединению нельзя.
    let mut rosters: Vec<(String, Vec<u32>)> = Vec::new();
    let mut pairs: Vec<(String, String, String, Option<i32>)> = Vec::new();
    for conn in conns {
        let Ok(data) = fs::read(conn.join(crate::sessions::S2C)) else {
            continue;
        };
        let connection = conn
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        walk(&data, 0, &mut |kind, packet| match kind {
            5622 | 5665 => {
                if let Some((name, wids)) = roster(packet) {
                    rosters.push((name, wids));
                }
            }
            34 => {
                if let Some((a, b, rating)) = team_pair(packet) {
                    pairs.push((connection.clone(), a, b, rating));
                }
            }
            _ => {}
        });
    }
    // Один состав приходит несколько раз — оставляем самый полный.
    rosters.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    rosters.dedup_by(|a, b| same(&a.0, &b.0));
    for (connection, team_a, team_b, rating) in pairs {
        let members = |team: &str| -> Vec<Member> {
            rosters
                .iter()
                .find(|(name, _)| same(name, team))
                .map(|(_, wids)| {
                    wids.iter()
                        .map(|wid| Member {
                            wid: *wid,
                            name: names.get(wid).cloned().unwrap_or_default(),
                        })
                        .collect()
                })
                .unwrap_or_default()
        };
        out.push(Fight {
            session: session.clone(),
            connection,
            members_a: members(&team_a),
            members_b: members(&team_b),
            team_a,
            team_b,
            rating,
        });
    }
    // Один и тот же результат приходит несколько раз — оставляем первый.
    out.dedup_by(|a, b| {
        same(&a.team_a, &b.team_a) && same(&a.team_b, &b.team_b) && a.rating == b.rating
    });
    out
}

/// Имена персонажей записи: WID → ник из `entities.csv`.
fn entity_names(dir: &Path) -> BTreeMap<u32, String> {
    let path = [
        dir.join(crate::sessions::TABLES_DIR).join("entities.csv"),
        dir.join("entities.csv"),
    ]
    .into_iter()
    .find(|p| p.is_file());
    let Some(path) = path else {
        return BTreeMap::new();
    };
    let Ok((header, rows)) = crate::actions::read_csv(&path) else {
        return BTreeMap::new();
    };
    let (Some(id), Some(nick)) = (
        header.iter().position(|h| h.trim() == "id"),
        header.iter().position(|h| h.trim() == "Никнейм"),
    ) else {
        return BTreeMap::new();
    };
    rows.iter()
        .filter_map(|row| {
            Some((
                row.get(id)?.trim().parse::<u32>().ok()?,
                row.get(nick)?.trim().to_string(),
            ))
        })
        .filter(|(_, name)| !name.is_empty())
        .collect()
}

/// Пройти поток пакетов, включая вложенные в контейнеры типа 0.
fn walk(buf: &[u8], depth: usize, visit: &mut impl FnMut(u32, &[u8])) {
    let mut k = 0usize;
    while k + 1 < buf.len() {
        let Some((kind, after)) = gnet::cuint(buf, k) else {
            return;
        };
        let Some((len, body)) = gnet::cuint(buf, after) else {
            return;
        };
        let end = body + len as usize;
        if kind > 100_000 || end > buf.len() {
            k += 1;
            continue;
        }
        let packet = &buf[body..end];
        visit(kind, packet);
        if kind == 0 && depth < 3 {
            walk(packet, depth + 1, visit);
        }
        k = end;
    }
}

/// Разобрать пакет результата: две команды и числовое поле.
///
/// Вёрстка проверена на семи боях: тело ровно 95 байт, по смещениям
/// 8..11 нули, 15..19 нули, 19..23 единица, дальше две строки по 36 байт.
fn team_pair(packet: &[u8]) -> Option<(String, String, Option<i32>)> {
    if packet.len() != 95 {
        return None;
    }
    if packet[8..11] != [0, 0, 0]
        || packet[15..19] != [0, 0, 0, 0]
        || packet[19..23] != [1, 0, 0, 0]
    {
        return None;
    }
    let a = utf16_slot(&packet[23..59])?;
    let b = utf16_slot(&packet[59..95])?;
    if same(&a, &b) {
        return None;
    }
    let rating = i32::from_le_bytes(packet[11..15].try_into().ok()?);
    Some((a, b, Some(rating)))
}

/// Строка фиксированного слота: UTF-16LE до нулевого символа.
fn utf16_slot(bytes: &[u8]) -> Option<String> {
    let mut end = bytes.len();
    for i in (0..bytes.len().saturating_sub(1)).step_by(2) {
        if bytes[i] == 0 && bytes[i + 1] == 0 {
            end = i;
            break;
        }
    }
    let text = String::from_utf16_lossy(
        &bytes[..end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    )
    .trim()
    .to_string();
    if text.is_empty() || !text.chars().all(|c| !c.is_control()) {
        return None;
    }
    Some(text)
}

/// Разобрать пакет состава: название команды и WID участников.
fn roster(packet: &[u8]) -> Option<(String, Vec<u32>)> {
    let name = team_name(packet)?;
    let mut wids = Vec::new();
    let mut i = 0usize;
    while i + 7 <= packet.len() {
        if packet[i..i + 3] == [3, 0, 3] {
            let wid = u32::from_be_bytes(packet[i + 3..i + 7].try_into().ok()?);
            if wid != 0 && wid != TEAM_MAGIC && !wids.contains(&wid) {
                wids.push(wid);
            }
            // После WID идут нули-разделители (в разных пакетах их 2–3).
            i += 7;
            while i < packet.len() && packet[i] == 0 {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    Some((name, wids))
}

/// Символ, допустимый в названии команды: латиница, кириллица, цифры,
/// подчёркивание, дефис, точка и пробел. Бинарные поля пакета, случайно
/// похожие на UTF-16 (иероглифы из WID), сюда не проходят.
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || ('\u{0400}'..='\u{04ff}').contains(&c)
        || matches!(c, '_' | '-' | '.' | ' ')
}

/// Первая длинная читаемая строка UTF-16LE в пакете — название команды.
fn team_name(packet: &[u8]) -> Option<String> {
    let mut best = String::new();
    // Строка может начинаться с чётного или нечётного смещения.
    for start in 0..2 {
        let mut i = start;
        while i + 1 < packet.len() {
            let mut chars = Vec::new();
            let mut j = i;
            while j + 1 < packet.len() {
                let ch = u16::from_le_bytes([packet[j], packet[j + 1]]);
                if ch == 0 {
                    break;
                }
                match char::from_u32(ch as u32) {
                    Some(c) if name_char(c) => {
                        chars.push(c);
                        j += 2;
                    }
                    _ => break,
                }
            }
            if chars.len() > best.chars().count() {
                best = chars.into_iter().collect();
            }
            i = j + 2;
        }
    }
    (best.chars().count() >= 2).then_some(best.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn teams_compare_without_case() {
        assert!(same("Не_Ойкай", "не_ойкай"));
        assert!(!same("Упсс", "Упс"));
        let fight = Fight {
            team_a: "Не_Ойкай".into(),
            team_b: "йцукен".into(),
            ..Fight::default()
        };
        assert_eq!(fight.opponent_of("Не_Ойкай"), Some("йцукен"));
        assert!(fight.has_team("ЙЦУКЕН"));
        assert!(!fight.has_team("пушинки"));
    }

    #[test]
    fn slot_reads_utf16_until_zero() {
        let mut bytes = Vec::new();
        for ch in "Упсс".encode_utf16() {
            bytes.extend_from_slice(&ch.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(utf16_slot(&bytes).as_deref(), Some("Упсс"));
        assert_eq!(utf16_slot(&[0, 0, 0, 0]), None);
    }

    #[test]
    fn team_pair_needs_the_proven_layout() {
        let mut packet = vec![0u8; 95];
        packet[0..4].copy_from_slice(&0x0001_ba5eu32.to_le_bytes());
        packet[11..15].copy_from_slice(&(-42i32).to_le_bytes());
        packet[19] = 1;
        let a: Vec<u8> = "Не_Ойкай"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let b: Vec<u8> = "Упсс"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        packet[23..23 + a.len()].copy_from_slice(&a);
        packet[59..59 + b.len()].copy_from_slice(&b);
        let (team_a, team_b, rating) = team_pair(&packet).expect("пара команд");
        assert_eq!(team_a, "Не_Ойкай");
        assert_eq!(team_b, "Упсс");
        assert_eq!(rating, Some(-42));
        // Испорченная вёрстка не принимается.
        packet[19] = 0;
        assert!(team_pair(&packet).is_none());
    }

    #[test]
    fn roster_reads_name_and_member_wids() {
        let name: Vec<u8> = "тест"
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        let mut packet = vec![0u8; 8];
        packet.extend_from_slice(&name);
        packet.extend_from_slice(&[0, 0]);
        for wid in [0x7b60_e130u32, 0x7b61_2940, 0x7b63_7520] {
            packet.extend_from_slice(&[3, 0, 3]);
            packet.extend_from_slice(&wid.to_be_bytes());
            packet.extend_from_slice(&[0, 0]);
        }
        let (got, wids) = roster(&packet).expect("состав");
        assert_eq!(got, "тест");
        // Магия команды не считается участником.
        assert_eq!(wids, vec![0x7b61_2940, 0x7b63_7520]);
    }

    /// Кодирование cuint для сборки тестовых пакетов (обратное gnet::cuint).
    fn cuint(value: u32) -> Vec<u8> {
        if value < 0x80 {
            vec![value as u8]
        } else {
            assert!(value < 0x4000);
            vec![0x80 | (value >> 8) as u8, value as u8]
        }
    }

    fn packet(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut out = cuint(kind);
        out.extend(cuint(body.len() as u32));
        out.extend_from_slice(body);
        out
    }

    fn slot_bytes(text: &str, bytes: usize) -> Vec<u8> {
        let mut out: Vec<u8> = text
            .encode_utf16()
            .flat_map(|c| c.to_le_bytes())
            .collect();
        if out.len() < bytes {
            out.resize(bytes, 0);
        }
        out
    }

    #[test]
    fn scan_session_finds_a_fight_and_its_members() {
        let dir = std::env::temp_dir().join(format!("pwtool_arena_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let conn = dir.join("connections").join("01_test");
        fs::create_dir_all(&conn).unwrap();
        fs::create_dir_all(dir.join(crate::sessions::TABLES_DIR)).unwrap();
        // Имя участника из entities.csv.
        fs::write(
            dir.join(crate::sessions::TABLES_DIR).join("entities.csv"),
            "id;Никнейм\n2071398112;Нaглocть\n",
        )
        .unwrap();
        // Состав противника: имя команды и один участник.
        let mut roster = slot_bytes("bomjdance", 0);
        roster.extend_from_slice(&[0, 0]);
        roster.extend_from_slice(&[3, 0, 3]);
        roster.extend_from_slice(&2071398112u32.to_be_bytes());
        roster.extend_from_slice(&[0, 0, 0]);
        // Результат боя: две команды и поле «±».
        let mut pair = vec![0u8; 95];
        pair[11..15].copy_from_slice(&(-42i32).to_le_bytes());
        pair[19] = 1;
        pair[23..59].copy_from_slice(&slot_bytes("Не_Ойкай", 36));
        pair[59..95].copy_from_slice(&slot_bytes("bomjdance", 36));
        let mut stream = packet(5665, &roster);
        stream.extend(packet(0, &packet(34, &pair)));
        fs::write(conn.join(crate::sessions::S2C), stream).unwrap();

        let fights = scan_session(&dir);
        assert_eq!(fights.len(), 1);
        let fight = &fights[0];
        assert_eq!(fight.team_a, "Не_Ойкай");
        assert_eq!(fight.team_b, "bomjdance");
        assert_eq!(fight.rating, Some(-42));
        assert_eq!(fight.members_b.len(), 1);
        assert_eq!(fight.members_b[0].wid, 2071398112);
        assert_eq!(fight.members_b[0].name, "Нaглocть");
        assert_eq!(fight.opponent_of(OUR_TEAM), Some("bomjdance"));
        let _ = fs::remove_dir_all(&dir);
    }
}
