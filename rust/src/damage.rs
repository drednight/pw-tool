// Разбор боя: сообщения об уроне в расшифрованном потоке s2c.
//
// Структура сообщения (проверено на записях игры):
//   маркер 22 19 18 8e 00
//   +5  u32le  ID цели (объект НПС)
//   +9  u32le  ID навыка
//   +13 u32le  нанесённый урон
//   +21 byte   флаг (обычно 16)
//   +25 byte   дополнительный признак
//   +26 byte   вариант удара (1 / 2 / 0 ...)
// Применение навыка клиентом (поток c2s):
//   маркер 22 0d 0c cb 7b, +5 u32le навык, +9 0b 01, +11 u32le цель.

use std::collections::BTreeMap;

use crate::fmt;
use crate::skill_names::Book;

pub const DAMAGE_MARKER: [u8; 5] = [0x22, 0x19, 0x18, 0x8e, 0x00];
pub const SKILL_MARKER: [u8; 5] = [0x22, 0x0d, 0x0c, 0xcb, 0x7b];

/// Один удар.
#[derive(Clone, Copy, Debug)]
pub struct Hit {
    pub offset: usize,
    pub target: u32,
    pub skill: u32,
    pub damage: u64,
    pub flag: u8,
    pub extra: u8,
    pub variant: u8,
}

/// Итог по навыку.
#[derive(Clone, Debug)]
pub struct SkillStat {
    pub skill: u32,
    pub hits: usize,
    pub min: u64,
    pub max: u64,
    pub total: u64,
    pub targets: Vec<u32>,
    pub variants: BTreeMap<u8, usize>,
}

/// Итог по цели.
#[derive(Clone, Debug)]
pub struct TargetStat {
    pub target: u32,
    pub hits: usize,
    pub total: u64,
    pub skills: Vec<u32>,
}

/// Общий разбор боя.
#[derive(Default, Clone)]
pub struct Analysis {
    pub hits: Vec<Hit>,
    pub skills: Vec<SkillStat>,
    pub targets: Vec<TargetStat>,
    pub total: u64,
    pub max_hit: u64,
    /// Сколько раз клиент применил навык (по потоку c2s).
    pub skill_uses: usize,
    pub first_offset: usize,
    pub last_offset: usize,
    pub s2c_len: usize,
    /// Покрытие разбора s2c: сколько байт заняли корректные GNET-пакеты.
    /// Если покрытие низкое, разбор боя неполный — это видно в отчёте.
    pub s2c_covered: usize,
    pub s2c_packets: usize,
    pub s2c_gaps: usize,
    pub s2c_lost: usize,
}

impl Analysis {
    /// Доля разобранных байт s2c в процентах.
    pub fn coverage(&self) -> f64 {
        if self.s2c_len == 0 {
            return 0.0;
        }
        self.s2c_covered as f64 * 100.0 / self.s2c_len as f64
    }
}

fn read_u32(d: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([d[at], d[at + 1], d[at + 2], d[at + 3]])
}

fn find_all(d: &[u8], needle: &[u8], from: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || d.len() < needle.len() {
        return out;
    }
    let mut i = from;
    while i + needle.len() <= d.len() {
        match d[i..].windows(needle.len()).position(|w| w == needle) {
            Some(k) => {
                out.push(i + k);
                i = i + k + 1;
            }
            None => break,
        }
    }
    out
}

/// Разобрать потоки s2c и c2s.
pub fn analyze(s2c: &[u8], c2s: &[u8]) -> Analysis {
    let mut a = Analysis {
        s2c_len: s2c.len(),
        ..Default::default()
    };
    let scan = crate::gnet::scan(s2c);
    a.s2c_covered = scan.covered;
    a.s2c_packets = scan.packets.len();
    a.s2c_gaps = scan.gaps.len();
    a.s2c_lost = scan.lost();
    let mut by_skill: BTreeMap<u32, SkillStat> = BTreeMap::new();
    let mut by_target: BTreeMap<u32, TargetStat> = BTreeMap::new();

    for k in find_all(s2c, &DAMAGE_MARKER, 0) {
        if k + 27 > s2c.len() {
            continue;
        }
        let hit = Hit {
            offset: k,
            target: read_u32(s2c, k + 5),
            skill: read_u32(s2c, k + 9),
            damage: read_u32(s2c, k + 13) as u64,
            flag: s2c[k + 21],
            extra: s2c[k + 25],
            variant: s2c[k + 26],
        };
        a.total += hit.damage;
        if hit.damage > a.max_hit {
            a.max_hit = hit.damage;
        }
        if a.hits.is_empty() {
            a.first_offset = hit.offset;
        }
        a.last_offset = hit.offset;

        let s = by_skill.entry(hit.skill).or_insert_with(|| SkillStat {
            skill: hit.skill,
            hits: 0,
            min: u64::MAX,
            max: 0,
            total: 0,
            targets: Vec::new(),
            variants: BTreeMap::new(),
        });
        s.hits += 1;
        s.min = s.min.min(hit.damage);
        s.max = s.max.max(hit.damage);
        s.total += hit.damage;
        if !s.targets.contains(&hit.target) {
            s.targets.push(hit.target);
        }
        *s.variants.entry(hit.variant).or_insert(0) += 1;

        let t = by_target.entry(hit.target).or_insert_with(|| TargetStat {
            target: hit.target,
            hits: 0,
            total: 0,
            skills: Vec::new(),
        });
        t.hits += 1;
        t.total += hit.damage;
        if !t.skills.contains(&hit.skill) {
            t.skills.push(hit.skill);
        }

        a.hits.push(hit);
    }

    a.skills = by_skill.into_values().collect();
    a.skills.sort_by(|x, y| y.total.cmp(&x.total));
    a.targets = by_target.into_values().collect();
    a.targets.sort_by(|x, y| y.total.cmp(&x.total));

    // Применения навыков со стороны клиента.
    for k in find_all(c2s, &SKILL_MARKER, 0) {
        if k + 15 <= c2s.len() {
            a.skill_uses += 1;
        }
    }
    a
}

/// Заголовок таблицы «по навыкам».
pub fn skills_header() -> Vec<String> {
    vec![
        "НАВЫК".into(),
        "НАЗВАНИЕ".into(),
        "ИСТОЧНИК".into(),
        "УДАРОВ".into(),
        "МИН".into(),
        "МАКС".into(),
        "СУММА".into(),
        "ДОЛЯ".into(),
        "ЦЕЛИ".into(),
    ]
}

/// Строка таблицы «по навыкам».
pub fn skills_row(s: &SkillStat, total: u64, names: &Book) -> Vec<String> {
    let share = if total > 0 {
        s.total as f64 / total as f64 * 100.0
    } else {
        0.0
    };
    let (name, source) = names.fields(s.skill);
    vec![
        format!("0x{:04X} ({})", s.skill, s.skill),
        name,
        source,
        s.hits.to_string(),
        s.min.to_string(),
        s.max.to_string(),
        s.total.to_string(),
        fmt::pct(share),
        s.targets
            .iter()
            .map(|t| format!("0x{:08X}", t))
            .collect::<Vec<_>>()
            .join(", "),
    ]
}

/// Заголовок таблицы «по целям».
pub fn targets_header() -> Vec<String> {
    vec![
        "ЦЕЛЬ".into(),
        "УДАРОВ".into(),
        "СУММА".into(),
        "ДОЛЯ".into(),
        "НАВЫКИ".into(),
    ]
}

/// Строка таблицы «по целям».
pub fn targets_row(t: &TargetStat, total: u64, names: &Book) -> Vec<String> {
    let share = if total > 0 {
        t.total as f64 / total as f64 * 100.0
    } else {
        0.0
    };
    vec![
        format!("0x{:08X}", t.target),
        t.hits.to_string(),
        t.total.to_string(),
        fmt::pct(share),
        t.skills
            .iter()
            .map(|s| format!("{} — {}", s, names.label(*s)))
            .collect::<Vec<_>>()
            .join(", "),
    ]
}

/// Заголовок таблицы «все удары».
pub fn hits_header() -> Vec<String> {
    vec![
        "СМЕЩЕНИЕ".into(),
        "НАВЫК".into(),
        "НАЗВАНИЕ".into(),
        "ИСТОЧНИК".into(),
        "ЦЕЛЬ".into(),
        "УРОН".into(),
        "ВАРИАНТ".into(),
        "ФЛАГ".into(),
        "ПРИЗНАК".into(),
    ]
}

/// Строка таблицы «все удары».
pub fn hits_row(h: &Hit, names: &Book) -> Vec<String> {
    let (name, source) = names.fields(h.skill);
    vec![
        h.offset.to_string(),
        format!("0x{:04X} ({})", h.skill, h.skill),
        name,
        source,
        format!("0x{:08X}", h.target),
        h.damage.to_string(),
        h.variant.to_string(),
        h.flag.to_string(),
        h.extra.to_string(),
    ]
}

/// Найти папку с расшифрованными потоками рядом с результатом.
pub fn find_streams(dir: &std::path::Path) -> Option<(Vec<u8>, Vec<u8>)> {
    let s2c = std::fs::read(dir.join("s2c.bin")).ok()?;
    let c2s = std::fs::read(dir.join("c2s.bin")).unwrap_or_default();
    Some((s2c, c2s))
}
