// Разбор боя: сообщения об уроне в расшифрованном потоке s2c.
//
// Структура сообщения (проверено на записях игры):
//   маркер 22 19 18 8e 00  (тип 34, тело 25)
//   +5  u32le  цель из самого сообщения урона
//   +9  u32le  ID навыка
//   +13 u32le  нанесённый урон
//   +21 byte   флаг
//   +25 byte   дополнительный признак
//   +26 byte   вариант удара (1 / 2 / 0 ...)
//
// Сразу после сообщения урона идёт служебный подпакет `15 8b 00`:
//   +3  u32le  атакующий (WID)
//   +7  u32le  цель (WID)
// Он и определяет направление удара: если цель — локальный игрок, урон
// входящий; если атакующий — локальный игрок, урон исходящий.
//
// Входящий урон от НПС:
//   тело 13 18 00 (полный заголовок 22 14 13 18 00), +3 u32le WID пакета,
//   +7 u32le урон. Перед ним идёт сообщение 11 55 00 с атакующим (+3), целью
//   (+7) и навыком (+11); направление берётся оттуда, не из соседнего 15 8b 00.
//
// Применение навыка клиентом (поток c2s):
//   маркер 22 0d 0c cb 7b, +5 u32le навык, +9 0b 01, +11 u32le цель.

use std::collections::BTreeMap;
use std::path::Path;

use crate::fmt;
use crate::gnet;
use crate::monsters;
use crate::skill_names::Book;
use crate::timeline::TimeMap;

pub const DAMAGE_MARKER: [u8; 5] = [0x22, 0x19, 0x18, 0x8e, 0x00];
pub const SKILL_MARKER: [u8; 5] = [0x22, 0x0d, 0x0c, 0xcb, 0x7b];
// Входящий урон приходит в теле `13 18 00`: +3 цель пакета, +7 урон.
// Направление и навык берём из ближайшего предыдущего сообщения об атаке.
const INCOMING_DAMAGE_BODY: [u8; 3] = [0x13, 0x18, 0x00];
const ATTACK_BODIES: [[u8; 3]; 2] = [[0x11, 0x55, 0x00], [0x15, 0x8b, 0x00]];

/// Направление удара относительно локального игрока.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Incoming,
    Outgoing,
    Unknown,
}

impl Side {
    pub fn title(self) -> &'static str {
        match self {
            Side::Incoming => "входящий",
            Side::Outgoing => "исходящий",
            Side::Unknown => "не определён",
        }
    }
}

/// Один удар.
#[derive(Clone, Debug)]
pub struct Hit {
    pub offset: usize,
    /// Атакующий WID из подпакета `15 8b 00` (если он есть).
    pub attacker: Option<u32>,
    /// Цель из подпакета `15 8b 00`, иначе — поле цели самого сообщения.
    pub target: u32,
    /// Поле цели в самом сообщении урона (может отличаться от `target`).
    ///
    /// Показывается отдельной колонкой: расхождение означает, что цель
    /// вычислена по другому правилу, чем записано в пакете.
    pub packet_target: u32,
    pub skill: u32,
    pub damage: u64,
    pub flag: u8,
    pub extra: u8,
    pub variant: u8,
    /// Секунды от начала записи (если есть привязка к pcap).
    pub time: Option<f64>,
    /// Откуда удар: `main` или папка соединения.
    pub stream: String,
    pub direction: Side,
    /// Тип пакета GNET, в котором найден удар.
    ///
    /// Нужен, чтобы по значению в базе можно было вернуться к конкретному
    /// пакету трафика, а не только к смещению в потоке.
    pub packet_id: Option<u32>,
    /// Смещение пакета в потоке.
    pub packet_offset: Option<usize>,
    /// Смещение самого значения урона в потоке.
    pub value_offset: Option<usize>,
    /// Длина значения урона в байтах.
    pub value_len: Option<usize>,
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
    pub first_time: Option<f64>,
    pub last_time: Option<f64>,
}

/// Итог по цели.
#[derive(Clone, Debug)]
pub struct TargetStat {
    pub target: u32,
    pub hits: usize,
    pub total: u64,
    pub skills: Vec<u32>,
    pub first_time: Option<f64>,
    pub last_time: Option<f64>,
}

/// Итог по источнику входящего урона (атакующему WID).
#[derive(Clone, Debug)]
pub struct SourceStat {
    pub wid: u32,
    pub hits: usize,
    pub total: u64,
    pub min: u64,
    pub max: u64,
    pub skills: Vec<u32>,
    pub first_time: Option<f64>,
    pub last_time: Option<f64>,
}

/// Сводка по одному интервалу времени: сколько урона пришло и ушло.
#[derive(Clone, Debug, Default)]
pub struct Bucket {
    /// Начало интервала, секунды от начала записи.
    pub start: f64,
    /// Конец интервала, секунды от начала записи.
    pub end: f64,
    pub outgoing: u64,
    pub incoming: u64,
    pub outgoing_hits: usize,
    pub incoming_hits: usize,
    pub max_hit: u64,
    /// Самый уронный навык интервала (может быть None, если били только по игроку).
    pub top_skill: Option<u32>,
}

/// Интервал по умолчанию для динамики урона.
pub const BUCKET_SECS: f64 = 5.0;

/// Общий разбор боя.
#[derive(Default, Clone, Debug)]
pub struct Analysis {
    pub hits: Vec<Hit>,
    /// Исходящий урон по навыкам.
    pub skills: Vec<SkillStat>,
    /// Исходящий урон по целям.
    pub targets: Vec<TargetStat>,
    /// Входящий урон по навыкам (чем бьют по игроку).
    pub incoming_skills: Vec<SkillStat>,
    /// Входящий урон по источникам (кто бьёт по игроку).
    pub incoming_sources: Vec<SourceStat>,
    /// Суммарный урон всех событий.
    pub total: u64,
    pub outgoing_total: u64,
    pub incoming_total: u64,
    pub max_hit: u64,
    pub incoming_max_hit: u64,
    /// Сколько раз клиент применил навык (по потоку c2s).
    pub skill_uses: usize,
    pub first_offset: usize,
    pub last_offset: usize,
    pub s2c_len: usize,
    /// Покрытие разбора s2c: сколько байт заняли корректные GNET-пакеты.
    pub s2c_covered: usize,
    pub s2c_packets: usize,
    pub s2c_gaps: usize,
    pub s2c_lost: usize,
    /// Локальные WID по потокам: (поток, WID).
    pub player_wids: Vec<(String, u32)>,
    /// Как получено время: точная карта или оценка.
    pub time_source: String,
    pub time_start: Option<f64>,
    pub time_end: Option<f64>,
    pub streams: usize,
}

impl Analysis {
    /// Доля разобранных байт s2c в процентах.
    pub fn coverage(&self) -> f64 {
        if self.s2c_len == 0 {
            return 0.0;
        }
        self.s2c_covered as f64 * 100.0 / self.s2c_len as f64
    }

    pub fn incoming_hits(&self) -> usize {
        self.hits
            .iter()
            .filter(|h| h.direction == Side::Incoming)
            .count()
    }

    pub fn outgoing_hits(&self) -> usize {
        self.hits
            .iter()
            .filter(|h| h.direction == Side::Outgoing)
            .count()
    }

    pub fn unknown_hits(&self) -> usize {
        self.hits
            .iter()
            .filter(|h| h.direction == Side::Unknown)
            .count()
    }

    /// Длительность боя по времени ударов.
    pub fn duration(&self) -> Option<f64> {
        match (self.time_start, self.time_end) {
            (Some(a), Some(b)) if b > a => Some(b - a),
            _ => None,
        }
    }

    pub fn outgoing_dps(&self) -> f64 {
        dps(self.outgoing_total, self.duration())
    }

    pub fn incoming_dps(&self) -> f64 {
        dps(self.incoming_total, self.duration())
    }

    /// Разбить удары по интервалам `interval` секунд от первого удара.
    ///
    /// Пустые интервалы тоже попадают в результат: по ним видно, где бой
    /// прерывался, а не только суммы по активным окнам.
    pub fn buckets(&self, interval: f64) -> Vec<Bucket> {
        let interval = if interval.is_finite() && interval > 0.0 {
            interval
        } else {
            BUCKET_SECS
        };
        let (Some(first), Some(last)) = (self.time_start, self.time_end) else {
            return Vec::new();
        };
        let count = (((last - first) / interval).floor() as usize).saturating_add(1);
        // Ограничение на случай испорченной привязки времени: не плодим миллионы строк.
        let count = count.min(100_000);
        let mut out: Vec<Bucket> = (0..count)
            .map(|i| Bucket {
                start: first + i as f64 * interval,
                end: first + (i + 1) as f64 * interval,
                ..Default::default()
            })
            .collect();
        let mut skill_totals: BTreeMap<usize, BTreeMap<u32, u64>> = BTreeMap::new();
        for h in &self.hits {
            let Some(t) = h.time else { continue };
            let idx = (((t - first) / interval).floor() as isize).max(0) as usize;
            let Some(b) = out.get_mut(idx) else { continue };
            b.max_hit = b.max_hit.max(h.damage);
            match h.direction {
                Side::Outgoing => {
                    b.outgoing += h.damage;
                    b.outgoing_hits += 1;
                }
                Side::Incoming => {
                    b.incoming += h.damage;
                    b.incoming_hits += 1;
                }
                Side::Unknown => continue,
            }
            *skill_totals
                .entry(idx)
                .or_default()
                .entry(h.skill)
                .or_insert(0) += h.damage;
        }
        for (idx, totals) in skill_totals {
            if let Some(b) = out.get_mut(idx) {
                b.top_skill = totals.into_iter().max_by_key(|(_, v)| *v).map(|(k, _)| k);
            }
        }
        out
    }
}

fn dps(total: u64, duration: Option<f64>) -> f64 {
    match duration {
        Some(d) if d > 0.0 => total as f64 / d,
        _ => 0.0,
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

/// Локальный WID из клиентского потока.
///
/// Клиент шлёт пакет `22 07` (тип 34, тело 7): `06 <подтип:2> <wid:4>`.
/// Подтип `a9 7b` — собственный WID игрока, `78 7b` — тоже игрок;
/// `62 7b` / `e0 7b` / `c1 7b` — чужие цели. Поэтому опираемся на подтип,
/// а не на частоту: иначе цель с большим числом упоминаний принимается за игрока.
pub fn local_player_wid(c2s: &[u8]) -> Option<u32> {
    let mut counts: BTreeMap<u32, usize> = BTreeMap::new();
    for pkt in gnet::scan(c2s).packets {
        if pkt.kind != 34 || pkt.len != 7 || c2s[pkt.body] != 0x06 {
            continue;
        }
        let sub = (c2s[pkt.body + 1], c2s[pkt.body + 2]);
        if sub != (0xa9, 0x7b) && sub != (0x78, 0x7b) {
            continue;
        }
        let wid = read_u32(c2s, pkt.body + 3);
        if wid != 0 {
            *counts.entry(wid).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .max_by_key(|(_, n)| *n)
        .map(|(wid, _)| wid)
}

/// Подпакет `15 8b 00` после сообщения урона: (атакующий, цель).
fn attacker_after(buf: &[u8], k: usize) -> Option<(u32, u32)> {
    let dmg = gnet::packet_at(buf, k)?;
    let mut p = dmg.body + dmg.len;
    for _ in 0..3 {
        let pkt = gnet::packet_at(buf, p)?;
        if pkt.kind == 34 && pkt.len >= 11 {
            let b = pkt.body;
            if buf.get(b) == Some(&0x15)
                && buf.get(b + 1) == Some(&0x8b)
                && buf.get(b + 2) == Some(&0x00)
            {
                return Some((read_u32(buf, b + 3), read_u32(buf, b + 7)));
            }
        }
        p = pkt.body + pkt.len;
    }
    None
}

/// Предшествующее сообщение об атаке: (атакующий, цель, навык).
/// Для входящего урона следующий за ним `15 8b 00` описывает уже ответную
/// атаку игрока, поэтому направление нельзя брать из соседнего пакета.
fn attack_before(buf: &[u8], at: usize, player: u32) -> Option<(u32, u32, u32)> {
    let mut best: Option<(usize, u32, u32, u32)> = None;
    for marker in ATTACK_BODIES {
        for p in find_all(buf, &marker, 0) {
            if p >= at || at - p > 64 || p < 2 {
                continue;
            }
            let Some(pkt) = gnet::packet_at(buf, p - 2) else {
                continue;
            };
            if pkt.kind != 34 || pkt.body != p || pkt.len < 15 {
                continue;
            }
            let attacker = read_u32(buf, p + 3);
            let target = read_u32(buf, p + 7);
            let skill = read_u32(buf, p + 11);
            if target == player
                && attacker != player
                && best.map_or(true, |(prev, _, _, _)| p > prev)
            {
                best = Some((p, attacker, target, skill));
            }
        }
    }
    best.map(|(_, attacker, target, skill)| (attacker, target, skill))
}

fn add_time(first: &mut Option<f64>, last: &mut Option<f64>, t: Option<f64>) {
    if let Some(t) = t {
        if first.map_or(true, |v| t < v) {
            *first = Some(t);
        }
        if last.map_or(true, |v| t > v) {
            *last = Some(t);
        }
    }
}

/// Разобрать один поток: только удары и покрытие, без сводных таблиц.
fn parse_stream(s2c: &[u8], c2s: &[u8], stream: &str, time: Option<&TimeMap>) -> Analysis {
    let mut a = Analysis {
        s2c_len: s2c.len(),
        streams: 1,
        time_source: time.map(|t| t.source().to_string()).unwrap_or_default(),
        ..Default::default()
    };
    let scan = gnet::scan(s2c);
    a.s2c_covered = scan.covered;
    a.s2c_packets = scan.packets.len();
    a.s2c_gaps = scan.gaps.len();
    a.s2c_lost = scan.lost();

    let player = local_player_wid(c2s);
    if let Some(wid) = player {
        a.player_wids.push((stream.to_string(), wid));
    }

    for k in find_all(s2c, &DAMAGE_MARKER, 0) {
        if k + 27 > s2c.len() {
            continue;
        }
        let packet_target = read_u32(s2c, k + 5);
        let pair = attacker_after(s2c, k);
        let (attacker, target) = match pair {
            Some((atk, tgt)) => (Some(atk), tgt),
            None => (None, packet_target),
        };
        let direction = match (player, attacker) {
            (Some(pw), Some(atk)) if atk == pw && target != pw => Side::Outgoing,
            (Some(pw), Some(atk)) if target == pw && atk != pw => Side::Incoming,
            _ => Side::Unknown,
        };
        let t = time.and_then(|m| crate::timeline::time_for(m, k));
        // Пакет, в котором лежит урон: маркер `22 19 18 8e 00` начинается
        // с заголовка GNET, поэтому сам пакет ищем по его началу.
        let packet = gnet::packet_at(s2c, k);
        let hit = Hit {
            offset: k,
            attacker,
            target,
            packet_target,
            skill: read_u32(s2c, k + 9),
            damage: read_u32(s2c, k + 13) as u64,
            flag: s2c[k + 21],
            extra: s2c[k + 25],
            variant: s2c[k + 26],
            time: t,
            stream: stream.to_string(),
            direction,
            packet_id: packet.map(|p| p.kind),
            packet_offset: packet.map(|p| p.offset),
            value_offset: Some(k + 13),
            value_len: Some(4),
        };
        if a.hits.is_empty() {
            a.first_offset = hit.offset;
        }
        a.last_offset = hit.offset;
        a.hits.push(hit);
    }

    // Входящий урон: отдельный тип пакета `13 18 00`, который не путать с
    // исходящим `18 8e`. Направление подтверждаем предыдущей атакой на игрока.
    if let Some(player) = player {
        // Маркер может лежать внутри более крупного внешнего пакета — как и `18 8e`,
        // ищём его по сырым байтам, а не по списку верхних пакетов сканера.
        for b in find_all(s2c, &INCOMING_DAMAGE_BODY, 0) {
            if b < 2 {
                continue;
            }
            let Some(pkt) = gnet::packet_at(s2c, b - 2) else {
                continue;
            };
            if pkt.kind != 34 || pkt.body != b || pkt.len < 20 {
                continue;
            }
            let Some((attacker, target, skill)) = attack_before(s2c, b, player) else {
                continue;
            };
            let damage = read_u32(s2c, b + 7) as u64;
            if damage == 0 {
                continue;
            }
            let hit = Hit {
                offset: pkt.offset,
                attacker: Some(attacker),
                target,
                packet_target: read_u32(s2c, b + 3),
                skill,
                damage,
                flag: s2c[b + 19],
                extra: 0,
                variant: 0,
                time: time.and_then(|m| crate::timeline::time_for(m, pkt.offset)),
                stream: stream.to_string(),
                direction: Side::Incoming,
                packet_id: Some(pkt.kind),
                packet_offset: Some(pkt.offset),
                value_offset: Some(b + 7),
                value_len: Some(4),
            };
            a.first_offset = if a.hits.is_empty() {
                hit.offset
            } else {
                a.first_offset.min(hit.offset)
            };
            a.last_offset = a.last_offset.max(hit.offset);
            a.hits.push(hit);
        }
    }

    // Применения навыков со стороны клиента.
    for k in find_all(c2s, &SKILL_MARKER, 0) {
        if k + 15 <= c2s.len() {
            a.skill_uses += 1;
        }
    }
    a
}

/// Пересобрать все сводные таблицы из списка ударов.
fn rebuild(a: &mut Analysis) {
    a.skills.clear();
    a.targets.clear();
    a.incoming_skills.clear();
    a.incoming_sources.clear();
    a.total = 0;
    a.outgoing_total = 0;
    a.incoming_total = 0;
    a.max_hit = 0;
    a.incoming_max_hit = 0;
    a.time_start = None;
    a.time_end = None;

    let mut out_skill: BTreeMap<u32, SkillStat> = BTreeMap::new();
    let mut out_target: BTreeMap<u32, TargetStat> = BTreeMap::new();
    let mut in_skill: BTreeMap<u32, SkillStat> = BTreeMap::new();
    let mut in_source: BTreeMap<u32, SourceStat> = BTreeMap::new();

    for hit in &a.hits {
        a.total += hit.damage;
        a.max_hit = a.max_hit.max(hit.damage);
        add_time(&mut a.time_start, &mut a.time_end, hit.time);

        match hit.direction {
            Side::Outgoing => {
                a.outgoing_total += hit.damage;
                let s = out_skill.entry(hit.skill).or_insert_with(|| SkillStat {
                    skill: hit.skill,
                    hits: 0,
                    min: u64::MAX,
                    max: 0,
                    total: 0,
                    targets: Vec::new(),
                    variants: BTreeMap::new(),
                    first_time: None,
                    last_time: None,
                });
                s.hits += 1;
                s.min = s.min.min(hit.damage);
                s.max = s.max.max(hit.damage);
                s.total += hit.damage;
                if !s.targets.contains(&hit.target) {
                    s.targets.push(hit.target);
                }
                *s.variants.entry(hit.variant).or_insert(0) += 1;
                add_time(&mut s.first_time, &mut s.last_time, hit.time);

                let t = out_target.entry(hit.target).or_insert_with(|| TargetStat {
                    target: hit.target,
                    hits: 0,
                    total: 0,
                    skills: Vec::new(),
                    first_time: None,
                    last_time: None,
                });
                t.hits += 1;
                t.total += hit.damage;
                if !t.skills.contains(&hit.skill) {
                    t.skills.push(hit.skill);
                }
                add_time(&mut t.first_time, &mut t.last_time, hit.time);
            }
            Side::Incoming => {
                a.incoming_total += hit.damage;
                a.incoming_max_hit = a.incoming_max_hit.max(hit.damage);
                let s = in_skill.entry(hit.skill).or_insert_with(|| SkillStat {
                    skill: hit.skill,
                    hits: 0,
                    min: u64::MAX,
                    max: 0,
                    total: 0,
                    targets: Vec::new(),
                    variants: BTreeMap::new(),
                    first_time: None,
                    last_time: None,
                });
                s.hits += 1;
                s.min = s.min.min(hit.damage);
                s.max = s.max.max(hit.damage);
                s.total += hit.damage;
                if !s.targets.contains(&hit.target) {
                    s.targets.push(hit.target);
                }
                *s.variants.entry(hit.variant).or_insert(0) += 1;
                add_time(&mut s.first_time, &mut s.last_time, hit.time);

                if let Some(atk) = hit.attacker {
                    let src = in_source.entry(atk).or_insert_with(|| SourceStat {
                        wid: atk,
                        hits: 0,
                        total: 0,
                        min: u64::MAX,
                        max: 0,
                        skills: Vec::new(),
                        first_time: None,
                        last_time: None,
                    });
                    src.hits += 1;
                    src.min = src.min.min(hit.damage);
                    src.max = src.max.max(hit.damage);
                    src.total += hit.damage;
                    if !src.skills.contains(&hit.skill) {
                        src.skills.push(hit.skill);
                    }
                    add_time(&mut src.first_time, &mut src.last_time, hit.time);
                }
            }
            Side::Unknown => {}
        }
    }

    a.skills = out_skill.into_values().collect();
    a.skills.sort_by(|x, y| y.total.cmp(&x.total));
    a.targets = out_target.into_values().collect();
    a.targets.sort_by(|x, y| y.total.cmp(&x.total));
    a.incoming_skills = in_skill.into_values().collect();
    a.incoming_skills.sort_by(|x, y| y.total.cmp(&x.total));
    a.incoming_sources = in_source.into_values().collect();
    a.incoming_sources.sort_by(|x, y| y.total.cmp(&x.total));
}

/// Разобрать потоки s2c и c2s без привязки к папке (совместимость).
pub fn analyze(s2c: &[u8], c2s: &[u8]) -> Analysis {
    let mut a = parse_stream(s2c, c2s, "main", None);
    rebuild(&mut a);
    a
}

/// Разобрать папку сессии целиком: основная сессия + все соединения.
pub fn analyze_dir(dir: &Path) -> Result<Analysis, String> {
    let (s2c, c2s) =
        find_streams(dir).ok_or_else(|| format!("в папке {} нет s2c.bin", dir.display()))?;
    let time = crate::timeline::load(dir);
    let mut all = parse_stream(&s2c, &c2s, "main", time.as_ref());
    all.time_source = time
        .as_ref()
        .map(|t| t.source().to_string())
        .unwrap_or_else(|| "нет (pcap не найден)".into());

    let conns = dir.join("connections");
    if let Ok(rd) = std::fs::read_dir(&conns) {
        let mut dirs: Vec<_> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        for cdir in dirs {
            let Ok(cs2c) = std::fs::read(cdir.join("s2c.bin")) else {
                continue;
            };
            if cs2c == s2c {
                continue; // основная сессия уже учтена
            }
            let cc2s = std::fs::read(cdir.join("c2s.bin")).unwrap_or_default();
            let name = cdir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "connection".into());
            let ctime = crate::timeline::load(&cdir);
            let part = parse_stream(&cs2c, &cc2s, &name, ctime.as_ref());
            all.s2c_len += part.s2c_len;
            all.s2c_covered += part.s2c_covered;
            all.s2c_packets += part.s2c_packets;
            all.s2c_gaps += part.s2c_gaps;
            all.s2c_lost += part.s2c_lost;
            all.skill_uses += part.skill_uses;
            all.streams += 1;
            all.hits.extend(part.hits);
            all.player_wids.extend(part.player_wids);
        }
    }

    rebuild(&mut all);
    Ok(all)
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
        "ПЕРВЫЙ".into(),
        "ПОСЛЕДНИЙ".into(),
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
        s.first_time
            .map(fmt::time_short)
            .unwrap_or_else(|| "—".into()),
        s.last_time
            .map(fmt::time_short)
            .unwrap_or_else(|| "—".into()),
    ]
}

/// Заголовок таблицы «по целям».
pub fn targets_header() -> Vec<String> {
    vec![
        "ЦЕЛЬ".into(),
        "ИМЯ / ID".into(),
        "HP".into(),
        "УДАРОВ".into(),
        "СУММА".into(),
        "ДОЛЯ".into(),
        "НАВЫКИ".into(),
        "ПЕРВЫЙ".into(),
        "ПОСЛЕДНИЙ".into(),
    ]
}

/// Читаемое имя WID.
///
/// Пространство решает всё: у игроков WID — это игровой ID из `clan.csv`,
/// а у мобов — номер объекта, который ищется в справочнике монстров. Искать
/// игрока в справочнике монстров (и наоборот) нельзя: номер один и тот же,
/// а персонаж и монстр — разные. Например, ID 36448 принадлежит и монстру
/// «Бес храма Заката», и персонажу «NеvеrSm1l».
///
/// Ничего не выдумывает: без данных возвращает «—».
pub fn target_name(wid: u32, wids: &monsters::WidMap, book: &monsters::Book) -> String {
    let Some(e) = wids.get(wid) else {
        // В снимке сущности нет — остаётся база персонажей: у игроков WID
        // совпадает с игровым ID.
        return wids
            .chars
            .get(wid)
            .map(|c| player_label(&c.nickname, &c.class, c.id))
            .unwrap_or_else(|| "—".into());
    };
    match crate::namespace::Namespace::from_runtime_kind(&e.kind) {
        // Игрок: его номер принадлежит пространству персонажей.
        crate::namespace::Namespace::Character => match wids.chars.get(wid) {
            Some(c) => player_label(&c.nickname, &c.class, c.id),
            None => {
                if e.name.is_empty() {
                    format!("ID {}", wid)
                } else {
                    format!("{} (ID {})", e.name, wid)
                }
            }
        },
        // Монстр: его номер принадлежит пространству монстров.
        crate::namespace::Namespace::Monster => monster_label(e, book),
        // Вид неизвестен: как раньше — сперва игрок, потом монстр.
        crate::namespace::Namespace::Unknown => {
            if let Some(c) = wids.chars.get(wid) {
                return player_label(&c.nickname, &c.class, c.id);
            }
            monster_label(e, book)
        }
    }
}

/// Имя игрока: «Ник (Класс, ID ...)».
fn player_label(nickname: &str, class: &str, id: u32) -> String {
    let label = if class.is_empty() {
        format!("ID {}", id)
    } else {
        format!("{}, ID {}", class, id)
    };
    format!("{} ({})", nickname, label)
}

/// Имя монстра: «Имя (ID ..., ур. ...)».
fn monster_label(e: &monsters::WidEntity, book: &monsters::Book) -> String {
    let mon = book.name(e.id).unwrap_or("");
    let name = if !e.name.is_empty() {
        e.name.clone()
    } else if !mon.is_empty() {
        mon.to_string()
    } else if e.id != 0 {
        format!("ID {}", e.id)
    } else {
        "—".into()
    };
    if e.id != 0 {
        format!("{} (ID {}, ур. {})", name, e.id, e.level)
    } else {
        name
    }
}

/// Здоровье цели из снимка клиента: «12345 / 15000».
///
/// Показывает, насколько цель была «полной» в момент снимка: если
/// значения нет — значит, объект в снимке не было.
pub fn target_hp(wid: u32, wids: &monsters::WidMap) -> String {
    let Some(e) = wids.get(wid) else {
        return "—".into();
    };
    if e.hp == 0 && e.max_hp == 0 {
        return "—".into();
    }
    if e.max_hp == 0 {
        return e.hp.to_string();
    }
    format!("{} / {}", e.hp, e.max_hp)
}

/// Строка таблицы «по целям».
pub fn targets_row(
    t: &TargetStat,
    total: u64,
    names: &Book,
    wids: &monsters::WidMap,
    book: &monsters::Book,
) -> Vec<String> {
    let share = if total > 0 {
        t.total as f64 / total as f64 * 100.0
    } else {
        0.0
    };
    vec![
        format!("0x{:08X}", t.target),
        target_name(t.target, wids, book),
        target_hp(t.target, wids),
        t.hits.to_string(),
        t.total.to_string(),
        fmt::pct(share),
        t.skills
            .iter()
            .map(|s| format!("{} — {}", s, names.label(*s)))
            .collect::<Vec<_>>()
            .join(", "),
        t.first_time
            .map(fmt::time_short)
            .unwrap_or_else(|| "—".into()),
        t.last_time
            .map(fmt::time_short)
            .unwrap_or_else(|| "—".into()),
    ]
}

/// Заголовок таблицы «источники входящего урона».
pub fn sources_header() -> Vec<String> {
    vec![
        "ИСТОЧНИК".into(),
        "ИМЯ / ID".into(),
        "УДАРОВ".into(),
        "МИН".into(),
        "МАКС".into(),
        "СУММА".into(),
        "ДОЛЯ".into(),
        "НАВЫКИ".into(),
        "ПЕРВЫЙ".into(),
        "ПОСЛЕДНИЙ".into(),
    ]
}

/// Строка таблицы «источники входящего урона».
pub fn sources_row(
    s: &SourceStat,
    total: u64,
    names: &Book,
    wids: &monsters::WidMap,
    book: &monsters::Book,
) -> Vec<String> {
    let share = if total > 0 {
        s.total as f64 / total as f64 * 100.0
    } else {
        0.0
    };
    vec![
        format!("0x{:08X}", s.wid),
        target_name(s.wid, wids, book),
        s.hits.to_string(),
        s.min.to_string(),
        s.max.to_string(),
        s.total.to_string(),
        fmt::pct(share),
        s.skills
            .iter()
            .map(|id| format!("{} — {}", id, names.label(*id)))
            .collect::<Vec<_>>()
            .join(", "),
        s.first_time
            .map(fmt::time_short)
            .unwrap_or_else(|| "—".into()),
        s.last_time
            .map(fmt::time_short)
            .unwrap_or_else(|| "—".into()),
    ]
}

/// Заголовок таблицы «все удары».
pub fn hits_header() -> Vec<String> {
    vec![
        "ВРЕМЯ".into(),
        "СМЕЩЕНИЕ".into(),
        "ПОТОК".into(),
        "НАПРАВЛЕНИЕ".into(),
        "АТАКУЮЩИЙ".into(),
        "ЦЕЛЬ".into(),
        "ЦЕЛЬ В ПАКЕТЕ".into(),
        "НАВЫК".into(),
        "НАЗВАНИЕ".into(),
        "ИСТОЧНИК".into(),
        "УРОН".into(),
        "ВАРИАНТ".into(),
        "ФЛАГ".into(),
        "ПРИЗНАК".into(),
    ]
}

/// Строка таблицы «все удары».
pub fn hits_row(
    h: &Hit,
    names: &Book,
    wids: &monsters::WidMap,
    book: &monsters::Book,
) -> Vec<String> {
    let (name, source) = names.fields(h.skill);
    vec![
        h.time.map(fmt::time_short).unwrap_or_else(|| "—".into()),
        h.offset.to_string(),
        h.stream.clone(),
        h.direction.title().into(),
        h.attacker
            .map(|a| format!("0x{:08X} {}", a, target_name(a, wids, book)))
            .unwrap_or_else(|| "—".into()),
        format!("0x{:08X} {}", h.target, target_name(h.target, wids, book)),
        if h.packet_target == 0 || h.packet_target == h.target {
            "—".into()
        } else {
            format!("0x{:08X}", h.packet_target)
        },
        format!("0x{:04X} ({})", h.skill, h.skill),
        name,
        source,
        h.damage.to_string(),
        h.variant.to_string(),
        h.flag.to_string(),
        h.extra.to_string(),
    ]
}

/// Заголовок таблицы динамики урона по интервалам.
pub fn buckets_header() -> Vec<String> {
    vec![
        "ИНТЕРВАЛ".into(),
        "ОТ".into(),
        "ДО".into(),
        "ИСХОДЯЩИЙ УРОН".into(),
        "ИСХОДЯЩИЙ DPS".into(),
        "ВХОДЯЩИЙ УРОН".into(),
        "ВХОДЯЩИЙ DPS".into(),
        "УДАРОВ".into(),
        "МАКС. УДАР".into(),
        "ГЛАВНЫЙ НАВЫК".into(),
    ]
}

/// Строка динамики: сумма и DPS внутри интервала.
pub fn bucket_row(b: &Bucket, names: &Book) -> Vec<String> {
    let width = b.end - b.start;
    let out_dps = if width > 0.0 {
        (b.outgoing as f64 / width).round() as u64
    } else {
        0
    };
    let in_dps = if width > 0.0 {
        (b.incoming as f64 / width).round() as u64
    } else {
        0
    };
    let top = match b.top_skill {
        Some(s) => format!("{} (0x{:04X})", names.label(s), s),
        None => "—".into(),
    };
    vec![
        format!("{} — {}", fmt::time_short(b.start), fmt::time_short(b.end)),
        fmt::time_short(b.start),
        fmt::time_short(b.end),
        fmt::num(b.outgoing),
        fmt::num(out_dps),
        fmt::num(b.incoming),
        fmt::num(in_dps),
        fmt::num((b.outgoing_hits + b.incoming_hits) as u64),
        fmt::num(b.max_hit),
        top,
    ]
}

/// Найти папку с расшифрованными потоками рядом с результатом.
pub fn find_streams(dir: &Path) -> Option<(Vec<u8>, Vec<u8>)> {
    let s2c = std::fs::read(dir.join("s2c.bin")).ok()?;
    let c2s = std::fs::read(dir.join("c2s.bin")).unwrap_or_default();
    Some((s2c, c2s))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(inner: &[u8]) -> Vec<u8> {
        let mut v = vec![0x22, inner.len() as u8];
        v.extend_from_slice(inner);
        v
    }

    #[test]
    fn local_wid_from_client_packet() {
        let mut c2s = Vec::new();
        c2s.extend_from_slice(&[0x22, 0x07, 0x06, 0xa9, 0x7b]);
        c2s.extend_from_slice(&0x7B60E130u32.to_le_bytes());
        c2s.extend_from_slice(&[0x22, 0x07, 0x06, 0x11, 0x22]);
        c2s.extend_from_slice(&0x7B60E130u32.to_le_bytes());
        assert_eq!(local_player_wid(&c2s), Some(0x7B60E130));
    }

    #[test]
    fn attacker_pair_after_damage() {
        let mut buf = Vec::new();
        let mut body = vec![0x18, 0x8e, 0x00];
        body.extend_from_slice(&0x00007FE0u32.to_le_bytes());
        body.extend_from_slice(&7936u32.to_le_bytes());
        body.extend_from_slice(&1234u32.to_le_bytes());
        body.extend_from_slice(&[0, 0, 0, 0, 0x10, 0, 0, 0, 0x15, 0x01]);
        buf.extend_from_slice(&frame(&body));
        let mut pair = vec![0x15, 0x8b, 0x00];
        pair.extend_from_slice(&0x00123A10u32.to_le_bytes());
        pair.extend_from_slice(&0x00007FE0u32.to_le_bytes());
        pair.extend_from_slice(&[0x74, 0x0b, 0, 0, 0x0a, 0, 0, 0, 0, 0, 0]);
        buf.extend_from_slice(&frame(&pair));
        assert_eq!(attacker_after(&buf, 0), Some((0x00123A10, 0x00007FE0)));
    }

    #[test]
    fn incoming_damage_from_1318_packet() {
        let mut s2c = Vec::new();
        let mut attack = vec![0x11, 0x55, 0x00];
        attack.extend_from_slice(&0x8410087Fu32.to_le_bytes());
        attack.extend_from_slice(&0x7B60E130u32.to_le_bytes());
        attack.extend_from_slice(&26u32.to_le_bytes());
        attack.extend_from_slice(&[0x2e, 0x09, 0x01]);
        s2c.extend_from_slice(&frame(&attack));

        let mut dmg = vec![0x13, 0x18, 0x00];
        dmg.extend_from_slice(&0x8410087Fu32.to_le_bytes());
        dmg.extend_from_slice(&14707596u32.to_le_bytes());
        dmg.extend_from_slice(&[0; 8]);
        dmg.push(0x11);
        s2c.extend_from_slice(&frame(&dmg));

        let mut c2s = vec![0x22, 0x07, 0x06, 0xa9, 0x7b];
        c2s.extend_from_slice(&0x7B60E130u32.to_le_bytes());
        let a = analyze(&s2c, &c2s);
        assert_eq!(a.hits.len(), 1);
        assert_eq!(a.hits[0].direction, Side::Incoming);
        assert_eq!(a.hits[0].attacker, Some(0x8410087F));
        assert_eq!(a.hits[0].target, 0x7B60E130);
        assert_eq!(a.hits[0].skill, 26);
        assert_eq!(a.hits[0].damage, 14707596);
    }

    /// Происхождение удара должно указывать на настоящий пакет: значение
    /// урона обязано лежать внутри тела того пакета, который указан в Hit.
    #[test]
    fn удар_указывает_на_свой_пакет() {
        let mut s2c = Vec::new();
        // Исходящий урон: маркер сам начинает пакет.
        let mut body = vec![0x18, 0x8e, 0x00];
        body.extend_from_slice(&0x00007FE0u32.to_le_bytes());
        body.extend_from_slice(&7936u32.to_le_bytes());
        body.extend_from_slice(&1234u32.to_le_bytes());
        body.extend_from_slice(&[0, 0, 0, 0, 0x10, 0, 0, 0, 0x15, 0x01]);
        s2c.extend_from_slice(&frame(&body));
        let c2s = Vec::new();
        let a = analyze(&s2c, &c2s);
        assert_eq!(a.hits.len(), 1);
        let h = &a.hits[0];
        assert_eq!(h.packet_id, Some(0x22));
        assert_eq!(h.packet_offset, Some(0));
        assert_eq!(h.value_offset, Some(13));
        assert_eq!(h.value_len, Some(4));
        // Значение лежит внутри пакета, который указан в Hit.
        let pkt = gnet::packet_at(&s2c, h.packet_offset.unwrap()).expect("пакет");
        let start = h.value_offset.unwrap();
        assert!(start >= pkt.body && start + 4 <= pkt.body + pkt.len);
    }

    /// Входящий урон: пакет 34 найден по телу, значение лежит внутри него.
    #[test]
    fn входящий_удар_указывает_на_свой_пакет() {
        let mut s2c = Vec::new();
        let mut attack = vec![0x11, 0x55, 0x00];
        attack.extend_from_slice(&0x8410087Fu32.to_le_bytes());
        attack.extend_from_slice(&0x7B60E130u32.to_le_bytes());
        attack.extend_from_slice(&26u32.to_le_bytes());
        attack.extend_from_slice(&[0x2e, 0x09, 0x01]);
        s2c.extend_from_slice(&frame(&attack));

        let mut dmg = vec![0x13, 0x18, 0x00];
        dmg.extend_from_slice(&0x8410087Fu32.to_le_bytes());
        dmg.extend_from_slice(&14707596u32.to_le_bytes());
        dmg.extend_from_slice(&[0; 8]);
        dmg.push(0x11);
        s2c.extend_from_slice(&frame(&dmg));

        let mut c2s = vec![0x22, 0x07, 0x06, 0xa9, 0x7b];
        c2s.extend_from_slice(&0x7B60E130u32.to_le_bytes());
        let a = analyze(&s2c, &c2s);
        assert_eq!(a.hits.len(), 1);
        let h = &a.hits[0];
        assert_eq!(h.packet_id, Some(0x22));
        let pkt = gnet::packet_at(&s2c, h.packet_offset.unwrap()).expect("пакет");
        let start = h.value_offset.unwrap();
        assert!(start >= pkt.body && start + 4 <= pkt.body + pkt.len);
    }

    #[test]
    fn target_name_uses_character_db_without_entities() {
        let mut wids = monsters::WidMap::default();
        wids.chars.by_id.insert(
            123,
            crate::characters::Character {
                id: 123,
                nickname: "Игрок".into(),
                class: "Лучник".into(),
            },
        );
        assert_eq!(
            target_name(123, &wids, &monsters::Book::default()),
            "Игрок (Лучник, ID 123)"
        );
    }

    /// Персонаж и монстр с одним номером: 36448 — это и «Бес храма Заката»,
    /// и персонаж «NеvеrSm1l».
    fn book_with_collision() -> (monsters::WidMap, monsters::Book) {
        let mut wids = monsters::WidMap::default();
        wids.chars.by_id.insert(
            36448,
            crate::characters::Character {
                id: 36448,
                nickname: "NеvеrSm1l".into(),
                class: "Оборотень".into(),
            },
        );
        let mut book = monsters::Book::default();
        book.by_id.insert(
            36448,
            monsters::Monster {
                id: 36448,
                name: "Бес храма Заката".into(),
                group: String::new(),
                level: 12,
                hp: 0,
                phys_attack: String::new(),
                magic_attack: String::new(),
                max_damage: 0,
            },
        );
        (wids, book)
    }

    /// Сущность снимка клиента: вид, номер и имя.
    fn entity(wid: u32, id: u32, name: &str, kind: &str) -> monsters::WidEntity {
        monsters::WidEntity {
            wid,
            id,
            name: name.to_string(),
            kind: kind.to_string(),
            level: 12,
            hp: 0,
            max_hp: 0,
            distance: 0.0,
        }
    }

    #[test]
    fn моб_с_номером_персонажа_не_называется_как_персонаж() {
        let (mut wids, book) = book_with_collision();
        // WID моба совпал с игровым ID персонажа: вид решает, кто это.
        wids.by_wid
            .insert(36448, entity(36448, 36448, "", "моб"));
        assert_eq!(
            target_name(36448, &wids, &book),
            "Бес храма Заката (ID 36448, ур. 12)"
        );
    }

    #[test]
    fn игрок_с_номером_монстра_не_называется_как_монстр() {
        let (mut wids, book) = book_with_collision();
        // Игрок: его номер принадлежит пространству персонажей, и имя
        // берётся из списка персонажей, а не из справочника монстров.
        wids.by_wid
            .insert(36448, entity(36448, 36448, "", "игрок"));
        assert_eq!(
            target_name(36448, &wids, &book),
            "NеvеrSm1l (Оборотень, ID 36448)"
        );
    }

    #[test]
    fn неизвестный_игрок_не_берёт_имя_из_справочника_монстров() {
        let (mut wids, book) = book_with_collision();
        // Игрока нет в списке персонажей: имя из справочника монстров ему
        // не подходит — там может стоять совсем другой монстр.
        wids.by_wid
            .insert(9, entity(9, 36448, "NеvеrSm1l", "игрок"));
        assert_eq!(target_name(9, &wids, &book), "NеvеrSm1l (ID 9)");
    }

    #[test]
    fn без_вида_сущности_ищутся_оба_пространства() {
        let (mut wids, book) = book_with_collision();
        // Вид неизвестен: сначала персонаж, потом монстр — как раньше.
        wids.by_wid.insert(36448, entity(36448, 36448, "", ""));
        assert_eq!(
            target_name(36448, &wids, &book),
            "NеvеrSm1l (Оборотень, ID 36448)"
        );
        let mut wids = wids;
        wids.chars.by_id.clear();
        assert_eq!(
            target_name(36448, &wids, &book),
            "Бес храма Заката (ID 36448, ур. 12)"
        );
    }

    fn hit(time: f64, damage: u64, side: Side, skill: u32) -> Hit {
        Hit {
            offset: 0,
            attacker: Some(1),
            target: 2,
            packet_target: 2,
            skill,
            damage,
            flag: 0,
            extra: 0,
            variant: 0,
            time: Some(time),
            stream: "main".into(),
            direction: side,
            packet_id: None,
            packet_offset: None,
            value_offset: None,
            value_len: None,
        }
    }

    fn analysis_with_times() -> Analysis {
        let mut a = Analysis {
            time_start: Some(0.0),
            time_end: Some(12.0),
            hits: vec![
                hit(0.0, 10, Side::Outgoing, 1),
                hit(4.0, 20, Side::Outgoing, 2),
                hit(6.0, 5, Side::Incoming, 3),
                hit(12.0, 40, Side::Outgoing, 2),
            ],
            ..Default::default()
        };
        rebuild(&mut a);
        a
    }

    #[test]
    fn buckets_split_hits_by_interval() {
        let a = analysis_with_times();
        let b = a.buckets(5.0);
        assert_eq!(b.len(), 3);
        assert_eq!(b[0].outgoing, 30);
        assert_eq!(b[0].outgoing_hits, 2);
        assert_eq!(b[0].incoming, 0);
        assert_eq!(b[1].incoming, 5);
        assert_eq!(b[1].incoming_hits, 1);
        assert_eq!(b[2].outgoing, 40);
        assert_eq!(b[2].top_skill, Some(2));
        assert!((b[2].start - 10.0).abs() < 1e-9);
    }

    #[test]
    fn buckets_keep_empty_intervals() {
        let a = analysis_with_times();
        let b = a.buckets(2.0);
        assert_eq!(b.len(), 7);
        assert!(b.iter().any(|x| x.outgoing == 0 && x.incoming == 0));
    }

    #[test]
    fn dps_uses_battle_duration() {
        let a = analysis_with_times();
        assert_eq!(a.duration(), Some(12.0));
        assert!((a.outgoing_dps() - 70.0 / 12.0).abs() < 1e-9);
        assert!((a.incoming_dps() - 5.0 / 12.0).abs() < 1e-9);
    }

    #[test]
    fn buckets_need_time() {
        let mut a = Analysis::default();
        a.hits.push(hit(1.0, 10, Side::Outgoing, 1));
        assert!(a.buckets(5.0).is_empty());
    }
}
