// `pwtool opcodes` — каталог типов GNET-пакетов и привязка событий к пакетам.
//
// Зачем: после восстановления синхронизации разбирается почти весь поток, но
// урон и чат всё ещё ищутся по байтовым маркерам «где-то в потоке». Этот шаг
// показывает, ВНУТРИ КАКОГО ПАКЕТА лежит каждый маркер: тип пакета, смещение
// поля и длину. Дальше можно разбирать структуру поля, а не искать сигнатуру.
//
// Главное наблюдение: маркеры урона и каста сами начинаются с заголовка GNET —
// `22` (тип 34) и собственной длины. Поэтому для них привязка «маркер-заголовок»
// точная, а не приблизительная. Остальные маркеры привязываются к внешнему
// пакету, и это честно помечается.
//
// Ничего не выдумывается: если маркер попал в потерянный участок (gap), это
// так и пишется — тип пустой, привязка «потеряно».

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::{csv, damage, dump, gnet, reports};

#[derive(Clone, Debug, Default)]
struct Stat {
    count: usize,
    bytes: usize,
    min: usize,
    max: usize,
    lens: Vec<usize>,
    first_offset: usize,
    sample: Vec<u8>,
}

impl Stat {
    fn median(&self) -> usize {
        if self.lens.is_empty() {
            return 0;
        }
        let mut v = self.lens.clone();
        v.sort_unstable();
        v[v.len() / 2]
    }

    fn avg(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.bytes as f64 / self.count as f64
        }
    }
}

/// Один разобранный поток: соединение, направление и байты.
struct Stream {
    connection: String,
    name: String,
    buf: Vec<u8>,
}

/// Как маркер привязан к пакету.
#[derive(Clone, Debug, Default)]
struct Bind {
    /// `self` — маркер сам является заголовком пакета;
    /// `outer` — маркер лежит внутри внешнего пакета;
    /// `gap` — маркер в потерянном участке.
    how: &'static str,
    kind: Option<u32>,
    packet_offset: Option<usize>,
    body_len: Option<usize>,
    from_start: Option<usize>,
}

impl Bind {
    fn label(&self) -> &'static str {
        match self.how {
            "self" => "маркер-заголовок",
            "outer" => "внутри пакета",
            _ => "потеряно",
        }
    }
}

/// Сводка по одному маркеру для отчёта.
#[derive(Clone, Debug)]
pub struct MarkerSummary {
    pub marker: String,
    pub hits: usize,
    pub self_bound: usize,
    pub outer_bound: usize,
    pub gap_bound: usize,
    pub types: Vec<(u32, usize)>,
    pub field: Option<(usize, usize)>,
}

impl MarkerSummary {
    fn types_text(&self) -> String {
        if self.types.is_empty() {
            "—".into()
        } else {
            self.types
                .iter()
                .take(6)
                .map(|(k, n)| format!("{} ({})", k, n))
                .collect::<Vec<_>>()
                .join(", ")
        }
    }

    fn field_text(&self) -> String {
        match self.field {
            Some((a, b)) if a == b => format!("поле +{}", a),
            Some((a, b)) => format!("поле {}..{}", a, b),
            None => "поле —".into(),
        }
    }

    fn line(&self) -> String {
        format!(
            "{}: {} вхождений; типы: {}; заголовок {}/{}, внутри {}, потеряно {}; {}",
            self.marker,
            self.hits,
            self.types_text(),
            self.self_bound,
            self.hits,
            self.outer_bound,
            self.gap_bound,
            self.field_text()
        )
    }
}

pub struct Report {
    pub streams: usize,
    pub packets: usize,
    pub bytes: usize,
    pub covered: usize,
    pub gaps: usize,
    pub lost: usize,
    pub types: usize,
    pub unknown: usize,
    /// Маркеры, которые сами являются заголовками пакетов.
    pub self_bound: usize,
    /// Маркеры, найденные внутри внешнего пакета.
    pub outer_bound: usize,
    /// Маркеры в потерянных участках.
    pub gap_bound: usize,
    /// Пакеты с пустым телом или контейнеры `type 0` короче 8 байт: возможные
    /// ложные заголовки внутри таблиц/данных. Показываем отдельно, чтобы
    /// покрытие не выглядело лучше, чем есть.
    pub suspicious: usize,
    pub suspicious_bytes: usize,
    /// Контейнеры `type 0` и их байты.
    pub containers: usize,
    pub container_bytes: usize,
    /// Контейнеры, тело которых не похоже на поток пакетов (таблицы/данные).
    pub opaque_containers: usize,
    pub opaque_bytes: usize,
    /// (header, rows) для `opcodes.csv`.
    pub table: (Vec<String>, Vec<Vec<String>>),
    /// (header, rows) для `events.csv`: каждый маркер с типом пакета.
    pub events: (Vec<String>, Vec<Vec<String>>),
    pub markers: Vec<MarkerSummary>,
    pub markdown: String,
    /// Топ типов по числу пакетов (для консоли).
    pub top: Vec<(String, String, u32, usize)>,
}

impl Report {
    pub fn coverage(&self) -> f64 {
        if self.bytes == 0 {
            0.0
        } else {
            self.covered as f64 * 100.0 / self.bytes as f64
        }
    }

    pub fn summary_lines(&self) -> Vec<String> {
        let mut out = vec![
            format!(
                "потоков: {}, пакетов: {}, байт: {}, покрытие: {:.2}%",
                self.streams,
                self.packets,
                self.bytes,
                self.coverage()
            ),
            format!(
                "типов: {} (неизвестных {}), потерь: {} — {} байт",
                self.types, self.unknown, self.gaps, self.lost
            ),
            format!(
                "подозрительных пакетов (пустых/type 0 < 8 байт): {} — {} байт; \
                 контейнеров type 0: {} ({} байт), непрозрачных: {} ({} байт)",
                self.suspicious,
                self.suspicious_bytes,
                self.containers,
                self.container_bytes,
                self.opaque_containers,
                self.opaque_bytes
            ),
            format!(
                "маркеры: заголовок {}, внутри пакета {}, потеряно {}",
                self.self_bound, self.outer_bound, self.gap_bound
            ),
        ];
        for m in &self.markers {
            out.push(m.line());
        }
        out
    }
}

fn u32_at(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Пакет, внутри которого лежит байт `off`: сам пакет, смещение от начала
/// пакета и смещение от начала тела (может быть отрицательным для заголовка).
fn locate(scan: &gnet::Scan, off: usize) -> Option<(&gnet::Packet, usize, i64)> {
    let idx = scan.packets.partition_point(|p| p.offset <= off);
    if idx == 0 {
        return None;
    }
    let p = &scan.packets[idx - 1];
    if off < p.body + p.len {
        Some((p, off - p.offset, off as i64 - p.body as i64))
    } else {
        None
    }
}

/// Маркеры, которые, как подтверждено, сами начинаются с заголовка пакета.
fn self_framed(marker: &str) -> Option<(u32, usize)> {
    match marker {
        "damage-s2c" => Some((34, 25)),
        "skill-c2s" => Some((34, 13)),
        _ => None,
    }
}

/// Привязать маркер к пакету: сначала проверяем, не является ли он сам
/// заголовком, затем ищем внешний пакет, иначе — потерянный участок.
fn bind_marker(buf: &[u8], scan: &gnet::Scan, marker: &str, off: usize) -> Bind {
    let outer = locate(scan, off);
    // Маркер-заголовок принимаем только там, где он может быть отдельным
    // пакетом: на границе верхнего уровня или внутри контейнера type 0.
    // Иначе такие же байты внутри тела обычного пакета — просто совпадение.
    let allow_self = match outer {
        Some((p, _, _)) => p.offset == off || p.kind == 0,
        None => true,
    };
    if allow_self {
        if let Some((want_kind, want_len)) = self_framed(marker) {
            if let Some(p) = gnet::packet_at(buf, off) {
                if p.kind == want_kind && p.len == want_len {
                    return Bind {
                        how: "self",
                        kind: Some(p.kind),
                        packet_offset: Some(p.offset),
                        body_len: Some(p.len),
                        from_start: Some(0),
                    };
                }
            }
        }
    }
    if let Some((p, from_start, _from_body)) = outer {
        return Bind {
            how: "outer",
            kind: Some(p.kind),
            packet_offset: Some(p.offset),
            body_len: Some(p.len),
            from_start: Some(from_start),
        };
    }
    Bind {
        how: "gap",
        ..Default::default()
    }
}

fn read_streams(dir: &Path) -> Result<Vec<Stream>, String> {
    let (s2c, c2s) = damage::find_streams(dir)
        .ok_or_else(|| format!("в папке {} нет s2c.bin", dir.display()))?;
    let mut out = vec![
        Stream {
            connection: "main".into(),
            name: "s2c".into(),
            buf: s2c,
        },
        Stream {
            connection: "main".into(),
            name: "c2s".into(),
            buf: c2s,
        },
    ];
    let conns = dir.join("connections");
    if let Ok(rd) = fs::read_dir(&conns) {
        let mut dirs: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for cdir in dirs {
            if !cdir.is_dir() {
                continue;
            }
            let connection = cdir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            for (name, file) in [("s2c", "s2c.bin"), ("c2s", "c2s.bin")] {
                if let Ok(buf) = fs::read(cdir.join(file)) {
                    if !buf.is_empty() {
                        out.push(Stream {
                            connection: connection.clone(),
                            name: name.into(),
                            buf,
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}

/// Пакет выглядит подозрительно: пустое тело или контейнер короче 8 байт.
/// Такие пакеты часто появляются, когда парсер принимает таблицу данных за
/// поток заголовков. Мы не выбрасываем их молча, а считаем отдельно.
fn suspicious(p: &gnet::Packet) -> bool {
    p.len == 0 || (p.kind == 0 && p.len < 8)
}

/// Насколько тело контейнера `type 0` похоже на поток пакетов.
fn container_is_opaque(body: &[u8]) -> bool {
    if body.is_empty() {
        return true;
    }
    let sub = gnet::scan(body);
    if sub.packets.is_empty() {
        return true;
    }
    // Таблица данных даёт много пакетов с крошечным телом и регулярными
    // типами. Настоящий поток — это в основном пакеты с телом >= 5 байт.
    let tiny = sub.packets.iter().filter(|p| p.len <= 4).count();
    if tiny * 2 > sub.packets.len() {
        return true;
    }
    let good: usize = sub
        .packets
        .iter()
        .filter(|p| p.len > 4)
        .map(|p| p.body + p.len - p.offset)
        .sum();
    good * 2 < body.len()
}

/// Собрать каталог типов и привязать маркеры к пакетам.
pub fn analyze(dir: &Path) -> Result<Report, String> {
    let streams = read_streams(dir)?;
    let mut stats: BTreeMap<(String, String, u32), Stat> = BTreeMap::new();
    let mut kinds: BTreeSet<u32> = BTreeSet::new();
    let mut packets = 0usize;
    let mut bytes = 0usize;
    let mut covered = 0usize;
    let mut gaps = 0usize;
    let mut lost = 0usize;

    let mut suspicious_count = 0usize;
    let mut suspicious_bytes = 0usize;
    let mut containers = 0usize;
    let mut container_bytes = 0usize;
    let mut opaque_containers = 0usize;
    let mut opaque_bytes = 0usize;

    // marker -> (тип пакета -> сколько раз)
    let mut marker_types: BTreeMap<String, BTreeMap<u32, usize>> = BTreeMap::new();
    let mut marker_hits: BTreeMap<String, usize> = BTreeMap::new();
    let mut marker_field: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    // marker -> [заголовок, внутри, потеряно]
    let mut marker_how: BTreeMap<String, [usize; 3]> = BTreeMap::new();
    let mut event_rows: Vec<Vec<String>> = Vec::new();

    for s in &streams {
        let scan = gnet::scan(&s.buf);
        packets += scan.packets.len();
        bytes += s.buf.len();
        covered += scan.covered;
        gaps += scan.gaps.len();
        lost += scan.lost();
        for p in &scan.packets {
            kinds.insert(p.kind);
            let st = stats
                .entry((s.connection.clone(), s.name.clone(), p.kind))
                .or_insert_with(|| Stat {
                    min: usize::MAX,
                    first_offset: p.offset,
                    ..Default::default()
                });
            st.count += 1;
            st.bytes += p.len;
            st.min = st.min.min(p.len);
            st.max = st.max.max(p.len);
            st.lens.push(p.len);
            if st.sample.is_empty() {
                st.sample = s.buf[p.body..(p.body + p.len).min(p.body + 24)].to_vec();
            }
            if suspicious(p) {
                suspicious_count += 1;
                suspicious_bytes += p.body + p.len - p.offset;
            }
            if p.kind == 0 {
                containers += 1;
                container_bytes += p.len;
                if container_is_opaque(&s.buf[p.body..p.body + p.len]) {
                    opaque_containers += 1;
                    opaque_bytes += p.len;
                }
            }
        }

        for &(marker, needle) in dump::MARKERS {
            for off in dump::find_all(&s.buf, needle) {
                *marker_hits.entry(marker.to_string()).or_insert(0) += 1;
                let bind = bind_marker(&s.buf, &scan, marker, off);
                let slot = match bind.how {
                    "self" => 0,
                    "outer" => 1,
                    _ => 2,
                };
                marker_how.entry(marker.to_string()).or_insert([0; 3])[slot] += 1;

                if let (Some(kind), Some(field)) = (bind.kind, bind.from_start) {
                    *marker_types
                        .entry(marker.to_string())
                        .or_default()
                        .entry(kind)
                        .or_insert(0) += 1;
                    let e = marker_field
                        .entry(marker.to_string())
                        .or_insert((field, field));
                    e.0 = e.0.min(field);
                    e.1 = e.1.max(field);
                }

                // Для известных маркеров сразу достаём поля события.
                let (target, skill, dmg) = match marker {
                    "damage-s2c" => (
                        u32_at(&s.buf, off + 5).map(|v| v.to_string()),
                        u32_at(&s.buf, off + 9).map(|v| v.to_string()),
                        u32_at(&s.buf, off + 13).map(|v| v.to_string()),
                    ),
                    "skill-c2s" => (
                        u32_at(&s.buf, off + 11).map(|v| v.to_string()),
                        u32_at(&s.buf, off + 5).map(|v| v.to_string()),
                        None,
                    ),
                    _ => (None, None, None),
                };
                let head = dump::hex_head(&s.buf[off..(off + 24).min(s.buf.len())], 24);
                event_rows.push(vec![
                    s.connection.clone(),
                    s.name.clone(),
                    marker.to_string(),
                    off.to_string(),
                    bind.label().to_string(),
                    bind.kind.map(|k| k.to_string()).unwrap_or_default(),
                    bind.packet_offset
                        .map(|o| o.to_string())
                        .unwrap_or_default(),
                    bind.body_len.map(|l| l.to_string()).unwrap_or_default(),
                    bind.from_start.map(|f| f.to_string()).unwrap_or_default(),
                    target.unwrap_or_default(),
                    skill.unwrap_or_default(),
                    dmg.unwrap_or_default(),
                    head,
                ]);
            }
        }
    }

    // Таблица типов: сортировка по числу пакетов.
    let mut ordered: Vec<((String, String, u32), Stat)> = stats.into_iter().collect();
    ordered.sort_by(|a, b| b.1.count.cmp(&a.1.count));
    let header: Vec<String> = [
        "соединение",
        "поток",
        "тип",
        "известен",
        "пакетов",
        "байт",
        "мин",
        "медиана",
        "макс",
        "среднее",
        "первое_смещение",
        "head_hex",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut rows = Vec::new();
    let mut top = Vec::new();
    for ((conn, stream, kind), st) in &ordered {
        let known = if dump::known_type(*kind) { 1 } else { 0 };
        rows.push(vec![
            conn.clone(),
            stream.clone(),
            kind.to_string(),
            known.to_string(),
            st.count.to_string(),
            st.bytes.to_string(),
            st.min.to_string(),
            st.median().to_string(),
            st.max.to_string(),
            format!("{:.1}", st.avg()),
            st.first_offset.to_string(),
            dump::hex_head(&st.sample, 24),
        ]);
        if top.len() < 12 {
            top.push((conn.clone(), stream.clone(), *kind, st.count));
        }
    }

    // Сводка по маркерам.
    let mut markers = Vec::new();
    for (marker, hits) in &marker_hits {
        let mut types: Vec<(u32, usize)> = marker_types
            .get(marker)
            .map(|m| m.iter().map(|(k, n)| (*k, *n)).collect())
            .unwrap_or_default();
        types.sort_by(|a, b| b.1.cmp(&a.1));
        let how = marker_how.get(marker).copied().unwrap_or([0; 3]);
        markers.push(MarkerSummary {
            marker: marker.clone(),
            hits: *hits,
            self_bound: how[0],
            outer_bound: how[1],
            gap_bound: how[2],
            types,
            field: marker_field.get(marker).copied(),
        });
    }

    let unknown = kinds.iter().filter(|k| !dump::known_type(**k)).count();
    let self_bound = markers.iter().map(|m| m.self_bound).sum();
    let outer_bound = markers.iter().map(|m| m.outer_bound).sum();
    let gap_bound = markers.iter().map(|m| m.gap_bound).sum();
    let mut rep = Report {
        streams: streams.len(),
        packets,
        bytes,
        covered,
        gaps,
        lost,
        types: kinds.len(),
        unknown,
        self_bound,
        outer_bound,
        gap_bound,
        suspicious: suspicious_count,
        suspicious_bytes,
        containers,
        container_bytes,
        opaque_containers,
        opaque_bytes,
        table: (header, rows),
        events: (events_header(), event_rows),
        markers,
        markdown: String::new(),
        top,
    };
    rep.markdown = build_markdown(dir, &rep);
    Ok(rep)
}

fn events_header() -> Vec<String> {
    [
        "соединение",
        "поток",
        "маркер",
        "смещение",
        "привязка",
        "тип_пакета",
        "смещение_пакета",
        "длина_тела",
        "поле_от_начала",
        "цель",
        "навык",
        "урон",
        "head_hex",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

fn build_markdown(dir: &Path, rep: &Report) -> String {
    let mut md = String::new();
    md.push_str("## Покрытие и объём\n\n");
    md.push_str(&format!(
        "- источник: `{}`\n- потоков: {}\n- пакетов: {}\n- байт: {}\n- покрытие: **{:.2}%**\n- потерь: {} участков, {} байт\n- типов: {} (неизвестных {})\n- подозрительных пакетов (пустых/type 0 < 8 байт): {} — {} байт\n- контейнеров `type 0`: {} ({} байт), из них непрозрачных: {} ({} байт)\n\n",
        dir.display(),
        rep.streams,
        rep.packets,
        rep.bytes,
        rep.coverage(),
        rep.gaps,
        rep.lost,
        rep.types,
        rep.unknown,
        rep.suspicious,
        rep.suspicious_bytes,
        rep.containers,
        rep.container_bytes,
        rep.opaque_containers,
        rep.opaque_bytes
    ));

    md.push_str("## Топ типов пакетов\n\n");
    md.push_str("| соединение | поток | тип | пакетов |\n|---|---|---:|---:|\n");
    for (conn, stream, kind, count) in &rep.top {
        md.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            conn, stream, kind, count
        ));
    }
    md.push('\n');

    md.push_str("## Маркеры → пакеты\n\n");
    if rep.markers.is_empty() {
        md.push_str("Маркеров в потоке не найдено.\n\n");
    } else {
        md.push_str("| маркер | вхождений | заголовок | внутри | потеряно | типы пакетов | поле |\n|---|---:|---:|---:|---:|---|---|\n");
        for m in &rep.markers {
            md.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} |\n",
                m.marker,
                m.hits,
                m.self_bound,
                m.outer_bound,
                m.gap_bound,
                m.types_text(),
                m.field_text()
            ));
        }
        md.push('\n');
    }

    md.push_str("## Главная находка\n\n");
    md.push_str(
        "Маркеры урона и каста — это не просто сигнатуры, а **заголовки пакетов GNET**:\n\n\
         - `damage-s2c` (`22 19 18 8e 00`): тип **34**, длина тела **25**;\n\
           поля от начала пакета: цель `+5`, навык `+9`, урон `+13`, флаг `+21`,\n\
           доп. признак `+25`, вариант `+26`;\n\
         - `skill-c2s` (`22 0d 0c cb 7b`): тип **34**, длина тела **13**;\n\
           поля: навык `+5`, цель `+11`.\n\n\
         Поэтому привязка «маркер-заголовок» точная: маркер начинается с типа 34\n\
         и содержит собственную длину. Это позволяет разбирать событие по полям\n\
         пакета, а не по случайному совпадению байтов в потоке.\n\n",
    );
    md.push_str("## Что это даёт\n\n");
    md.push_str(
        "Каждый маркер урона и навыка теперь привязан к конкретному пакету. \
         Это позволяет разбирать поля пакета вместо поиска сигнатуры по всему \
         потоку и отделять настоящие события от случайных совпадений байтов.\n\n",
    );
    md.push_str("## Ограничения\n\n");
    md.push_str(
        "- `type 0` — контейнер; его тело может быть как потоком пакетов, так и \
         таблицей данных (например, пары «количество, ID»). Такие участки \
         помечены как непрозрачные и не считаются разобранными подпакетами;\n\
         - подозрительные пакеты (пустые или type 0 < 8 байт) — возможные ложные \
         заголовки внутри данных; они видны отдельно, чтобы покрытие не \
         выглядело лучше, чем есть;\n\
         - для маркеров без собственного заголовка (`clan-magic`, `session`) \
         привязка к внешнему пакету приблизительная;\n\
         - статистика по соединениям может дублировать `main` и \
         `connections\\01_...`;\n\
         - неизвестные типы не угадываются.\n",
    );
    md
}

pub struct Outcome {
    pub dump_dir: PathBuf,
    pub report_csv: PathBuf,
    pub report_md: PathBuf,
    pub summary: Vec<String>,
    pub top: Vec<(String, String, u32, usize)>,
}

/// Проанализировать сессию, записать `dump\opcodes.*`, `dump\events.csv`
/// и добавить отчёты в общий список разборов.
pub fn run(dir: &Path) -> Result<Outcome, String> {
    let rep = analyze(dir)?;
    let dump_dir = dir.join("dump");
    fs::create_dir_all(&dump_dir).map_err(|e| e.to_string())?;
    csv::write(&dump_dir.join("opcodes.csv"), &rep.table.0, &rep.table.1)?;
    csv::write(&dump_dir.join("events.csv"), &rep.events.0, &rep.events.1)?;
    fs::write(dump_dir.join("opcodes.md"), &rep.markdown).map_err(|e| e.to_string())?;

    let report_csv = reports::save_table("типы_пакетов", &rep.table.0, &rep.table.1)?;
    let report_md = reports::save_text("типы_пакетов", &rep.markdown)?;
    Ok(Outcome {
        dump_dir,
        report_csv,
        report_md,
        summary: rep.summary_lines(),
        top: rep.top,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cu(v: u32) -> Vec<u8> {
        if v < 0x80 {
            vec![v as u8]
        } else if v < 0x4000 {
            vec![0x80 | (v >> 8) as u8, v as u8]
        } else {
            vec![
                0xC0 | (v >> 24) as u8,
                (v >> 16) as u8,
                (v >> 8) as u8,
                v as u8,
            ]
        }
    }

    fn packet(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut v = cu(kind);
        v.extend(cu(body.len() as u32));
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn locate_finds_enclosing_packet_and_field() {
        let mut buf = packet(100, &[1, 2, 3, 4, 5]);
        buf.extend(packet(200, &[9; 10]));
        let scan = gnet::scan(&buf);
        // Байт 2 лежит в теле первого пакета.
        let (p, from_start, from_body) = locate(&scan, 2).unwrap();
        assert_eq!(p.kind, 100);
        assert_eq!(from_start, 2);
        assert_eq!(from_body, 0);
        // Начало второго пакета.
        let (p, from_start, from_body) = locate(&scan, scan.packets[1].offset).unwrap();
        assert_eq!(p.kind, 200);
        assert_eq!(from_start, 0);
        assert!(from_body < 0);
    }

    #[test]
    fn locate_returns_none_for_gap() {
        let mut buf = packet(100, &[1, 2, 3]);
        let gap_start = buf.len();
        buf.extend([0xFF; 7]);
        buf.extend(packet(200, &[7; 4]));
        buf.extend(packet(201, &[8; 4]));
        let scan = gnet::scan(&buf);
        assert!(scan.gaps.iter().any(|g| g.offset == gap_start));
        assert!(locate(&scan, gap_start).is_none());
    }

    #[test]
    fn damage_marker_is_self_framed_packet() {
        // Тело пакета типа 34 длиной 25; маркер начинается с заголовка.
        let mut body = vec![0u8; 25];
        body[0..3].copy_from_slice(&[0x18, 0x8e, 0x00]);
        body[3..7].copy_from_slice(&1234u32.to_le_bytes());
        body[7..11].copy_from_slice(&7936u32.to_le_bytes());
        body[11..15].copy_from_slice(&500u32.to_le_bytes());
        let buf = packet(34, &body);
        let scan = gnet::scan(&buf);
        let off = dump::find_all(&buf, &damage::DAMAGE_MARKER)[0];
        assert_eq!(off, 0);
        let bind = bind_marker(&buf, &scan, "damage-s2c", off);
        assert_eq!(bind.how, "self");
        assert_eq!(bind.kind, Some(34));
        assert_eq!(bind.body_len, Some(25));
        assert_eq!(bind.from_start, Some(0));
        assert_eq!(u32_at(&buf, off + 5), Some(1234));
        assert_eq!(u32_at(&buf, off + 9), Some(7936));
        assert_eq!(u32_at(&buf, off + 13), Some(500));
    }

    #[test]
    fn marker_inside_outer_packet_is_outer_bound() {
        let mut body = vec![0u8; 32];
        body[4..9].copy_from_slice(&damage::DAMAGE_MARKER);
        let buf = packet(77, &body);
        let scan = gnet::scan(&buf);
        let off = dump::find_all(&buf, &damage::DAMAGE_MARKER)[0];
        // Маркер не является заголовком типа 34/25, поэтому привязывается
        // к внешнему пакету.
        let bind = bind_marker(&buf, &scan, "damage-s2c", off);
        assert_eq!(bind.how, "outer");
        assert_eq!(bind.kind, Some(77));
        assert!(bind.from_start.unwrap() > 0);
    }

    #[test]
    fn suspicious_flags_empty_packets() {
        let buf = packet(0, &[]);
        let scan = gnet::scan(&buf);
        assert!(suspicious(&scan.packets[0]));
        let buf = packet(34, &[1, 2, 3]);
        let scan = gnet::scan(&buf);
        assert!(!suspicious(&scan.packets[0]));
    }

    #[test]
    fn opaque_container_detects_table_data() {
        // Таблица «количество, ID»: парсер видит поток пустых пакетов,
        // но хороших байт почти нет.
        let mut body = Vec::new();
        for i in 0..64u32 {
            body.extend_from_slice(&1u32.to_le_bytes());
            body.extend_from_slice(&(0x400 + i).to_le_bytes());
        }
        assert!(container_is_opaque(&body));
        // Настоящий поток пакетов не должен считаться непрозрачным.
        let mut good = Vec::new();
        for i in 0..16u32 {
            good.extend(packet(34, &[i as u8; 8]));
        }
        assert!(!container_is_opaque(&good));
    }
}
