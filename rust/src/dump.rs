// `pwtool dump` — полный разбор БЕЗ потерь.
//
// Назначение: «вся информация, которая сейчас не учитывается», сгруппирована,
// ничего не выбрасывается, чтобы потом разбирать, добавлять таблицы и
// заносить в базу. Сырьё всегда сохраняется; неизвестное помечается, а не
// угадывается.
//
// По итогам разбора КАЖДОЙ папки сессии создаётся `<сессия>\dump\`:
//   s2c.bin, c2s.bin            — копии сырого расшифрованного потока
//   gnet_packets.csv            — все разобранные GNET-пакеты (stream,offset,type,len,known,head_hex,name)
//   gnet_types.csv              — гистограмма типов по потоку
//   markers.csv                 — все вхождения известных маркеров
//   strings_utf16.txt           — все UTF-16LE строки со смещениями
//   strings_ascii.txt           — все ASCII-строки со смещениями
//   NOTES.md                    — что уже известно / что нет / как разбирать дальше
//
// Известные типы — минимальный белый список, НЕ означает, что структура типа
// полностью разобрана; семантика неизвестных типов не угадывается.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::damage;
use crate::gnet;

/// Известные маркеры (байты), которые полезно выделить отдельно.
pub(crate) const MARKERS: &[(&str, &[u8])] = &[
    // Примечание: `01 3c` (hello) и `02 12 10 srand` живут на уровне TCP ДО
    // шифрования и в расшифрованном потоке НЕ присутствуют; здесь — маркеры,
    // реально встречающиеся внутри s2c/c2s.
    ("clan-magic", &[0x7b, 0x60, 0xe1, 0x30]),
    ("session-092c7981", &[0x09, 0x2c, 0x79, 0x81]),
    ("damage-s2c", &damage::DAMAGE_MARKER),
    ("skill-c2s", &damage::SKILL_MARKER),
];

/// Типы GNET, которые ВСТРЕЧАЮТСЯ и о которых есть хоть какая-то информация.
/// Не гарантирует полный разбор полей. Остальные помечаются known=0.
pub(crate) fn known_type(t: u32) -> bool {
    matches!(
        t,
        // login/session
        0 | 1 | 2 | 4 | 82 | 83 | 143 | 0x451 |
        // игровые сессии (наблюдаемые; семантика не обязательно разобрана)
        34 | 67 | 70 | 71 | 72 | 90 | 91 | 96 | 104 | 107 | 128 | 130 | 206 | 217 |
        240 | 244 | 850 | 924 | 926 | 928 | 951 | 4804 | 4814 | 4817 | 5001 | 5399 |
        5898 | 6194 | 8301 | 4200 | 4434 | 5621 | 6108 | 6213 | 30513 |
        // семейство данных сущностей: маркер 7b60e130 + id объекта + ник.
        // Разобрано: 92 (список персонажей, 434 пакета из 434), 4503 (кланы),
        // 4815 (гильдии), остальные — подтипы того же семейства.
        92 | 105 | 108 | 129 | 131 | 207 | 218 | 230 | 5410 | 5622 | 5681 | 5792 |
        5868 | 5881 | 5884 | 5895 | 5896 | 5956 | 6181 | 6214 | 6401 | 4503 | 4815 |
        // чат: разобран полностью (133 — реплики игроков с ником,
        // 4803 — короткие реплики, 80 — системные сообщения)
        80 | 133 | 4803 |
        // время сервера: 16-битный счётчик тиков 256 Гц (см. `tick.rs`)
        3118 |
        // таблицы пар и списки объектов: вёрстка доказана на всех
        // экземплярах в трёх записях (см. `objtab.rs`)
        6311 | 6313 | 6319 | 6320 | 6322 |
        // пакеты с доказанной фиксированной вёрсткой (см. `fixed.rs`)
        103 | 116 | 117 | 214 | 851 | 866 | 867 | 925 | 927 | 952 | 4352 | 4356 |
        4435 | 5664 | 6310 | 6312 | 6314 | 6315 | 6321 | 30500 | 30501 | 30503 |
        30504 | 30514
    )
}

/// Имя типа GNET, если смысл подтверждён разбором.
///
/// Имена даны только там, где содержание пакета разобрано и проверено на
/// настоящих записях (тип 92 — проверен полностью: 434 пакета из 434) или
/// где смысл известен из исходников эмулятора. Остальные типы остаются
/// безымянными: выдумывать смысл нельзя, лучше пусто.
pub(crate) fn type_name(t: u32) -> Option<&'static str> {
    Some(match t {
        0 => "мир: данные сущностей",
        1 => "приветствие сервера",
        2 => "обмен ключами",
        3 => "вход: ident и resp",
        4 => "объявление онлайн",
        5 => "ошибка входа",
        34 => "урон и навыки",
        92 => "персонажи в кадре",
        // подтипы семейства сущностей: тот же маркер 7b60e130, другая вёрстка
        83 | 105 | 108 | 129 | 131 | 207 | 218 | 230 | 5410 | 5622 | 5681 | 5792 | 5868 | 5881
        | 5884 | 5895 | 5896 | 5956 | 6181 | 6214 | 6401 => "сущность: подтип",
        4503 => "кланы",
        4815 => "гильдии",
        80 => "чат: системное сообщение",
        133 => "чат: реплика игрока",
        4803 => "чат: короткая реплика",
        3118 => "время сервера: счётчик тиков",
        6311 => "объекты: список (короткий)",
        6313 => "таблица пар: ответ",
        6319 => "таблица пар: запрос",
        6320 => "объекты: список",
        6322 => "объекты: список с префиксом",
        6310 | 6321 => "маркер группы объектов",
        6312 => "маркер группы и метка",
        6314 => "маркер протокола",
        5664 => "маркер группы и значение",
        866 => "маркер группы и единица",
        851 => "список записей",
        925 => "сцена: набор данных",
        927 => "сцена: вложенные списки",
        // Семейство 30501/30503/30504: запрос клиента и два ответа сервера.
        // Рамки доказаны на всех 103 экземплярах, но смысл полей — нет,
        // поэтому имена описывают только доказанную форму.
        30501 => "ответ: список записей",
        30503 => "запрос: поле, ID и счётчик",
        30504 => "ответ: эхо запроса",
        0x451 => "токен: вход на игровой сервер",
        _ => return None,
    })
}

pub(crate) fn find_all(d: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle.is_empty() || d.len() < needle.len() {
        return out;
    }
    let mut i = 0usize;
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

fn csv(s: &str) -> String {
    if s.contains(';') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub(crate) fn hex_head(d: &[u8], n: usize) -> String {
    d.iter()
        .take(n)
        .map(|x| format!("{:02x}", x))
        .collect::<Vec<_>>()
        .join("")
}

/// UTF-16LE строки длиной >= min_chars (печатные).
fn utf16_strings(buf: &[u8], min_chars: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let n = buf.len();
    while i + 1 < n {
        if buf[i + 1] == 0 && is_print(buf[i]) {
            let start = i;
            let mut s: Vec<u8> = Vec::new();
            while i + 1 < n && buf[i + 1] == 0 && is_print(buf[i]) {
                s.push(buf[i]);
                i += 2;
            }
            if s.len() >= min_chars {
                // Печатаем как UTF-8 (исходные байты UTF-16LE ASCII/latin1).
                out.push((start, String::from_utf8_lossy(&s).into_owned()));
            }
            continue;
        }
        i += 1;
    }
    out
}

fn is_print(b: u8) -> bool {
    (0x20..0x7f).contains(&b) || b >= 0x80
}

/// ASCII-строки длиной >= min_len.
fn ascii_strings(buf: &[u8], min_len: usize) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut cur: Vec<u8> = Vec::new();
    for (i, &b) in buf.iter().enumerate() {
        if (0x20..0x7f).contains(&b) {
            if cur.is_empty() {
                start = i;
            }
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                out.push((start, String::from_utf8_lossy(&cur).into_owned()));
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        out.push((start, String::from_utf8_lossy(&cur).into_owned()));
    }
    out
}

pub fn dump_stream(
    s2c: &[u8],
    c2s: &[u8],
    stream_name: &str,
    out: &mut String,
    packets_csv: &mut String,
    types: &mut BTreeMap<String, BTreeMap<u32, usize>>,
    markers_csv: &mut String,
    ticks_csv: &mut String,
    objects_csv: &mut String,
    attrs_csv: &mut String,
) {
    for (stream, buf) in [("s2c", s2c), ("c2s", c2s)] {
        let scan = gnet::scan(buf);
        // GNET packets
        let mut tmap = types
            .entry(format!("{}|{}", stream_name, stream))
            .or_default()
            .clone();
        for p in &scan.packets {
            *tmap.entry(p.kind).or_insert(0) += 1;
        }
        types.insert(format!("{}|{}", stream_name, stream), tmap);
        for p in &scan.packets {
            let known = if known_type(p.kind) { 1 } else { 0 };
            packets_csv.push_str(&format!(
                "{};{};{};{};{};{};{};{}\n",
                csv(stream_name),
                stream,
                p.offset,
                p.kind,
                p.len,
                known,
                hex_head(&buf[p.body..p.body + p.len], 16),
                csv(type_name(p.kind).unwrap_or(""))
            ));
        }
        // Потерянные участки: где парсер потерял синхронизацию и сколько байт.
        for g in &scan.gaps {
            out.push_str(&format!(
                "потеря синхронизации: {} {} по смещению {} ({} байт)\n",
                csv(stream_name),
                stream,
                g.offset,
                g.len
            ));
        }
        // markers
        for (name, m) in MARKERS {
            for off in find_all(buf, m) {
                markers_csv.push_str(&format!(
                    "{};{};{};{};{}\n",
                    csv(stream_name),
                    stream,
                    name,
                    off,
                    hex_head(&buf[off..], m.len().max(8))
                ));
            }
        }
        // Счётчик тиков времени сервера (тип 3118).
        let ticks = crate::tick::scan(buf);
        if !ticks.is_empty() {
            let raw: Vec<u16> = ticks.iter().map(|t| t.tick).collect();
            let unwrapped = crate::tick::unwrap_all(&raw);
            for (i, t) in ticks.iter().enumerate() {
                ticks_csv.push_str(&format!(
                    "{};{};{};{};{};{};{};{}\n",
                    csv(stream_name),
                    stream,
                    t.offset,
                    t.records,
                    t.tick,
                    unwrapped[i],
                    t.mark,
                    t.middle
                ));
            }
        }
        // Таблицы пар и списки объектов (типы 6319, 6313, 6320, 6322, 6311).
        for p in &scan.packets {
            let body = &buf[p.body..p.body + p.len];
            match p.kind {
                crate::objtab::T_CLIENT_TABLE => {
                    if let Some(pairs) = crate::objtab::parse_client_table(body) {
                        for (i, pr) in pairs.iter().enumerate() {
                            objects_csv.push_str(&format!(
                                "{};{};{};пара;{};{};{};;;;\n",
                                csv(stream_name),
                                stream,
                                p.offset,
                                i,
                                pr.id,
                                pr.value
                            ));
                        }
                    }
                }
                crate::objtab::T_SERVER_TABLE => {
                    if let Some(pairs) = crate::objtab::parse_server_table(body, None) {
                        for (i, pr) in pairs.iter().enumerate() {
                            objects_csv.push_str(&format!(
                                "{};{};{};пара;{};{};{};;;;\n",
                                csv(stream_name),
                                stream,
                                p.offset,
                                i,
                                pr.id,
                                pr.value
                            ));
                        }
                    }
                }
                crate::objtab::T_OBJECT_LIST
                | crate::objtab::T_OBJECT_MARK
                | crate::objtab::T_OBJECT_SCENE => {
                    let entries = if p.kind == crate::objtab::T_OBJECT_SCENE {
                        crate::objtab::parse_object_scene(body)
                    } else {
                        crate::objtab::parse_object_list(body)
                    };
                    if let Some(entries) = entries {
                        for (i, e) in entries.iter().enumerate() {
                            objects_csv.push_str(&format!(
                                "{};{};{};объект;{};{};{};{};{};{}\n",
                                csv(stream_name),
                                stream,
                                p.offset,
                                i,
                                e.id,
                                e.value,
                                e.object_id,
                                e.field12,
                                e.mark
                            ));
                        }
                    }
                }
                851 => {
                    if let Some(crate::fixed::Content::Attributes { items, .. }) =
                        crate::fixed::parse(851, body, None)
                    {
                        for a in items.iter() {
                            attrs_csv.push_str(&format!(
                                "{};{};{};{};{};{}\n",
                                csv(stream_name),
                                stream,
                                p.offset,
                                a.index,
                                a.kind,
                                a.value
                            ));
                        }
                    }
                }
                _ => {}
            }
        }
        let _ = out;
    }
}

pub fn dump(dir: &Path, s2c: &[u8], c2s: &[u8]) -> Result<std::path::PathBuf, String> {
    let out = dir.join("dump");
    fs::create_dir_all(&out).map_err(|e| e.to_string())?;
    fs::write(out.join("s2c.bin"), s2c).map_err(|e| e.to_string())?;
    fs::write(out.join("c2s.bin"), c2s).map_err(|e| e.to_string())?;

    let mut packets_csv = String::from("connection;stream;offset;type;len;known;head_hex;name\n");
    let mut types: BTreeMap<String, BTreeMap<u32, usize>> = BTreeMap::new();
    let mut markers_csv = String::from("connection;stream;marker;offset;head_hex\n");
    let mut ticks_csv =
        String::from("connection;stream;offset;records;tick;tick_unwrapped;mark;middle\n");
    let mut objects_csv =
        String::from("connection;stream;offset;kind;index;id;value;object_id;field12;mark\n");
    let mut attrs_csv = String::from("connection;stream;offset;index;kind;value\n");

    // основная сессия
    let mut sink = String::new();
    dump_stream(
        s2c,
        c2s,
        "main",
        &mut sink,
        &mut packets_csv,
        &mut types,
        &mut markers_csv,
        &mut ticks_csv,
        &mut objects_csv,
        &mut attrs_csv,
    );

    // каждое соединение
    let conns = dir.join("connections");
    if let Ok(rd) = fs::read_dir(&conns) {
        let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        names.sort();
        for cdir in names {
            if !cdir.is_dir() {
                continue;
            }
            let name = cdir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cs2c = fs::read(cdir.join("s2c.bin")).unwrap_or_default();
            let cc2s = fs::read(cdir.join("c2s.bin")).unwrap_or_default();
            dump_stream(
                &cs2c,
                &cc2s,
                &name,
                &mut sink,
                &mut packets_csv,
                &mut types,
                &mut markers_csv,
                &mut ticks_csv,
                &mut objects_csv,
                &mut attrs_csv,
            );
        }
    }

    fs::write(out.join("gnet_packets.csv"), packets_csv).map_err(|e| e.to_string())?;
    fs::write(out.join("markers.csv"), markers_csv).map_err(|e| e.to_string())?;
    fs::write(out.join("ticks.csv"), ticks_csv).map_err(|e| e.to_string())?;
    fs::write(out.join("objects.csv"), objects_csv).map_err(|e| e.to_string())?;
    fs::write(out.join("attrs.csv"), attrs_csv).map_err(|e| e.to_string())?;

    let mut types_csv = String::from("connection;stream;type;count;known;name\n");
    for (key, map) in &types {
        let (conn, stream) = key.split_once('|').unwrap_or((key.as_str(), ""));
        let mut v: Vec<_> = map.iter().collect();
        v.sort_by(|a, b| b.1.cmp(a.1));
        for (t, n) in v {
            types_csv.push_str(&format!(
                "{};{};{};{};{};{}\n",
                csv(conn),
                stream,
                t,
                n,
                if known_type(*t) { 1 } else { 0 },
                csv(type_name(*t).unwrap_or(""))
            ));
        }
    }
    fs::write(out.join("gnet_types.csv"), types_csv).map_err(|e| e.to_string())?;

    // строки
    let mut u16out = String::from("# offset_hex\toffset\tstring\n");
    for (name, buf) in [("s2c", s2c), ("c2s", c2s)] {
        for (off, s) in utf16_strings(buf, 4) {
            u16out.push_str(&format!(
                "{}\t0x{:x}\t{}\t{}\n",
                name,
                off,
                off,
                s.replace('\t', " ")
            ));
        }
    }
    fs::write(out.join("strings_utf16.txt"), u16out).map_err(|e| e.to_string())?;
    let mut asc = String::from("# stream\toffset_hex\toffset\tstring\n");
    for (name, buf) in [("s2c", s2c), ("c2s", c2s)] {
        for (off, s) in ascii_strings(buf, 4) {
            asc.push_str(&format!("{}\t0x{:x}\t{}\t{}\n", name, off, off, s));
        }
    }
    fs::write(out.join("strings_ascii.txt"), asc).map_err(|e| e.to_string())?;

    // бой
    let an = damage::analyze(s2c, c2s);
    let names = crate::skill_names::Book::load_from_base();
    let mut dmg = String::from("skill;name;source;hits;min;max;total;targets\n");
    for s in &an.skills {
        let (name, source) = names.fields(s.skill);
        dmg.push_str(&format!(
            "{};{};{};{};{};{};{};{}\n",
            s.skill,
            name,
            source,
            s.hits,
            s.min,
            s.max,
            s.total,
            s.targets
                .iter()
                .map(|t| format!("0x{:08X}", t))
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    fs::write(out.join("damage.csv"), dmg).map_err(|e| e.to_string())?;

    // Покрытие разбора: сколько байт потока реально разобрано.
    let mut cov = String::from("connection;stream;bytes;covered;percent;packets;gaps;lost_bytes\n");
    let mut notes_cov = String::new();
    let mut add_cov = |label: &str, stream: &str, buf: &[u8]| {
        let s = gnet::scan(buf);
        cov.push_str(&format!(
            "{};{};{};{};{:.2};{};{};{}\n",
            label,
            stream,
            buf.len(),
            s.covered,
            s.coverage(),
            s.packets.len(),
            s.gaps.len(),
            s.lost()
        ));
        notes_cov.push_str(&format!(
            "- `{}` {}: {:.2}% ({} из {} байт, пакетов {}, потерь {} — {} байт)\n",
            stream,
            label,
            s.coverage(),
            s.covered,
            buf.len(),
            s.packets.len(),
            s.gaps.len(),
            s.lost()
        ));
    };
    add_cov("main", "s2c", s2c);
    add_cov("main", "c2s", c2s);
    let conns = dir.join("connections");
    if let Ok(rd) = fs::read_dir(&conns) {
        let mut names: Vec<_> = rd.flatten().map(|e| e.path()).collect();
        names.sort();
        for cdir in names {
            if !cdir.is_dir() {
                continue;
            }
            let name = cdir
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let cs2c = fs::read(cdir.join("s2c.bin")).unwrap_or_default();
            let cc2s = fs::read(cdir.join("c2s.bin")).unwrap_or_default();
            add_cov(&name, "s2c", &cs2c);
            add_cov(&name, "c2s", &cc2s);
        }
    }
    fs::write(out.join("coverage.csv"), cov).map_err(|e| e.to_string())?;

    let notes = NOTES
        .replace("{S2C}", &s2c.len().to_string())
        .replace("{C2S}", &c2s.len().to_string())
        .replace("{COVERAGE}", &notes_cov);
    fs::write(out.join("NOTES.md"), notes).map_err(|e| e.to_string())?;

    Ok(out)
}

const NOTES: &str = r#"# pwtool dump — всё, что есть, без потерь

s2c.bin={S2C} байт, c2s.bin={C2S} байт.

## Покрытие разбора (честно)

Доля байт потока, для которых найден корректный заголовок GNET-пакета.
Если покрытие низкое, разбор неполный: парсер восстановил синхронизацию, но
участки между пакетами не разобраны (см. `coverage.csv`, `gaps`).

{COVERAGE}
## Что УЖЕ извлекается в программе
- **клан / клановый список**: `clan.csv` (id, ник, титул, уровень, класс, должность, доблесть), `source=s2c`, маркер `0x7b60e130`
- **персонажи в кадре**: `entities.csv` (id, ник, тип пакета, время, цель) — записи берутся только из пакетов типов 92 и 108, у которых своя вёрстка
- **гильдии**: `guilds.csv` (сцена, id, название, участников, недельный рейтинг единства, ранг, мастер) — записи берутся только из пакетов типа 4815
- **чат**: `чат_весь.csv` — реплики из пакетов типов 133, 4803 и 80 (вёрстка разобрана полностью, длина строк — `cuint`, текст — UTF-16LE)
- **время сервера**: `ticks.csv` — 16-битный счётчик тиков из пакетов типа 3118 (256 Гц, корреляция со временем записи r = 0.999999885)
- **таблицы пар и списки объектов**: `objects.csv` — по строке на пару (типы 6319, 6313) и на объект (6320, 6322, 6311): id, value, object_id, field12, mark
- **список записей**: `attrs.csv` — записи пакета типа 851: номер, вид, значение
- **бой / урон / скилы**: `damage.csv`, `pwtool damage`, маркеры `22 19 18 8e 00` (s2c), `22 0d 0c cb 7b` (c2s); подписи навыков из `PWtool\skills\skill_names*.csv` с указанием источника и статуса; см. `damage.txt`
- **история гильдии**: `pwtool faction`, `pwtool traffic`
- **свои таблицы**: `tables.ini`

## Что сохранено ДЛЯ ДАЛЬНЕЙШЕГО РАЗБОРА (ничего не выброшено)
- `s2c.bin`, `c2s.bin` — сырой расшифрованный поток; `connections\` — каждое соединение
- `gnet_packets.csv` — все разобранные GNET-пакеты (stream,offset,type,len,known,head_hex,name)
- `gnet_types.csv` — гистограмма типов
- `markers.csv` — все вхождения известных маркеров
- `ticks.csv` — счётчик времени сервера по каждому пакету типа 3118
- `objects.csv` — разобранные таблицы пар и списки объектов (типы 6319, 6313,
  6320, 6322, 6311): по строке на пару или на объект, с полями id, value,
  object_id, field12, mark
- `attrs.csv` — записи списка типа 851 (по строке на запись: номер, вид, значение)
- `strings_utf16.txt`, `strings_ascii.txt` — строки со смещениями

## Что НЕ разобрано (честно)
Программа **не угадывает** семантику неизвестных GNET-типов (`known=0`). Группы,
которые ты перечислил и которые нужно подтверждать отдельными записями и/или
добавлять по структуре, сейчас **не имеют подтверждённого формата** в PWtool:

- **комиссионный магазин / аукцион, ставки/биды**, **бои Арены Авроры**,
  **ГВГ** (убийства/смерти/владение/урон по драконам по кланам), **снаряжение**,
  **руны**, **статы персонажа**, **кто нанёс урон персонажу** (входящий урон),
  **персонажи-источники урона**, **каждый дракон отдельно по кланам**.

Их данные МОГУТ присутствовать в потоке (ничего не отброшено), но поля не
сопоставлены. Чтобы добавить: снимите отдельную запись с нужным окном/действием,
посмотрите `gnet_packets.csv`/`markers.csv`/`strings_*`, найдите маркер/тип,
опишите секцию в `tables.ini` (`magic`, типы, смещения) либо пришлите фрагмент —
добавим группу. Уже поддержана полная расшифровка + сохранение всего.

## Для базы данных
CSV (`;`, UTF-8 BOM, как `clan.csv`), смещения `offset`, стабильные id
(`role_id`, `ID` гильдии, `0x…` объектов, `ident`, `session 092c7981…`).
Пришли найденные `head_hex`/фрагменты `s2c.bin` — разберём и занесём.
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::{Path, PathBuf};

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

    /// Прогнать разбор главной записи и вернуть собранные таблицы.
    ///
    /// Заголовки добавляются здесь же — как это делает `dump`, — чтобы
    /// содержимое совпадало с файлом на диске.
    fn run(s2c: &[u8], c2s: &[u8]) -> (String, String) {
        let mut packets = String::new();
        let mut types: BTreeMap<String, BTreeMap<u32, usize>> = BTreeMap::new();
        let mut markers = String::new();
        let mut ticks = String::new();
        let mut objects =
            String::from("connection;stream;offset;kind;index;id;value;object_id;field12;mark\n");
        let mut attrs = String::from("connection;stream;offset;index;kind;value\n");
        let mut sink = String::new();
        dump_stream(
            s2c,
            c2s,
            "main",
            &mut sink,
            &mut packets,
            &mut types,
            &mut markers,
            &mut ticks,
            &mut objects,
            &mut attrs,
        );
        (objects, attrs)
    }

    /// Настоящая запись: 125 объектов и 150 пар — ровно столько, сколько
    /// даёт независимый подсчёт по сырым байтам.
    #[test]
    fn real_capture_object_table_is_complete() {
        let (Some(s2c), Some(c2s)) = (
            capture("PWtool/Записи/2026-12-03_16-18-06/s2c.bin"),
            capture("PWtool/Записи/2026-12-03_16-18-06/c2s.bin"),
        ) else {
            return;
        };
        let (objects, attrs) = run(&s2c, &c2s);
        let rows: Vec<&str> = objects.lines().skip(1).filter(|l| !l.is_empty()).collect();
        let objs = rows.iter().filter(|l| l.contains(";объект;")).count();
        let pairs = rows.iter().filter(|l| l.contains(";пара;")).count();
        assert_eq!(objs, 125, "объектов в objects.csv: {}", objs);
        assert_eq!(pairs, 150, "пар в objects.csv: {}", pairs);
        // Записи списка 851: 52 на пакет.
        let arows: Vec<&str> = attrs.lines().skip(1).filter(|l| !l.is_empty()).collect();
        assert_eq!(arows.len(), 52, "записей в attrs.csv: {}", arows.len());
    }

    /// Настоящая запись: пары из ответа 6313 — это запрос 6319 наоборот.
    /// Проверяем прямо на собранных таблицах.
    #[test]
    fn real_capture_reply_is_reversed_request() {
        let (Some(s2c), Some(c2s)) = (
            capture("PWtool/Записи/2026-12-03_16-18-06/s2c.bin"),
            capture("PWtool/Записи/2026-12-03_16-18-06/c2s.bin"),
        ) else {
            return;
        };
        let requests: Vec<Vec<crate::objtab::Pair>> = crate::gnet::scan(&c2s)
            .packets
            .iter()
            .filter(|p| p.kind == crate::objtab::T_CLIENT_TABLE)
            .map(|p| {
                crate::objtab::parse_client_table(&c2s[p.body..p.body + p.len])
                    .expect("запрос должен разбираться")
            })
            .collect();
        let replies: Vec<Vec<crate::objtab::Pair>> = crate::gnet::scan(&s2c)
            .packets
            .iter()
            .filter(|p| p.kind == crate::objtab::T_SERVER_TABLE)
            .map(|p| {
                crate::objtab::parse_server_table(&s2c[p.body..p.body + p.len], None)
                    .expect("ответ должен разбираться")
            })
            .collect();
        assert_eq!(requests.len(), replies.len());
        for (req, rep) in requests.iter().zip(replies.iter()) {
            assert!(
                crate::objtab::reply_is_reversed_request(rep, req),
                "хвост ответа должен быть развёрнутым запросом"
            );
        }
        // Во втором обмене сервер добавил 22 строки сверху.
        assert_eq!(replies[1].len() - requests[1].len(), 22);
    }

    /// Настоящая запись: идентификаторы объектов в списках начинаются с 0x6b
    /// (кроме одной записи типа 6311 — у неё он нулевой).
    #[test]
    fn real_capture_object_ids_share_prefix() {
        let Some(s2c) = capture("PWtool/Записи/2026-12-03_16-18-06/s2c.bin") else {
            return;
        };
        let (objects, _) = run(&s2c, &[]);
        let mut with_prefix = 0usize;
        let mut zero = 0usize;
        for line in objects.lines().skip(1) {
            if !line.contains(";объект;") {
                continue;
            }
            let cols: Vec<&str> = line.split(';').collect();
            let oid: u32 = cols[7].parse().expect("object_id");
            if oid >> 24 == 0x6b {
                with_prefix += 1;
            }
            if oid == 0 {
                zero += 1;
            }
        }
        assert_eq!(with_prefix, 124, "с префиксом 6b: {}", with_prefix);
        assert_eq!(zero, 1, "с нулевым идентификатором: {}", zero);
    }
}
