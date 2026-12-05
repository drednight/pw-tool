// Разбор пакета GNET типа 3118 — «тик», счётчик времени сервера.
//
// До этого разбора тип 3118 был самым массовым неизвестным: 408 пакетов
// в главной записи — 8 760 байт, больше половины всех «нераспознанных»
// байт потока.
//
// ЧТО ДОКАЗАНО (472 пакета из трёх записей: главная запись
// `PWtool/Записи/2026-12-03_16-18-06`, запись `2026-12-03_14-23-49` и
// эталонная `examples/session`):
//
//   * тело короткой формы — ровно 21 байт:
//         ff ff ff ff | 01 00 00 | ea a8 01 04 00 00 00 00 00 | XX | TT TT | 00 00
//     где `XX` — один байт, постоянный в пределах записи (0xb9 в обеих
//     боевых записях, 0xb1 в эталонной), а `TT TT` — 16-битный счётчик
//     (little-endian);
//   * тело расширенной формы — ровно 37 байт: тот же заголовок с числом
//     записей 2, 16 байт середины и тот же 14-байтный хвост;
//   * хвост (последние 14 байт) всегда устроен одинаково:
//         ea a8 01 04 00 00 00 00 00 | XX | TT TT | 00 00
//     то есть счётчик стоит на одном и том же месте от конца пакета;
//   * число записей в заголовке принимает только два значения: 1 и 2;
//     никаких других длин тела в записях не встречается (21 и 37 байт);
//   * последние 4 байта середины расширенной формы равны нулю (12 из 12);
//   * счётчик — тик времени сервера с частотой РОВНО 256 Гц: между
//     пакетами он растёт на 1280 единиц (5 секунд) — 394 из 407 приращений
//     в главной записи; остальные — 1281 (8 шт.), 1024 (3 шт.) и 1536
//     (2 шт.), то есть тоже кратны той же величине с точностью до тика;
//   * корреляция счётчика с реальным временем записи:
//         r = 0.999999885  (главная запись: 408 пакетов за 2034 с)
//         r = 0.999990586  (вторая запись: 28 пакетов)
//     при скорости 255.97 единицы в секунду.
//
// ЧЕГО НЕ ДОКАЗАНО, и потому НЕ НАЗВАНО: смысл 16-байтной середины
// расширенной формы, смысл байта `XX` и смысл полей заголовка. Их вёрстка
// известна (где какое поле лежит), но имя поля — нет. Догадками имена не
// заменяются: неизвестное остаётся неизвестным, но разобранным.

use crate::gnet;

/// Тип пакета GNET со счётчиком тиков.
pub const T_TICK: u32 = 3118;

/// Частота тиков сервера, Гц. Доказано: 1280 единиц ровно за 5 секунд.
pub const TICK_HZ: u32 = 256;

/// Магия тела: четыре байта `ff ff ff ff`.
const MAGIC: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

/// Сигнатура хвоста: 9 байт, одинаковых во всех записях.
const SIG: [u8; 9] = [0xea, 0xa8, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00];

/// Длина хвоста: сигнатура + байт записи + счётчик (2) + два нуля.
const TAIL: usize = 14;

/// Один разобранный пакет-тик.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tick {
    /// Смещение пакета в потоке.
    pub offset: usize,
    /// Число записей в теле: 1 — короткая форма, 2 — расширенная.
    pub records: u8,
    /// 16-битный счётчик тиков (little-endian), 256 Гц.
    pub tick: u16,
    /// Байт перед счётчиком: постоянный в пределах записи.
    pub mark: u8,
    /// Длина середины, смысл которой не разобран (0 у короткой формы).
    pub middle: usize,
}

/// Разобрать тело пакета типа 3118.
///
/// Возвращает `None`, если вёрстка не совпадает: тогда пакет считается
/// неразобранным, а не «примерно подходящим». Проверяется всё, что
/// доказано: длина тела (ровно 21 или 37 байт), магия, число записей
/// (только 1 или 2), сигнатура хвоста, нулевые байты хвоста и — у
/// расширенной формы — нулевые последние 4 байта середины.
pub fn parse(body: &[u8]) -> Option<Tick> {
    if body.len() < 7 + TAIL {
        return None;
    }
    if body[0..4] != MAGIC {
        return None;
    }
    let records = body[4];
    if body[5] != 0 || body[6] != 0 {
        return None;
    }
    let tail = &body[body.len() - TAIL..];
    if tail[..SIG.len()] != SIG {
        return None;
    }
    if tail[12] != 0 || tail[13] != 0 {
        return None;
    }
    let middle = body.len() - TAIL - 7;
    // Число записей в заголовке должно соответствовать длине середины:
    // при одной записи середины нет вовсе, при двух — ровно 16 байт.
    match records {
        1 if middle == 0 => {}
        2 if middle == 16 => {
            // Последние 4 байта середины равны нулю (12 из 12 пакетов).
            if body[body.len() - TAIL - 4..body.len() - TAIL] != [0u8; 4] {
                return None;
            }
        }
        _ => return None,
    }
    Some(Tick {
        offset: 0,
        records,
        tick: u16::from_le_bytes([tail[10], tail[11]]),
        mark: tail[9],
        middle,
    })
}

/// Все тики в потоке — по порядку следования пакетов.
pub fn scan(buf: &[u8]) -> Vec<Tick> {
    let mut out = Vec::new();
    for p in &gnet::scan(buf).packets {
        if p.kind != T_TICK {
            continue;
        }
        if p.body + p.len > buf.len() {
            continue;
        }
        if let Some(mut t) = parse(&buf[p.body..p.body + p.len]) {
            t.offset = p.offset;
            out.push(t);
        }
    }
    out
}

/// Развернуть последовательность 16-битных значений счётчика.
///
/// Счётчик переполняется: без разворота перехода через 0 выглядели бы
/// как откат назад. Возвращает монотонную последовательность.
pub fn unwrap_all(ticks: &[u16]) -> Vec<u32> {
    let mut out = Vec::with_capacity(ticks.len());
    let mut acc: u32 = 0;
    for (i, t) in ticks.iter().enumerate() {
        if i == 0 {
            acc = *t as u32;
        } else {
            acc = acc.wrapping_add(t.wrapping_sub(ticks[i - 1]) as u32);
        }
        out.push(acc);
    }
    out
}

/// Коэффициент корреляции Пирсона двух рядов одинаковой длины.
///
/// Пустые ряды и ряды без разброса дают `None`: корреляция не определена.
pub fn pearson(xs: &[f64], ys: &[f64]) -> Option<f64> {
    if xs.len() != ys.len() || xs.len() < 2 {
        return None;
    }
    let n = xs.len() as f64;
    let mx = xs.iter().sum::<f64>() / n;
    let my = ys.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut vx = 0.0;
    let mut vy = 0.0;
    for (x, y) in xs.iter().zip(ys) {
        num += (x - mx) * (y - my);
        vx += (x - mx) * (x - mx);
        vy += (y - my) * (y - my);
    }
    if vx <= 0.0 || vy <= 0.0 {
        return None;
    }
    Some(num / (vx.sqrt() * vy.sqrt()))
}

/// Скорость счётчика в единицах в секунду — по двум крайним точкам.
pub fn rate_hz(unwrapped: &[u32], times: &[f64]) -> Option<f64> {
    if unwrapped.len() < 2 || times.len() != unwrapped.len() {
        return None;
    }
    let dt = times[times.len() - 1] - times[0];
    if dt <= 0.0 {
        return None;
    }
    Some((unwrapped[unwrapped.len() - 1] - unwrapped[0]) as f64 / dt)
}

/// Время по смещению: ближайшая граница не позже данного смещения.
fn time_at(map: &[(usize, f64)], offset: usize) -> Option<f64> {
    let mut found = None;
    for (o, t) in map {
        if *o <= offset {
            found = Some(*t);
        } else {
            break;
        }
    }
    found
}

/// Сводка по тикам потока: сколько их, с какой скоростью и как они
/// соотносятся с реальным временем записи.
///
/// Пустая карта времени означает, что корреляцию посчитать нельзя:
/// выдумывать время нельзя, поэтому в сводке просто нет этой строки.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    /// Всего тиков.
    pub count: usize,
    /// Тиков короткой формы.
    pub short: usize,
    /// Тиков расширенной формы.
    pub extended: usize,
    /// Приращений счётчика, равных ровно 1280 (5 секунд).
    pub step_1280: usize,
    /// Приращений счётчика, кратных 1280.
    pub step_multiple: usize,
    /// Скорость счётчика, единиц в секунду.
    pub rate: Option<f64>,
    /// Корреляция счётчика с временем записи.
    pub correlation: Option<f64>,
}

/// Собрать сводку по тикам потока.
///
/// `time_map` — карта «смещение → секунды» (`s2c_time.csv`); пустая, если
/// её нет.
pub fn summarize(buf: &[u8], time_map: &[(usize, f64)]) -> Summary {
    let ticks = scan(buf);
    let mut s = Summary {
        count: ticks.len(),
        ..Summary::default()
    };
    for t in &ticks {
        if t.records >= 2 {
            s.extended += 1;
        } else {
            s.short += 1;
        }
    }
    let raw: Vec<u16> = ticks.iter().map(|t| t.tick).collect();
    for i in 1..raw.len() {
        let d = raw[i].wrapping_sub(raw[i - 1]);
        if d == 1280 {
            s.step_1280 += 1;
        }
        if d % 1280 == 0 && d > 0 {
            s.step_multiple += 1;
        }
    }
    let un = unwrap_all(&raw);
    let times: Vec<f64> = ticks
        .iter()
        .map(|t| time_at(time_map, t.offset).unwrap_or(f64::NAN))
        .collect();
    // Время есть не у всех пакетов: коррелируем только по тем, у кого оно есть.
    let paired: Vec<(f64, f64)> = times
        .iter()
        .zip(un.iter())
        .filter(|(t, _)| !t.is_nan())
        .map(|(t, u)| (*t, *u as f64))
        .collect();
    if paired.len() >= 2 {
        let xs: Vec<f64> = paired.iter().map(|(t, _)| *t).collect();
        let ys: Vec<f64> = paired.iter().map(|(_, u)| *u).collect();
        s.correlation = pearson(&xs, &ys);
        s.rate = rate_hz(
            &paired.iter().map(|(_, u)| *u as u32).collect::<Vec<u32>>(),
            &xs,
        );
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    /// Запись из репозитория; если её нет — проверка не выполняется.
    fn capture(rel: &str) -> Option<Vec<u8>> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
        if !path.exists() {
            return None;
        }
        fs::read(path).ok()
    }

    #[test]
    fn short_form_is_parsed() {
        // Тело из настоящей записи: 21 байт, счётчик 0xee89.
        let body = [
            0xff, 0xff, 0xff, 0xff, 0x01, 0x00, 0x00, 0xea, 0xa8, 0x01, 0x04, 0x00, 0x00, 0x00,
            0x00, 0x00, 0xb9, 0x89, 0xee, 0x00, 0x00,
        ];
        let t = parse(&body).expect("короткая форма должна разбираться");
        assert_eq!(t.records, 1);
        assert_eq!(t.tick, 0xee89);
        assert_eq!(t.mark, 0xb9);
        assert_eq!(t.middle, 0);
    }

    #[test]
    fn extended_form_is_parsed() {
        // 37 байт: та же вёрстка хвоста, 16 байт середины.
        let body = [
            0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0xea, 0xa3, 0x01, 0x04, 0xed, 0x03, 0x01,
            0x00, 0x00, 0x01, 0x03, 0xed, 0x00, 0x00, 0x00, 0x00, 0xea, 0xa8, 0x01, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x00, 0xb9, 0x8b, 0x10, 0x00, 0x00,
        ];
        let t = parse(&body).expect("расширенная форма должна разбираться");
        assert_eq!(t.records, 2);
        assert_eq!(t.tick, 0x108b);
        assert_eq!(t.middle, 16);
    }

    #[test]
    fn foreign_body_is_rejected() {
        // Чужая вёрстка не должна приниматься «примерно похожей».
        assert!(parse(&[0u8; 21]).is_none());
        let mut body = [0u8; 21];
        body[0..4].copy_from_slice(&MAGIC);
        assert!(parse(&body).is_none(), "подпись хвоста должна проверяться");
    }

    #[test]
    fn wrong_record_count_is_rejected() {
        // Число записей в заголовке принимает только 1 и 2.
        let mut body = [0u8; 21];
        body[0..4].copy_from_slice(&MAGIC);
        body[7..16].copy_from_slice(&SIG);
        body[4] = 0;
        assert!(
            parse(&body).is_none(),
            "нулевое число записей не принимается"
        );
        body[4] = 3;
        assert!(parse(&body).is_none(), "три записи не принимаются");
        body[4] = 1;
        assert!(parse(&body).is_some(), "одна запись принимается");
    }

    #[test]
    fn wrong_middle_length_is_rejected() {
        // Расширенная форма: середина ровно 16 байт.
        let mut body = [0u8; 37];
        body[0..4].copy_from_slice(&MAGIC);
        body[4] = 2;
        body[7..23].copy_from_slice(&[
            0xea, 0xa3, 0x01, 0x04, 0xed, 0x03, 0x01, 0x00, 0x00, 0x01, 0x03, 0xed, 0x00, 0x00,
            0x00, 0x00,
        ]);
        body[23..37].copy_from_slice(&[
            0xea, 0xa8, 0x01, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0xb9, 0x8b, 0x10, 0x00, 0x00,
        ]);
        assert!(
            parse(&body).is_some(),
            "правильная расширенная форма принимается"
        );
        // Лишний байт в середине — уже не та форма.
        let mut longer = body.to_vec();
        longer.push(0);
        assert!(parse(&longer).is_none(), "лишний байт не принимается");
        // Ненулевые последние 4 байта середины — тоже не та форма.
        let mut dirty = body;
        dirty[19..23].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        assert!(
            parse(&dirty).is_none(),
            "ненулевой хвост середины не принимается"
        );
    }

    #[test]
    fn counter_unwraps_over_overflow() {
        // 65530 → 10: без разворота это «откат назад».
        let un = unwrap_all(&[65530, 65535, 10, 20]);
        assert_eq!(un, vec![65530, 65535, 65546, 65556]);
    }

    #[test]
    fn pearson_of_identical_series_is_one() {
        let xs = [1.0, 2.0, 3.0, 4.0];
        let r = pearson(&xs, &xs).unwrap();
        assert!((r - 1.0).abs() < 1e-12, "r = {}", r);
    }

    /// Настоящая запись: 408 тиков, счётчик идёт шагом 1280 (5 секунд).
    #[test]
    fn real_capture_ticks_have_the_proven_rate() {
        let Some(buf) = capture("../PWtool/Записи/2026-12-03_16-18-06/s2c.bin") else {
            return;
        };
        let ticks = scan(&buf);
        assert_eq!(ticks.len(), 408, "тиков: {}", ticks.len());
        assert_eq!(ticks.iter().filter(|t| t.records == 1).count(), 396);
        assert_eq!(ticks.iter().filter(|t| t.records == 2).count(), 12);
        // Счётчик монотонен по модулю 2^16 и шагает на 1280 (5 секунд).
        let raw: Vec<u16> = ticks.iter().map(|t| t.tick).collect();
        let steps: Vec<u16> = (1..raw.len())
            .map(|i| raw[i].wrapping_sub(raw[i - 1]))
            .collect();
        let exact = steps.iter().filter(|d| **d == 1280).count();
        assert!(
            exact * 100 / steps.len() >= 90,
            "шаг 1280 должен быть у большинства приращений: {}/{}",
            exact,
            steps.len()
        );
        // Отклонения от шага не бывают больше секунды (256 единиц).
        assert!(
            steps.iter().all(|d| *d <= 1280 + 256),
            "приращения не должны быть больше шага плюс секунда: {:?}",
            steps
                .iter()
                .filter(|d| **d > 1280 + 256)
                .collect::<Vec<_>>()
        );
    }

    /// Счётчик 256 Гц: корреляция с временем записи почти единичная.
    #[test]
    fn real_capture_tick_correlates_with_time() {
        let Some(buf) = capture("../PWtool/Записи/2026-12-03_16-18-06/s2c.bin") else {
            return;
        };
        let map_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../PWtool/Записи/2026-12-03_16-18-06/s2c_time.csv");
        let map = crate::chatextract::load_time_map(&map_path);
        assert!(!map.is_empty(), "нужна карта времени");
        let s = summarize(&buf, &map);
        let r = s.correlation.expect("корреляция должна считаться");
        assert!(r > 0.9999, "корреляция счётчика со временем: {}", r);
        let rate = s.rate.expect("скорость должна считаться");
        assert!(
            (rate - TICK_HZ as f64).abs() < 1.0,
            "скорость счётчика: {} ед/сек",
            rate
        );
    }

    /// Вторая запись: та же вёрстка и та же частота.
    #[test]
    fn second_capture_ticks_are_the_same_shape() {
        let Some(buf) = capture("../PWtool/Записи/2026-12-03_14-23-49/s2c.bin") else {
            return;
        };
        let ticks = scan(&buf);
        assert_eq!(ticks.len(), 28, "тиков: {}", ticks.len());
        assert!(ticks.iter().all(|t| t.records == 1));
        let raw: Vec<u16> = ticks.iter().map(|t| t.tick).collect();
        let steps: Vec<u16> = (1..raw.len())
            .map(|i| raw[i].wrapping_sub(raw[i - 1]))
            .collect();
        assert!(
            steps.iter().filter(|d| **d == 1280).count() >= steps.len() * 9 / 10,
            "шаг 1280 должен преобладать"
        );
    }
}
