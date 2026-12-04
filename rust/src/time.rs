// Время и даты: перевод unix-времени в локальное без внешних библиотек.
// Основа — арифметика Хиннанта (days_from_civil / civil_from_days).

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

/// Текущее время в секундах от 1970 года.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Сколько дней прошло от 1970-01-01 до даты (григорианский календарь).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64; // [0, 11]
    let doy = (153 * mp + 2) / 5 + d as i64 - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe - 719468
}

/// Обратная задача: номер дня -> (год, месяц, день).
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(windows)]
fn local_wall_now() -> (i64, u32, u32, u32, u32, u32) {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    unsafe {
        let mut t: SYSTEMTIME = std::mem::zeroed();
        GetLocalTime(&mut t);
        (
            t.wYear as i64,
            t.wMonth as u32,
            t.wDay as u32,
            t.wHour as u32,
            t.wMinute as u32,
            t.wSecond as u32,
        )
    }
}

/// Смещение локального времени от UTC в секундах (со знаком).
#[cfg(windows)]
fn compute_offset() -> i64 {
    let (y, mo, d, h, mi, s) = local_wall_now();
    let local = days_from_civil(y, mo, d) * 86400 + (h as i64) * 3600 + (mi as i64) * 60 + s as i64;
    local - now_unix()
}

#[cfg(not(windows))]
fn compute_offset() -> i64 {
    0
}

/// Смещение локального времени от UTC в секундах. Считается один раз.
pub fn utc_offset_seconds() -> i64 {
    static OFFSET: OnceLock<i64> = OnceLock::new();
    *OFFSET.get_or_init(compute_offset)
}

/// Разбить unix-время на локальные (год, месяц, день, час, минута, секунда).
pub fn parts(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let t = unix + utc_offset_seconds();
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        ((secs % 3600) / 60) as u32,
        (secs % 60) as u32,
    )
}

/// "27.11.2026 15:59:03"
pub fn format_datetime(unix: i64) -> String {
    let (y, m, d, h, mi, s) = parts(unix);
    format!("{:02}.{:02}.{:04} {:02}:{:02}:{:02}", d, m, y, h, mi, s)
}

/// "2026-11-27 12:59:03 UTC".
pub fn format_datetime_utc(unix: i64) -> String {
    let days = unix.div_euclid(86400);
    let secs = unix.rem_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// "27.11.2026"
pub fn format_date(unix: i64) -> String {
    let (y, m, d, _, _, _) = parts(unix);
    format!("{:02}.{:02}.{:04}", d, m, y)
}

/// "15:59:03"
pub fn format_time(unix: i64) -> String {
    let (_, _, _, h, mi, s) = parts(unix);
    format!("{:02}:{:02}:{:02}", h, mi, s)
}

/// Период "с" по "до": если один день — с временем, иначе только даты.
pub fn period(from: i64, to: i64) -> String {
    let (y1, m1, d1, _, _, _) = parts(from);
    let (y2, m2, d2, _, _, _) = parts(to);
    if (y1, m1, d1) == (y2, m2, d2) {
        format!(
            "{} {} — {}",
            format_date(from),
            format_time(from),
            format_time(to)
        )
    } else {
        format!("{} — {}", format_date(from), format_date(to))
    }
}

/// "2026-11-27 15:59:03" — формат имён снимков в папке saved.
pub fn format_stamp(unix: i64) -> String {
    let (y, m, d, h, mi, s) = parts(unix);
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", y, m, d, h, mi, s)
}

/// Склонение существительного: 1 участник, 2 участника, 5 участников.
pub fn plural(n: usize, one: &str, few: &str, many: &str) -> String {
    let n = n as i64;
    let n10 = n % 10;
    let n100 = n % 100;
    if n10 == 1 && n100 != 11 {
        format!("{} {}", n, one)
    } else if (2..=4).contains(&n10) && !(12..=14).contains(&n100) {
        format!("{} {}", n, few)
    } else {
        format!("{} {}", n, many)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_datetime_handles_epoch_and_negative_seconds() {
        assert_eq!(format_datetime_utc(0), "1970-01-01 00:00:00 UTC");
        assert_eq!(format_datetime_utc(-1), "1969-12-31 23:59:59 UTC");
    }

    #[test]
    fn utc_datetime_formats_calendar_date() {
        assert_eq!(
            format_datetime_utc(1_735_689_600),
            "2025-01-01 00:00:00 UTC"
        );
    }
}
