// Форматирование чисел для интерфейса.

/// Число с разделителями: 1 225 372 892.
pub fn num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    let bytes = s.as_bytes();
    for (i, c) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i) % 3 == 0 {
            out.push('\u{202f}');
        }
        out.push(*c as char);
    }
    out
}

/// Число со знаком: −15 / +15.
pub fn signed(n: i64) -> String {
    if n < 0 {
        format!("−{}", num(n.unsigned_abs()))
    } else {
        format!("+{}", num(n as u64))
    }
}

/// Процент: 12.3%.
pub fn pct(v: f64) -> String {
    if !v.is_finite() {
        return "—".into();
    }
    format!("{:.1}%", v)
}

/// Размер в КБ/МБ.
pub fn bytes(n: u64) -> String {
    const KB: u64 = 1024;
    if n < KB {
        format!("{} Б", n)
    } else if n < KB * KB {
        format!("{:.1} КБ", n as f64 / KB as f64)
    } else {
        format!("{:.1} МБ", n as f64 / (KB * KB) as f64)
    }
}

/// Короткое число без дробной части.
pub fn compact(n: u64) -> String {
    if n >= 1_000_000_000 {
        format!("{:.2} млрд", n as f64 / 1_000_000_000.0)
    } else if n >= 1_000_000 {
        format!("{:.2} млн", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1} тыс", n as f64 / 1_000.0)
    } else {
        num(n)
    }
}
