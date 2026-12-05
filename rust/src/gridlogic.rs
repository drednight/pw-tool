// Логика таблицы без egui: фильтр, сортировка, ширины колонок, геометрия.
//
// Вынесено из `datagrid.rs` отдельно от рисования намеренно: egui в
// обычных тестах нет, а проверить надо именно решения таблицы — что
// показывать, в каком порядке, какой ширины колонки и сколько места
// занимает область. Здесь только данные, поэтому модуль собирается и
// проверяется обычным `cargo test` без графики.
//
// Рисование живёт в `datagrid.rs` и берёт отсюда готовый `Plan`.

use std::cmp::Ordering;

/// Горизонтальное выравнивание содержимого колонки.
///
/// Выбирается пользователем для каждой колонки отдельно и сохраняется
/// вместе с остальными настройками таблицы.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    /// По левому краю.
    Left,
    /// По центру.
    Center,
    /// По правому краю.
    Right,
}

impl Default for Align {
    fn default() -> Self {
        Align::Left
    }
}

impl Align {
    /// Все варианты — для выбора в интерфейсе.
    pub const ALL: [Align; 3] = [Align::Left, Align::Center, Align::Right];

    /// Короткая подпись для интерфейса.
    pub fn title(self) -> &'static str {
        match self {
            Align::Left => "слева",
            Align::Center => "по центру",
            Align::Right => "справа",
        }
    }

    /// Разобрать значение из файла настроек.
    pub fn parse(text: &str) -> Option<Align> {
        match text.trim().to_ascii_lowercase().as_str() {
            "left" | "l" | "лево" | "слева" => Some(Align::Left),
            "center" | "centre" | "c" | "центр" | "по центру" => Some(Align::Center),
            "right" | "r" | "право" | "справа" => Some(Align::Right),
            _ => None,
        }
    }

    /// Значение для файла настроек.
    pub fn code(self) -> &'static str {
        match self {
            Align::Left => "left",
            Align::Center => "center",
            Align::Right => "right",
        }
    }

    /// Выравнивание по умолчанию: числа — справа, текст — слева.
    ///
    /// Так таблица выглядит как раньше, пока пользователь ничего не выбрал.
    pub fn default_for(numeric: bool) -> Align {
        if numeric {
            Align::Right
        } else {
            Align::Left
        }
    }
}

/// Настройки вида таблицы. Сохраняются по имени таблицы, чтобы пользователь
/// один раз подстроил колонки под себя — и они остались после перезапуска.
#[derive(Clone, Debug)]
pub struct GridPrefs {
    /// Порядок колонок: индексы из исходного заголовка.
    pub order: Vec<usize>,
    /// Скрытые колонки (по индексу из исходного заголовка).
    pub hidden: Vec<bool>,
    /// Ширина колонки; 0 — автоматически по содержимому.
    pub widths: Vec<f32>,
    /// Выравнивание содержимого каждой колонки.
    ///
    /// `None` — пользователь не выбирал: колонка использует умолчание
    /// (числа справа, текст слева).
    pub align: Vec<Option<Align>>,
    /// Максимальная высота области таблицы.
    pub height: f32,
    pub row_h: f32,
    pub header_h: f32,
    pub font_size: f32,
    pub zebra: bool,
    pub lines: bool,
    /// Растягивать ли колонки на всю ширину окна.
    ///
    /// Выключено — колонки занимают ровно столько места, сколько нужно их
    /// содержимому: пустая или короткая колонка не отнимает место у соседних.
    pub fill_width: bool,
}

impl Default for GridPrefs {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            hidden: Vec::new(),
            widths: Vec::new(),
            align: Vec::new(),
            height: 420.0,
            row_h: 26.0,
            header_h: 32.0,
            font_size: 13.5,
            zebra: true,
            lines: false,
            fill_width: false,
        }
    }
}

impl GridPrefs {
    /// Привести массивы к числу колонок и отбросить несуществующие индексы.
    pub fn sync(&mut self, n: usize) {
        if self.order.is_empty() {
            self.order = (0..n).collect();
        }
        self.order.retain(|i| *i < n);
        for i in 0..n {
            if !self.order.contains(&i) {
                self.order.push(i);
            }
        }
        self.hidden.resize(n, false);
        self.widths.resize(n, 0.0);
        self.align.resize(n, None);
        self.height = self.height.clamp(160.0, 1200.0);
        self.row_h = self.row_h.clamp(18.0, 48.0);
        self.header_h = self.header_h.clamp(22.0, 52.0);
        self.font_size = self.font_size.clamp(10.0, 20.0);
        // Нельзя спрятать все колонки — таблица станет пустой.
        if self.hidden.iter().all(|h| *h) && n > 0 {
            let first = self.order[0];
            self.hidden[first] = false;
        }
    }

    /// Видимые колонки в порядке показа.
    pub fn visible(&self) -> Vec<usize> {
        self.order
            .iter()
            .copied()
            .filter(|i| !self.hidden.get(*i).copied().unwrap_or(false))
            .collect()
    }

    /// Ширина, заданная пользователем (перетаскиванием границы), если есть.
    pub fn user_width(&self, col: usize) -> Option<f32> {
        self.widths.get(col).copied().filter(|w| *w >= 48.0)
    }

    /// Выравнивание колонки, заданное пользователем.
    ///
    /// `None` — пользователь ничего не выбирал: тогда колонка использует
    /// умолчание (числа справа, текст слева).
    pub fn align(&self, col: usize) -> Option<Align> {
        self.align.get(col).copied().flatten()
    }

    /// Задать выравнивание колонки.
    pub fn set_align(&mut self, col: usize, align: Option<Align>) {
        if col >= self.align.len() {
            self.align.resize(col + 1, None);
        }
        self.align[col] = align;
    }
}

/// Почему таблица пуста.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Empty {
    /// Данных нет вообще.
    NoData,
    /// Данные есть, но фильтр ничего не нашёл.
    NoMatch,
}

/// Готовый план показа таблицы: что и в каком виде выводить.
#[derive(Clone, Debug)]
pub struct Plan {
    /// Индексы строк после фильтра и сортировки.
    pub rows: Vec<usize>,
    /// Видимые колонки (индексы из исходного заголовка).
    pub cols: Vec<usize>,
    /// Высота всего содержимого: шапка + строки + итоговая строка.
    pub content_h: f32,
    /// Высота видимой области: по содержимому, но не больше заданной.
    pub area_h: f32,
    /// Если таблица пуста — почему.
    pub empty: Option<Empty>,
}

/// Определить числовые колонки: те, где все непустые значения — числа.
pub fn detect_numeric(rows: &[Vec<String>], n_cols: usize) -> Vec<bool> {
    let mut numeric = vec![false; n_cols];
    for (i, n) in numeric.iter_mut().enumerate() {
        let mut seen = false;
        let mut ok = true;
        for r in rows {
            let Some(cell) = r.get(i) else {
                ok = false;
                break;
            };
            let t = cell.trim();
            if t.is_empty() {
                continue;
            }
            if t.parse::<f64>().is_err() {
                ok = false;
                break;
            }
            seen = true;
        }
        *n = ok && seen;
    }
    numeric
}

/// Индексы строк, подходящих под фильтр (поиск без учёта регистра).
pub fn filter_rows(rows: &[Vec<String>], needle: &str) -> Vec<usize> {
    let needle = needle.trim().to_lowercase();
    if needle.is_empty() {
        return (0..rows.len()).collect();
    }
    rows.iter()
        .enumerate()
        .filter(|(_, r)| r.iter().any(|c| c.to_lowercase().contains(&needle)))
        .map(|(i, _)| i)
        .collect()
}

/// Отсортировать индексы строк по колонке.
pub fn sort_rows(
    rows: &[Vec<String>],
    mut idx: Vec<usize>,
    col: Option<usize>,
    desc: bool,
    numeric: &[bool],
) -> Vec<usize> {
    let Some(col) = col else {
        return idx;
    };
    let is_num = numeric.get(col).copied().unwrap_or(false);
    idx.sort_by(|a, b| {
        let x = rows[*a].get(col).map(String::as_str).unwrap_or("");
        let y = rows[*b].get(col).map(String::as_str).unwrap_or("");
        let ord = if is_num {
            match (x.trim().parse::<f64>(), y.trim().parse::<f64>()) {
                (Ok(p), Ok(q)) => p.partial_cmp(&q).unwrap_or(Ordering::Equal),
                _ => x.cmp(y),
            }
        } else {
            x.to_lowercase().cmp(&y.to_lowercase())
        };
        if desc {
            ord.reverse()
        } else {
            ord
        }
    });
    idx
}

/// Естественная ширина колонки по заголовку и первым строкам.
///
/// Самая узкая колонка, которую имеет смысл показывать.
///
/// Ниже этого значения текст перестаёт читаться, поэтому нижняя граница остаётся
/// маленьким, но не нулевым: пустая колонка всё равно должна что-то показывать.
pub const MIN_CONTENT_WIDTH: f32 = 36.0;
/// Самая широкая колонка: за ней текст всё равно переносится по словам.
pub const MAX_CONTENT_WIDTH: f32 = 480.0;

/// Естественная ширина колонки по заголовку и первым строкам.
///
/// `measure` — ширина текста в пикселях (зависит от шрифта, поэтому её
/// передают снаружи).
///
/// Ширина считается по содержимому: пустые и короткие ячейки не раздувают
/// колонку, а самая длинная ячейка задаёт её ширину. Заголовок учитывается
/// вместе с местом под значок сортировки.
pub fn natural_widths(
    header: &[String],
    rows: &[Vec<String>],
    cols: &[usize],
    pad: f32,
    measure: &mut dyn FnMut(&str) -> f32,
) -> Vec<f32> {
    let mut w: Vec<f32> = cols
        .iter()
        .map(|&i| {
            let title = header.get(i).map(String::as_str).unwrap_or("");
            measure(title) + pad * 2.0 + 16.0
        })
        .collect();
    let sample = rows.len().min(200);
    for r in rows.iter().take(sample) {
        for (k, &i) in cols.iter().enumerate() {
            let Some(cell) = r.get(i) else { continue };
            let width = measure(cell) + pad * 2.0;
            if width > w[k] {
                w[k] = width;
            }
        }
    }
    for v in w.iter_mut() {
        *v = v.clamp(MIN_CONTENT_WIDTH, MAX_CONTENT_WIDTH);
    }
    w
}

/// Ширина колонки, если её задал пользователь.
pub fn apply_user_widths(widths: &mut [f32], cols: &[usize], prefs: &GridPrefs) {
    for (k, &i) in cols.iter().enumerate() {
        if let Some(own) = prefs.user_width(i) {
            if let Some(w) = widths.get_mut(k) {
                *w = own.clamp(48.0, 900.0);
            }
        }
    }
}

/// Позиция текста внутри ячейки по выбранному выравниванию.
///
/// Возвращает смещение текста от левого края ячейки.
pub fn align_offset(align: Align, cell_w: f32, text_w: f32, pad: f32) -> f32 {
    match align {
        Align::Left => pad,
        Align::Center => ((cell_w - text_w) / 2.0).max(pad),
        Align::Right => (cell_w - text_w - pad).max(pad),
    }
}

/// Разделить лишнее место между «гибкими» колонками.
///
/// Гибкие — те, ширину которых пользователь не задал руками: иначе
/// перетаскивание границы ничего бы не меняло.
pub fn stretch(widths: &mut [f32], cols: &[usize], prefs: &GridPrefs, free: f32) {
    if free <= 0.0 {
        return;
    }
    let flexible: Vec<usize> = cols
        .iter()
        .enumerate()
        .filter(|(_, &i)| prefs.user_width(i).is_none())
        .map(|(k, _)| k)
        .collect();
    if flexible.is_empty() {
        return;
    }
    let add = free / flexible.len() as f32;
    for k in flexible {
        if let Some(w) = widths.get_mut(k) {
            *w += add;
        }
    }
}

/// Геометрия таблицы: сколько места занимает содержимое и какая область
/// показывается.
///
/// Раньше высота области была фиксированной, и таблица из трёх строк
/// занимала столько же места, сколько таблица из тысячи: пустое поле
/// внутри карточки и лишняя полоса прокрутки.
pub fn geometry(
    n_rows: usize,
    row_h: f32,
    head_h: f32,
    has_footer: bool,
    max_h: f32,
) -> (f32, f32) {
    let footer_h = if has_footer { row_h } else { 0.0 };
    let content_h = n_rows as f32 * row_h + head_h + footer_h;
    let area_h = content_h.min(max_h).max(head_h + row_h * 2.0 + footer_h);
    (content_h, area_h)
}

/// Сохранить выделение при обновлении строк.
///
/// Некоторые таблицы перерисовываются каждый кадр: база читается из
/// SQLite заново, и простое обнуление выделения гасило бы «историю
/// объекта» сразу после щелчка по строке.
///
/// Поэтому строка ищется по содержимому: если она на месте — выделение
/// остаётся на ней, если такой строки больше нет — снимается.
///
/// Индексы здесь — исходные, до фильтра и сортировки: так их видит
/// сама таблица, и так же они идут в базу для «истории объекта».
pub fn keep_selection(
    prev: &[Vec<String>],
    selected: Option<usize>,
    next: &[Vec<String>],
) -> Option<usize> {
    let i = selected?;
    let row = prev.get(i)?;
    if next.get(i) == Some(row) {
        return Some(i);
    }
    next.iter().position(|r| r == row)
}

/// Ключ объекта по выделенной строке.
///
/// Индекс выделения — это номер строки в исходной таблице, до фильтра и
/// сортировки: таблица показывает строки в отфильтрованном и отсортированном
/// порядке, но нумерует их по-прежнему. Поэтому ключ объекта ищется по тому
/// же номеру, и «история объекта» открывает именно ту строку, которую
/// видно на экране.
pub fn selected_key<T: Clone>(keys: &[T], selected: Option<usize>) -> Option<T> {
    let i = selected?;
    keys.get(i).cloned()
}

/// Собрать план показа таблицы.
pub fn plan(
    rows: &[Vec<String>],
    prefs: &GridPrefs,
    filter: &str,
    sort_col: Option<usize>,
    sort_desc: bool,
    numeric: &[bool],
    has_footer: bool,
) -> Plan {
    let cols = prefs.visible();
    if rows.is_empty() {
        return Plan {
            rows: Vec::new(),
            cols,
            content_h: 0.0,
            area_h: 0.0,
            empty: Some(Empty::NoData),
        };
    }
    let mut idx = filter_rows(rows, filter);
    idx = sort_rows(rows, idx, sort_col, sort_desc, numeric);
    if idx.is_empty() {
        return Plan {
            rows: idx,
            cols,
            content_h: 0.0,
            area_h: 0.0,
            empty: Some(Empty::NoMatch),
        };
    }
    let (content_h, area_h) = geometry(
        idx.len(),
        prefs.row_h,
        prefs.header_h,
        has_footer,
        prefs.height,
    );
    Plan {
        rows: idx,
        cols,
        content_h,
        area_h,
        empty: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefs_with(n: usize) -> GridPrefs {
        let mut p = GridPrefs::default();
        p.sync(n);
        p
    }

    fn rows() -> Vec<Vec<String>> {
        vec![
            vec!["1".into(), "Альфа".into(), "10".into()],
            vec!["2".into(), "Бета".into(), "9".into()],
            vec!["3".into(), "Альфа".into(), "100".into()],
        ]
    }

    #[test]
    fn numeric_columns_are_detected() {
        let r = rows();
        let n = detect_numeric(&r, 3);
        assert!(n[0], "ID — числа");
        assert!(!n[1], "ники — не числа");
        assert!(n[2], "сумма — числа");
    }

    #[test]
    fn filter_is_case_insensitive_and_searches_all_columns() {
        let r = rows();
        assert_eq!(filter_rows(&r, "альфа"), vec![0, 2]);
        assert_eq!(filter_rows(&r, "бета"), vec![1]);
        assert_eq!(filter_rows(&r, "10"), vec![0, 2]);
        assert_eq!(filter_rows(&r, "").len(), 3);
    }

    #[test]
    fn numeric_sort_is_not_lexicographic() {
        let r = rows();
        let n = detect_numeric(&r, 3);
        let idx = sort_rows(&r, (0..3).collect(), Some(2), false, &n);
        // 9, 10, 100 — а не 10, 100, 9.
        assert_eq!(idx, vec![1, 0, 2]);
        let idx = sort_rows(&r, (0..3).collect(), Some(2), true, &n);
        assert_eq!(idx, vec![2, 0, 1]);
    }

    #[test]
    fn text_sort_is_alphabetical() {
        let r = rows();
        let n = detect_numeric(&r, 3);
        let idx = sort_rows(&r, (0..3).collect(), Some(1), false, &n);
        assert_eq!(idx, vec![0, 2, 1]);
    }

    #[test]
    fn plan_reports_why_table_is_empty() {
        let r = rows();
        let p = prefs_with(3);
        let n = detect_numeric(&r, 3);
        let plan = plan(&r, &p, "нет-такого", None, true, &n, false);
        assert_eq!(plan.empty, Some(Empty::NoMatch));
        assert!(plan.rows.is_empty());
    }

    #[test]
    fn plan_reports_no_data() {
        let p = prefs_with(3);
        let plan = plan(&[], &p, "", None, true, &[], false);
        assert_eq!(plan.empty, Some(Empty::NoData));
    }

    #[test]
    fn geometry_fits_content_and_keeps_footer_inside() {
        // Три строки: область по содержимому, без пустого поля.
        let (content, area) = geometry(3, 26.0, 32.0, false, 420.0);
        assert_eq!(content, 3.0 * 26.0 + 32.0);
        assert_eq!(area, content);
        // С итоговой строкой она тоже внутри содержимого.
        let (content, area) = geometry(3, 26.0, 32.0, true, 420.0);
        assert_eq!(content, 3.0 * 26.0 + 32.0 + 26.0);
        assert_eq!(area, content);
        // Много строк — область ограничена настройкой, содержимое больше.
        let (content, area) = geometry(1000, 26.0, 32.0, false, 420.0);
        assert!(content > area);
        assert_eq!(area, 420.0);
    }

    #[test]
    fn user_width_wins_over_natural_width() {
        let mut p = prefs_with(2);
        p.widths[0] = 200.0;
        let mut w = vec![100.0, 100.0];
        apply_user_widths(&mut w, &[0, 1], &p);
        assert_eq!(w[0], 200.0);
        assert_eq!(w[1], 100.0);
    }

    #[test]
    fn stretch_skips_columns_with_manual_width() {
        let mut p = prefs_with(2);
        p.widths[0] = 200.0;
        let mut w = vec![100.0, 100.0];
        stretch(&mut w, &[0, 1], &p, 100.0);
        // Первая колонка занята пользователем — лишнее место получает вторая.
        assert_eq!(w[0], 100.0);
        assert_eq!(w[1], 200.0);
    }

    #[test]
    fn stretch_shares_free_space_between_flexible_columns() {
        let p = prefs_with(3);
        let mut w = vec![100.0, 100.0, 100.0];
        stretch(&mut w, &[0, 1, 2], &p, 90.0);
        assert_eq!(w, vec![130.0, 130.0, 130.0]);
    }

    #[test]
    fn selection_survives_a_redraw_with_the_same_rows() {
        let prev = vec![vec!["a".to_string()], vec!["b".to_string()]];
        let next = prev.clone();
        assert_eq!(keep_selection(&prev, Some(1), &next), Some(1));
    }

    #[test]
    fn selection_follows_the_row_when_the_order_changes() {
        let prev = vec![vec!["a".to_string()], vec!["b".to_string()]];
        let next = vec![vec!["b".to_string()], vec!["a".to_string()]];
        // Строка «b» осталась в таблице, но переехала: выделение идёт за ней.
        assert_eq!(keep_selection(&prev, Some(1), &next), Some(0));
    }

    #[test]
    fn selection_is_dropped_when_the_row_is_gone() {
        let prev = vec![vec!["a".to_string()], vec!["b".to_string()]];
        let next = vec![vec!["a".to_string()]];
        assert_eq!(keep_selection(&prev, Some(1), &next), None);
    }

    #[test]
    fn selection_is_dropped_when_the_row_content_changed() {
        let prev = vec![vec!["a".to_string()]];
        let next = vec![vec!["a2".to_string()]];
        assert_eq!(keep_selection(&prev, Some(0), &next), None);
    }

    #[test]
    fn drill_down_keeps_the_object_after_filter_and_sort() {
        let rows = vec![
            vec!["Альфа".to_string(), "30".to_string()],
            vec!["Бета".to_string(), "10".to_string()],
            vec!["Гамма".to_string(), "20".to_string()],
        ];
        // Ключи идут в том же порядке, что и строки.
        let keys = vec!["альфа", "бета", "гамма"];
        let prefs = prefs_with(2);
        let numeric = vec![false, true];

        // Без сортировки порядок исходный.
        let p = plan(&rows, &prefs, "", None, false, &numeric, false);
        assert_eq!(p.rows, vec![0, 1, 2]);

        // Сортировка по числу меняет видимый порядок, но номера строк —
        // те же исходные, по ним и ищется ключ.
        let p = plan(&rows, &prefs, "", Some(1), false, &numeric, false);
        assert_eq!(p.rows, vec![1, 2, 0]);
        assert_eq!(selected_key(&keys, Some(p.rows[0])), Some("бета"));
        assert_eq!(selected_key(&keys, Some(p.rows[2])), Some("альфа"));

        // Фильтр оставляет одну строку — ключ тот же.
        let p = plan(&rows, &prefs, "гамма", Some(1), false, &numeric, false);
        assert_eq!(p.rows, vec![2]);
        assert_eq!(selected_key(&keys, Some(p.rows[0])), Some("гамма"));

        // Нет выделения — нет и ключа.
        assert_eq!(selected_key(&keys, None), None);
    }

    #[test]
    fn prefs_never_hide_every_column() {
        let mut p = GridPrefs::default();
        p.sync(3);
        for i in 0..3 {
            p.hidden[i] = true;
        }
        p.sync(3);
        assert_eq!(p.visible().len(), 1);
    }

    #[test]
    fn align_is_stored_per_column_and_parsed_back() {
        let mut p = GridPrefs::default();
        p.sync(3);
        // Пока пользователь ничего не выбирал, выравнивание не задано.
        assert_eq!(p.align(0), None);
        assert_eq!(p.align(9), None);
        p.set_align(0, Some(Align::Center));
        p.set_align(2, Some(Align::Right));
        assert_eq!(p.align(0), Some(Align::Center));
        assert_eq!(p.align(2), Some(Align::Right));
        assert_eq!(p.align(1), None);
        // Разбор строки настроек: `0=center,2=right`.
        assert_eq!(Align::parse("center"), Some(Align::Center));
        assert_eq!(Align::parse("RIGHT"), Some(Align::Right));
        assert_eq!(Align::parse("лево"), Some(Align::Left));
        assert_eq!(Align::parse("чепуха"), None);
        assert_eq!(Align::Center.code(), "center");
    }

    #[test]
    fn default_align_keeps_numbers_on_the_right() {
        assert_eq!(Align::default_for(true), Align::Right);
        assert_eq!(Align::default_for(false), Align::Left);
    }

    #[test]
    fn align_offset_places_text_by_alignment() {
        let w = 100.0;
        let text = 40.0;
        let pad = 6.0;
        assert_eq!(align_offset(Align::Left, w, text, pad), pad);
        assert_eq!(align_offset(Align::Center, w, text, pad), 30.0);
        assert_eq!(align_offset(Align::Right, w, text, pad), 54.0);
        // Текст шире ячейки: текст не должен уезжать за левый край.
        assert_eq!(align_offset(Align::Center, 40.0, 100.0, pad), pad);
        assert_eq!(align_offset(Align::Right, 40.0, 100.0, pad), pad);
    }

    #[test]
    fn natural_width_follows_the_content_not_the_window() {
        let header = vec!["Колонка".to_string(), "Пусто".to_string()];
        let rows = vec![vec!["Короткая".to_string(), String::new()]];
        let cols = vec![0usize, 1];
        let mut measure = |text: &str| -> f32 { text.chars().count() as f32 * 8.0 };
        let w = natural_widths(&header, &rows, &cols, 6.0, &mut measure);
        // Первая колонка — по своему содержимому, вторая — по пустому
        // заголовку: обе уже, чем было бы при растягивании на окно.
        assert!(w[0] > w[1]);
        assert!(w[1] >= MIN_CONTENT_WIDTH);
        // Пустая колонка не должна съедать место: её ширина близка к
        // ширине заголовка, а не к ширине самой длинной ячейки.
        assert!(w[1] < 80.0);
    }
}
