// Красивая таблица: липкая шапка, чередование строк, выравнивание чисел,
// сортировка по клику, поиск, выделение строки и экспорт в CSV.

use std::sync::Arc;

use eframe::egui::{self, Color32, FontId, Pos2, Rect, Sense, Vec2};

use crate::csv;
use crate::fmt;

pub const PAD: f32 = 12.0;
pub const HEADER_H: f32 = 32.0;
pub const ROW_H: f32 = 26.0;

pub const BG: Color32 = Color32::from_rgb(20, 23, 31);
pub const HEAD_BG: Color32 = Color32::from_rgb(31, 36, 48);
pub const ZEBRA: Color32 = Color32::from_rgb(24, 28, 37);
pub const HOVER: Color32 = Color32::from_rgb(34, 42, 56);
pub const SELECTED: Color32 = Color32::from_rgb(38, 68, 112);
pub const TEXT: Color32 = Color32::from_rgb(226, 231, 240);
pub const TEXT_DIM: Color32 = Color32::from_rgb(150, 160, 178);
pub const LINE: Color32 = Color32::from_rgb(46, 53, 68);
pub const ACCENT: Color32 = Color32::from_rgb(96, 165, 250);

/// Таблица с данными.
pub struct DataGrid {
    pub header: Vec<String>,
    pub rows: Vec<Vec<String>>,
    pub sort_col: Option<usize>,
    pub sort_desc: bool,
    pub filter: String,
    /// Колонки, где все значения — числа (выравниваются вправо).
    pub numeric: Vec<bool>,
    /// Выделенная строка (индекс в rows).
    pub selected: Option<usize>,
    pub height: f32,
    /// Итоговая строка под таблицей.
    pub footer: Option<Vec<String>>,
    pub empty_text: String,
    /// Цвет полоски слева для каждой строки.
    pub accent: Vec<Option<Color32>>,
    /// Разделять тысячи при показе чисел.
    pub thousands: bool,
}

impl DataGrid {
    pub fn new(header: Vec<String>, rows: Vec<Vec<String>>) -> Self {
        let mut g = Self {
            header,
            rows,
            sort_col: None,
            sort_desc: true,
            filter: String::new(),
            numeric: Vec::new(),
            selected: None,
            height: 420.0,
            footer: None,
            empty_text: "Данных нет".into(),
            accent: Vec::new(),
            thousands: true,
        };
        g.detect_numeric();
        g
    }

    /// Заменить содержимое таблицы.
    pub fn set_rows(&mut self, header: Vec<String>, rows: Vec<Vec<String>>) {
        self.header = header;
        self.rows = rows;
        self.selected = None;
        self.accent = Vec::new();
        self.detect_numeric();
    }

    /// Определить числовые колонки.
    pub fn detect_numeric(&mut self) {
        let mut numeric = vec![false; self.header.len()];
        for (i, n) in numeric.iter_mut().enumerate() {
            let mut seen = false;
            let mut ok = true;
            for r in &self.rows {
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
        self.numeric = numeric;
    }

    /// Индексы строк после фильтра и сортировки.
    pub fn view(&self) -> Vec<usize> {
        let needle = self.filter.trim().to_lowercase();
        let mut idx: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                needle.is_empty() || r.iter().any(|c| c.to_lowercase().contains(&needle))
            })
            .map(|(i, _)| i)
            .collect();
        if let Some(col) = self.sort_col {
            let numeric = self.numeric.get(col).copied().unwrap_or(false);
            idx.sort_by(|a, b| {
                let x = self.rows[*a].get(col).map(String::as_str).unwrap_or("");
                let y = self.rows[*b].get(col).map(String::as_str).unwrap_or("");
                let ord = if numeric {
                    match (x.trim().parse::<f64>(), y.trim().parse::<f64>()) {
                        (Ok(p), Ok(q)) => p.partial_cmp(&q).unwrap_or(std::cmp::Ordering::Equal),
                        _ => x.cmp(y),
                    }
                } else {
                    x.to_lowercase().cmp(&y.to_lowercase())
                };
                if self.sort_desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }
        idx
    }

    /// Сортировать по колонке (переключает направление).
    pub fn toggle_sort(&mut self, col: usize) {
        if self.sort_col == Some(col) {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_col = Some(col);
            self.sort_desc = true;
        }
    }

    /// CSV с текущим содержимым (в порядке отображения).
    pub fn to_csv(&self) -> Vec<u8> {
        let view = self.view();
        let rows: Vec<Vec<String>> = view.iter().map(|i| self.rows[*i].clone()).collect();
        csv::text(&self.header, &rows)
    }

    /// Показать таблицу.
    pub fn show(&mut self, ui: &mut egui::Ui, id: &str) {
        if self.rows.is_empty() {
            ui.label(egui::RichText::new(&self.empty_text).color(TEXT_DIM));
            return;
        }
        let font = ui.style().text_styles[&egui::TextStyle::Body].clone();
        let widths = self.column_widths(ui, &font);
        let total_w: f32 = widths.iter().sum::<f32>() + PAD * 2.0 * widths.len() as f32;
        let view = self.view();
        let rows_h = view.len() as f32 * ROW_H;
        let content_h = rows_h + HEADER_H;
        let grid_id = ui.make_persistent_id(id);

        egui::ScrollArea::both()
            .id_salt(id)
            .max_height(self.height)
            .show_viewport(ui, |ui, viewport| {
                let origin = ui.min_rect().min;
                let off = viewport.min;
                let header_y = origin.y + off.y;
                let rows_top = origin.y + HEADER_H;
                let view_bottom = header_y + viewport.height();
                let view_top = header_y;

                // Занимаем место под всю таблицу — по этому размеру
                // прокрутка понимает, насколько таблица длинная.
                ui.allocate_exact_size(Vec2::new(total_w, content_h), Sense::hover());

                // Подложка таблицы.
                ui.painter().rect_filled(
                    Rect::from_min_size(origin, Vec2::new(total_w, content_h)),
                    8.0,
                    BG,
                );

                // Строки.
                for (n, row_idx) in view.iter().enumerate() {
                    let y = rows_top + n as f32 * ROW_H;
                    if y > view_bottom {
                        break;
                    }
                    if y + ROW_H < view_top {
                        continue;
                    }
                    let row_rect =
                        Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(total_w, ROW_H));
                    let resp =
                        ui.interact(row_rect, grid_id.with(("row", *row_idx)), Sense::click());
                    if resp.clicked() {
                        self.selected = Some(*row_idx);
                    }
                    let selected = self.selected == Some(*row_idx);
                    let bg = if selected {
                        SELECTED
                    } else if resp.hovered() {
                        HOVER
                    } else if n % 2 == 1 {
                        ZEBRA
                    } else {
                        BG
                    };
                    ui.painter().rect_filled(row_rect, 0.0, bg);

                    // Цветная полоска слева — «категория» строки.
                    if let Some(Some(color)) = self.accent.get(*row_idx) {
                        ui.painter().rect_filled(
                            Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(3.0, ROW_H)),
                            0.0,
                            *color,
                        );
                    }

                    let Some(row) = self.rows.get(*row_idx) else {
                        continue;
                    };
                    let mut x = origin.x;
                    for (i, cell) in row.iter().enumerate() {
                        let Some(w) = widths.get(i) else { break };
                        let numeric = self.numeric.get(i).copied().unwrap_or(false);
                        let text = self.display(cell, numeric);
                        let color = TEXT;
                        let galley = fit_text(ui, &font, &text, w - PAD * 2.0, color);
                        let gx = if numeric {
                            x + w - PAD - galley.size().x
                        } else {
                            x + PAD
                        };
                        let gy = y + (ROW_H - galley.size().y) / 2.0;
                        ui.painter().galley(Pos2::new(gx, gy), galley, color);
                        x += w;
                    }
                }

                // Итоговая строка.
                if let Some(footer) = &self.footer {
                    let y = rows_top + rows_h;
                    let rect =
                        Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(total_w, ROW_H));
                    ui.painter().rect_filled(rect, 0.0, HEAD_BG);
                    let mut x = origin.x;
                    for (i, cell) in footer.iter().enumerate() {
                        let Some(w) = widths.get(i) else { break };
                        let numeric = self.numeric.get(i).copied().unwrap_or(false);
                        let galley = fit_text(ui, &font, cell, w - PAD * 2.0, TEXT);
                        let gx = if numeric {
                            x + w - PAD - galley.size().x
                        } else {
                            x + PAD
                        };
                        let gy = y + (ROW_H - galley.size().y) / 2.0;
                        ui.painter().galley(Pos2::new(gx, gy), galley, TEXT);
                        x += w;
                    }
                }

                // Шапка рисуется последней — она «прилипает» к верху окна.
                let head_rect = Rect::from_min_size(
                    Pos2::new(origin.x, header_y),
                    Vec2::new(total_w, HEADER_H),
                );
                ui.painter().rect_filled(head_rect, 8.0, HEAD_BG);
                ui.painter().hline(
                    egui::Rangef::new(head_rect.min.x, head_rect.max.x),
                    head_rect.max.y,
                    egui::Stroke::new(1.0, LINE),
                );
                let mut sort_click: Option<usize> = None;
                let mut hx = origin.x;
                for (i, h) in self.header.iter().enumerate() {
                    let Some(w) = widths.get(i) else { break };
                    let rect =
                        Rect::from_min_size(Pos2::new(hx, header_y), Vec2::new(*w, HEADER_H));
                    let resp = ui.interact(rect, grid_id.with(("head", i)), Sense::click());
                    if resp.clicked() {
                        sort_click = Some(i);
                    }
                    let active = self.sort_col == Some(i);
                    let color = if active { ACCENT } else { TEXT_DIM };
                    let mark = if active {
                        if self.sort_desc {
                            " ▼"
                        } else {
                            " ▲"
                        }
                    } else {
                        ""
                    };
                    let galley =
                        fit_text(ui, &font, &format!("{}{}", h, mark), w - PAD * 2.0, color);
                    let gx = hx + PAD;
                    let gy = header_y + (HEADER_H - galley.size().y) / 2.0;
                    ui.painter().galley(Pos2::new(gx, gy), galley, color);
                    hx += w;
                }
                // Сортировку применяем после обхода: в цикле self.header
                // ещё занят, а менять поле нужно по изменяемой ссылке.
                if let Some(i) = sort_click {
                    self.toggle_sort(i);
                }
            });
    }

    /// Как показать значение ячейки.
    fn display(&self, cell: &str, numeric: bool) -> String {
        if numeric && self.thousands {
            let t = cell.trim();
            if let Ok(v) = t.parse::<u64>() {
                return fmt::num(v);
            }
            if let Ok(v) = t.parse::<i64>() {
                return fmt::signed(v);
            }
        }
        cell.to_string()
    }

    /// Ширины колонок: по заголовку и первым строкам.
    fn column_widths(&self, ui: &egui::Ui, font: &FontId) -> Vec<f32> {
        let mut w: Vec<f32> = self
            .header
            .iter()
            .map(|h| {
                ui.painter()
                    .layout_no_wrap(h.clone(), font.clone(), TEXT)
                    .size()
                    .x
                    + PAD * 2.0
                    + 14.0
            })
            .collect();
        let sample = self.rows.len().min(80);
        for r in self.rows.iter().take(sample) {
            for (i, c) in r.iter().enumerate() {
                if i >= w.len() {
                    break;
                }
                let width = ui
                    .painter()
                    .layout_no_wrap(c.clone(), font.clone(), TEXT)
                    .size()
                    .x
                    + PAD * 2.0;
                if width > w[i] {
                    w[i] = width;
                }
            }
        }
        for x in w.iter_mut() {
            *x = x.clamp(64.0, 360.0);
        }
        w
    }
}

/// Обрезать текст по ширине и вернуть готовую галлей.
fn fit_text(
    ui: &egui::Ui,
    font: &FontId,
    text: &str,
    max_w: f32,
    color: Color32,
) -> Arc<egui::text::Galley> {
    let galley = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), color);
    if galley.size().x <= max_w || max_w <= 0.0 {
        return galley;
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    while lo < hi {
        let mid = (lo + hi + 1) / 2;
        let part: String = chars[..mid].iter().collect();
        let g = ui.painter().layout_no_wrap(part, font.clone(), color);
        if g.size().x <= max_w - 10.0 {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut part: String = chars[..lo].iter().collect();
    part.push('…');
    ui.painter().layout_no_wrap(part, font.clone(), color)
}
