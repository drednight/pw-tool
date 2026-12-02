// Красивая таблица: липкая шапка, чередование строк, выравнивание чисел,
// сортировка по клику, поиск, выделение строки, экспорт в CSV и настройка
// внешнего вида/колонок пользователем (сохраняется в PWtool\table_layout.ini).

use std::fs;
use std::path::Path;
use std::sync::Arc;

use eframe::egui::{self, Color32, FontId, Pos2, Rect, RichText, Sense, Vec2};

use crate::csv;
use crate::fmt;
use crate::theme::HEADING;

// Геометрия таблицы — из общей темы (theme.rs).
pub const PAD: f32 = crate::theme::CELL_PAD;
pub const HEADER_H: f32 = crate::theme::GRID_HEADER_H;
pub const ROW_H: f32 = crate::theme::GRID_ROW_H;

// Цвета таблицы — из общей темы (theme.rs). Названия оставлены прежними:
// на них ссылается gui.rs.
pub const BG: Color32 = crate::theme::GRID_BG;
pub const HEAD_BG: Color32 = crate::theme::GRID_HEAD;
pub const ZEBRA: Color32 = crate::theme::GRID_ZEBRA;
pub const HOVER: Color32 = crate::theme::TILE_HOVER;
pub const SELECTED: Color32 = crate::theme::GRID_SELECTED;
pub const TEXT: Color32 = crate::theme::TEXT;
pub const TEXT_DIM: Color32 = crate::theme::MUTED;
pub const LINE: Color32 = crate::theme::CARD_BORDER;
pub const ACCENT: Color32 = crate::theme::ACCENT;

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
    /// Высота области прокрутки таблицы.
    pub height: f32,
    pub row_h: f32,
    pub header_h: f32,
    pub font_size: f32,
    pub zebra: bool,
    pub lines: bool,
}

impl Default for GridPrefs {
    fn default() -> Self {
        Self {
            order: Vec::new(),
            hidden: Vec::new(),
            widths: Vec::new(),
            height: 420.0,
            row_h: ROW_H,
            header_h: HEADER_H,
            font_size: crate::theme::FS_BODY,
            zebra: true,
            lines: false,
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
        self.height = self.height.clamp(160.0, 900.0);
        self.row_h = self.row_h.clamp(18.0, 48.0);
        self.header_h = self.header_h.clamp(22.0, 52.0);
        self.font_size = self.font_size.clamp(10.0, 20.0);
        // Нельзя спрятать все колонки — таблица станет пустой.
        if self.hidden.iter().all(|h| *h) && n > 0 {
            let first = self.order[0];
            self.hidden[first] = false;
        }
    }

    pub fn visible(&self) -> Vec<usize> {
        self.order
            .iter()
            .copied()
            .filter(|i| !self.hidden.get(*i).copied().unwrap_or(false))
            .collect()
    }
}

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
    /// Итоговая строка под таблицей.
    pub footer: Option<Vec<String>>,
    pub empty_text: String,
    /// Цвет полоски слева для каждой строки.
    pub accent: Vec<Option<Color32>>,
    /// Разделять тысячи при показе чисел.
    pub thousands: bool,
    /// Всё, что пользователь может настроить сам.
    pub prefs: GridPrefs,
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
            footer: None,
            empty_text: "Данных нет".into(),
            accent: Vec::new(),
            thousands: true,
            prefs: GridPrefs::default(),
        };
        g.detect_numeric();
        g.prefs.sync(g.header.len());
        g
    }

    /// Заменить содержимое таблицы. Настройки колонок сохраняются,
    /// если число колонок не изменилось.
    pub fn set_rows(&mut self, header: Vec<String>, rows: Vec<Vec<String>>) {
        // Пустая таблица при первом вызове не должна стирать загруженные
        // из ini настройки — там число колонок уже известно.
        let same = self.header.is_empty() || header.len() == self.header.len();
        self.header = header;
        self.rows = rows;
        self.selected = None;
        self.accent = Vec::new();
        self.detect_numeric();
        if !same {
            self.prefs.order.clear();
            self.prefs.hidden.clear();
            self.prefs.widths.clear();
        }
        self.prefs.sync(self.header.len());
    }

    /// Сбросить вид таблицы к умолчаниям.
    pub fn reset_layout(&mut self) {
        let n = self.header.len();
        self.prefs = GridPrefs::default();
        self.prefs.sync(n);
    }

    pub fn load_layout(&mut self, path: &Path, id: &str) {
        let Ok(text) = fs::read_to_string(path) else {
            return;
        };
        let mut inside = false;
        let mut p = GridPrefs::default();
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('[') && l.ends_with(']') {
                inside = l[1..l.len() - 1].trim() == id;
                continue;
            }
            if !inside || l.is_empty() || l.starts_with('#') || l.starts_with(';') {
                continue;
            }
            let Some((k, v)) = l.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "order" => p.order = parse_usize_list(v),
                "hidden" => p.hidden = parse_usize_list(v).into_iter().map(|x| x != 0).collect(),
                "widths" => p.widths = parse_f32_list(v),
                "height" => p.height = v.parse().unwrap_or(420.0),
                "row_h" => p.row_h = v.parse().unwrap_or(ROW_H),
                "header_h" => p.header_h = v.parse().unwrap_or(HEADER_H),
                "font" => p.font_size = v.parse().unwrap_or(crate::theme::FS_BODY),
                "zebra" => p.zebra = v != "0",
                "lines" => p.lines = v != "0",
                _ => {}
            }
        }
        p.sync(self.header.len());
        self.prefs = p;
    }

    pub fn save_layout(&self, path: &Path, id: &str) -> Result<(), String> {
        let old = fs::read_to_string(path).unwrap_or_default();
        let mut out = String::new();
        let mut skipped = false;
        for line in old.lines() {
            let l = line.trim();
            if l.starts_with('[') && l.ends_with(']') {
                if skipped {
                    skipped = false;
                }
                if l[1..l.len() - 1].trim() == id {
                    skipped = true;
                    continue;
                }
            }
            if !skipped {
                out.push_str(line);
                out.push('\n');
            }
        }
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!("[{}]\n", id));
        out.push_str(&format!("order={}\n", join_usize(&self.prefs.order)));
        out.push_str(&format!(
            "hidden={}\n",
            join_usize(
                &self
                    .prefs
                    .hidden
                    .iter()
                    .map(|h| usize::from(*h))
                    .collect::<Vec<_>>()
            )
        ));
        out.push_str(&format!(
            "widths={}\n",
            self.prefs
                .widths
                .iter()
                .map(|w| format!("{:.0}", w))
                .collect::<Vec<_>>()
                .join(",")
        ));
        out.push_str(&format!("height={:.0}\n", self.prefs.height));
        out.push_str(&format!("row_h={:.0}\n", self.prefs.row_h));
        out.push_str(&format!("header_h={:.0}\n", self.prefs.header_h));
        out.push_str(&format!("font={:.1}\n", self.prefs.font_size));
        out.push_str(&format!("zebra={}\n", u8::from(self.prefs.zebra)));
        out.push_str(&format!("lines={}\n", u8::from(self.prefs.lines)));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, out).map_err(|e| e.to_string())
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

    /// CSV с текущим содержимым (в порядке отображения, без скрытых колонок).
    pub fn to_csv(&self) -> Vec<u8> {
        let cols = self.prefs.visible();
        let header: Vec<String> = cols
            .iter()
            .filter_map(|i| self.header.get(*i).cloned())
            .collect();
        let view = self.view();
        let rows: Vec<Vec<String>> = view
            .iter()
            .map(|r| {
                cols.iter()
                    .map(|&i| self.rows[*r].get(i).cloned().unwrap_or_default())
                    .collect()
            })
            .collect();
        csv::text(&header, &rows)
    }

    /// Показать таблицу.
    pub fn show(&mut self, ui: &mut egui::Ui, id: &str) {
        self.prefs.sync(self.header.len());
        if self.rows.is_empty() {
            egui::Frame::new()
                .fill(BG)
                .corner_radius(8.0)
                .inner_margin(egui::Margin::same(18))
                .stroke(egui::Stroke::new(1.0, LINE))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("▦").size(18.0).color(TEXT_DIM));
                        ui.label(RichText::new(&self.empty_text).color(TEXT_DIM));
                    });
                });
            return;
        }
        let font = FontId::proportional(self.prefs.font_size);
        let row_h = self.prefs.row_h;
        let head_h = self.prefs.header_h;
        let view = self.view();
        let cols = self.prefs.visible();
        let content_h = view.len() as f32 * row_h + head_h;
        let grid_id = ui.make_persistent_id(id);

        egui::ScrollArea::both()
            .id_salt(id)
            .max_height(self.prefs.height)
            .min_scrolled_height(self.prefs.height)
            .show_viewport(ui, |ui, viewport| {
                let mut widths = self.column_widths(ui, &font, &cols);
                let base_w: f32 = widths.iter().sum::<f32>() + PAD * 2.0 * cols.len() as f32;
                // Растянуть колонки на всю ширину окна, если их мало.
                if cols.len() > 0 && viewport.width() > base_w {
                    let add = (viewport.width() - base_w) / cols.len() as f32;
                    for w in &mut widths {
                        *w += add;
                    }
                }
                let total_w: f32 = widths.iter().sum::<f32>() + PAD * 2.0 * cols.len() as f32;
                let origin = ui.min_rect().min;
                let off = viewport.min;
                let header_y = origin.y + off.y;
                let rows_top = origin.y + head_h;
                let view_bottom = header_y + viewport.height();
                let view_top = header_y;

                ui.allocate_exact_size(Vec2::new(total_w, content_h), Sense::hover());

                // Подложка и границы таблицы.
                ui.painter().rect_filled(
                    Rect::from_min_size(origin, Vec2::new(total_w, content_h)),
                    8.0,
                    BG,
                );
                ui.painter().rect_stroke(
                    Rect::from_min_size(origin, Vec2::new(total_w, content_h)),
                    8.0,
                    egui::Stroke::new(1.0, LINE),
                    egui::StrokeKind::Inside,
                );

                for (n, row_idx) in view.iter().enumerate() {
                    let y = rows_top + n as f32 * row_h;
                    if y > view_bottom {
                        break;
                    }
                    if y + row_h < view_top {
                        continue;
                    }
                    let row_rect =
                        Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(total_w, row_h));
                    let resp =
                        ui.interact(
                            row_rect,
                            grid_id.clone().with(("row", *row_idx)),
                            Sense::click(),
                        );
                    if resp.clicked() {
                        self.selected = Some(*row_idx);
                    }
                    let selected = self.selected == Some(*row_idx);
                    let bg = if selected {
                        SELECTED
                    } else if resp.hovered() {
                        HOVER
                    } else if self.prefs.zebra && n % 2 == 1 {
                        ZEBRA
                    } else {
                        BG
                    };
                    ui.painter().rect_filled(row_rect, 0.0, bg);

                    if let Some(Some(color)) = self.accent.get(*row_idx) {
                        ui.painter().rect_filled(
                            Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(3.0, row_h)),
                            0.0,
                            *color,
                        );
                    }

                    let Some(row) = self.rows.get(*row_idx) else {
                        continue;
                    };
                    let mut x = origin.x;
                    for (k, &col) in cols.iter().enumerate() {
                        let Some(w) = widths.get(k) else { break };
                        let numeric = self.numeric.get(col).copied().unwrap_or(false);
                        let text = row
                            .get(col)
                            .map(|s| self.display(s, numeric))
                            .unwrap_or_default();
                        // На выбранной строке текст светлее — иначе строка
                        // сливается с подложкой выделения.
                        let color = if selected { HEADING } else { TEXT };
                        let galley = fit_text(ui, &font, &text, w - PAD * 2.0, color);
                        let gx = if numeric {
                            x + w - PAD - galley.size().x
                        } else {
                            x + PAD
                        };
                        let gy = y + (row_h - galley.size().y) / 2.0;
                        ui.painter().galley(Pos2::new(gx, gy), galley, color);
                        if self.prefs.lines {
                            ui.painter().vline(
                                x + w,
                                egui::Rangef::new(y, y + row_h),
                                egui::Stroke::new(1.0, LINE),
                            );
                        }
                        x += w;
                    }
                }

                if let Some(footer) = &self.footer {
                    let y = rows_top + view.len() as f32 * row_h;
                    let rect =
                        Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(total_w, row_h));
                    ui.painter().rect_filled(rect, 0.0, HEAD_BG);
                    let mut x = origin.x;
                    for (k, &col) in cols.iter().enumerate() {
                        let Some(w) = widths.get(k) else { break };
                        let Some(cell) = footer.get(col) else {
                            continue;
                        };
                        let numeric = self.numeric.get(col).copied().unwrap_or(false);
                        let galley = fit_text(ui, &font, cell, w - PAD * 2.0, TEXT);
                        let gx = if numeric {
                            x + w - PAD - galley.size().x
                        } else {
                            x + PAD
                        };
                        let gy = y + (row_h - galley.size().y) / 2.0;
                        ui.painter().galley(Pos2::new(gx, gy), galley, TEXT);
                        x += w;
                    }
                }

                // Шапка рисуется последней — она «прилипает» к верху окна.
                let head_rect =
                    Rect::from_min_size(Pos2::new(origin.x, header_y), Vec2::new(total_w, head_h));
                ui.painter().rect_filled(head_rect, 8.0, HEAD_BG);
                ui.painter().hline(
                    egui::Rangef::new(head_rect.min.x, head_rect.max.x),
                    head_rect.max.y,
                    egui::Stroke::new(1.5, LINE),
                );
                let mut sort_click: Option<usize> = None;
                let mut hx = origin.x;
                for (k, &col) in cols.iter().enumerate() {
                    let Some(w) = widths.get(k) else { break };
                    let rect = Rect::from_min_size(Pos2::new(hx, header_y), Vec2::new(*w, head_h));
                    let resp =
                        ui.interact(rect, grid_id.clone().with(("head", col)), Sense::click());
                    if resp.clicked() {
                        sort_click = Some(col);
                    }
                    let active = self.sort_col == Some(col);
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
                    let title = self.header.get(col).map(String::as_str).unwrap_or("");
                    let galley = fit_text(
                        ui,
                        &font,
                        &format!("{}{}", title, mark),
                        w - PAD * 2.0,
                        color,
                    );
                    let gx = hx + PAD;
                    let gy = header_y + (head_h - galley.size().y) / 2.0;
                    ui.painter().galley(Pos2::new(gx, gy), galley, color);
                    if active {
                        ui.painter().hline(
                            egui::Rangef::new(hx + PAD, hx + w - PAD),
                            head_rect.max.y - 1.0,
                            egui::Stroke::new(2.0, ACCENT),
                        );
                    }
                    hx += w;
                }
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

    /// Ширины видимых колонок: по заголовку и первым строкам.
    fn column_widths(&self, ui: &egui::Ui, font: &FontId, cols: &[usize]) -> Vec<f32> {
        let mut w: Vec<f32> = cols
            .iter()
            .map(|&i| {
                let title = self.header.get(i).map(String::as_str).unwrap_or("");
                ui.painter()
                    .layout_no_wrap(title.to_string(), font.clone(), TEXT)
                    .size()
                    .x
                    + PAD * 2.0
                    + 16.0
            })
            .collect();
        let sample = self.rows.len().min(80);
        for r in self.rows.iter().take(sample) {
            for (k, &i) in cols.iter().enumerate() {
                let Some(cell) = r.get(i) else { continue };
                let width = ui
                    .painter()
                    .layout_no_wrap(cell.clone(), font.clone(), TEXT)
                    .size()
                    .x
                    + PAD * 2.0;
                if width > w[k] {
                    w[k] = width;
                }
            }
        }
        for (k, &i) in cols.iter().enumerate() {
            if let Some(own) = self.prefs.widths.get(i).copied() {
                if own >= 48.0 {
                    w[k] = own;
                }
            }
            w[k] = w[k].clamp(64.0, 480.0);
        }
        w
    }
}

fn parse_usize_list(s: &str) -> Vec<usize> {
    s.split(',').filter_map(|p| p.trim().parse().ok()).collect()
}

fn parse_f32_list(s: &str) -> Vec<f32> {
    s.split(',').filter_map(|p| p.trim().parse().ok()).collect()
}

fn join_usize(v: &[usize]) -> String {
    v.iter()
        .map(|n| n.to_string())
        .collect::<Vec<_>>()
        .join(",")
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
