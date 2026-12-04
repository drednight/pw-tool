// Красивая таблица: липкая шапка, чередование строк, выравнивание чисел,
// сортировка по клику, поиск, выделение строки, экспорт в CSV и настройка
// внешнего вида/колонок пользователем (сохраняется в PWtool\Настройки\table_layout.ini).
//
// Решения таблицы (что показывать, в каком порядке, какой ширины колонки)
// вынесены в `gridlogic.rs` — там нет egui, и их можно проверять тестами.
// Здесь только рисование.

use std::fs;
use std::path::Path;
use std::sync::Arc;

use eframe::egui::{self, Color32, FontId, Pos2, Rect, RichText, Sense, Vec2};

use crate::csv;
use crate::fmt;
use crate::gridlogic::{self, Empty};
use crate::theme::{tint, HEADING};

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

/// Настройки вида таблицы живут в `gridlogic`, но прежнее имя
/// `datagrid::GridPrefs` используется в gui.rs — оставляем переэкспорт.
pub use gridlogic::GridPrefs;

/// Выравнивание содержимого колонки — тоже из `gridlogic`, но переключатель
/// выбора в интерфейсе идёт через `datagrid`.
pub use gridlogic::Align;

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
    /// Выделенная ячейка: (строка, колонка исходного заголовка).
    pub selected_cell: Option<(usize, usize)>,
    /// Пояснение к колонке — показывается в подсказке над шапкой.
    pub hints: Vec<String>,
    /// Последнее скопированное значение — видно, что именно ушло в буфер.
    pub last_copy: String,
    last_copy_at: Option<std::time::Instant>,
    /// Всё, что пользователь может настроить сам.
    pub prefs: GridPrefs,
    /// Пользователь перетащил границу колонки — вид надо сохранить.
    pub layout_dirty: bool,
    /// Ширины колонок, какими они получились при последней отрисовке.
    /// Нужны для снимка интерфейса: по ним видно, что влезло в окно.
    pub last_widths: Vec<f32>,
    /// Сколько строк показано (последняя отрисовка).
    pub shown: usize,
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
            selected_cell: None,
            hints: Vec::new(),
            last_copy: String::new(),
            last_copy_at: None,
            prefs: GridPrefs::default(),
            layout_dirty: false,
            last_widths: Vec::new(),
            shown: 0,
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
        // Выделение переносим на прежнюю строку: таблицу базы
        // перерисовывают каждый кадр, и без этого «история объекта»
        // гасла бы сразу после щелчка.
        let prev_rows = std::mem::replace(&mut self.rows, rows);
        let prev_sel = self.selected;
        self.header = header;
        self.selected = crate::gridlogic::keep_selection(&prev_rows, prev_sel, &self.rows);
        self.accent = Vec::new();
        self.detect_numeric();
        if !same {
            self.prefs.order.clear();
            self.prefs.hidden.clear();
            self.prefs.widths.clear();
            self.hints.clear();
            self.selected_cell = None;
        }
        self.prefs.sync(self.header.len());
    }

    /// Пояснение к колонкам: одна строка на колонку, пусто — нет подсказки.
    pub fn set_hints(&mut self, hints: Vec<String>) {
        self.hints = hints;
    }

    /// Сбросить вид таблицы к умолчаниям.
    pub fn reset_layout(&mut self) {
        let n = self.header.len();
        self.prefs = GridPrefs::default();
        self.prefs.sync(n);
    }

    pub fn load_layout(&mut self, path: &Path, id: &str) -> bool {
        let Ok(text) = fs::read_to_string(path) else {
            return false;
        };
        let mut inside = false;
        let mut found = false;
        let mut p = GridPrefs::default();
        for line in text.lines() {
            let l = line.trim();
            if l.starts_with('[') && l.ends_with(']') {
                inside = l[1..l.len() - 1].trim() == id;
                found |= inside;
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
                "align" => p.align = parse_align_list(v),
                "height" => p.height = v.parse().unwrap_or(420.0),
                "row_h" => p.row_h = v.parse().unwrap_or(ROW_H),
                "header_h" => p.header_h = v.parse().unwrap_or(HEADER_H),
                "font" => p.font_size = v.parse().unwrap_or(crate::theme::FS_BODY),
                "zebra" => p.zebra = v != "0",
                "lines" => p.lines = v != "0",
                "fill_width" => p.fill_width = v != "0",
                _ => {}
            }
        }
        if !found {
            return false;
        }
        p.sync(self.header.len());
        self.prefs = p;
        true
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
        out.push_str(&format!("align={}\n", join_align(&self.prefs.align)));
        out.push_str(&format!("height={:.0}\n", self.prefs.height));
        out.push_str(&format!("row_h={:.0}\n", self.prefs.row_h));
        out.push_str(&format!("header_h={:.0}\n", self.prefs.header_h));
        out.push_str(&format!("font={:.1}\n", self.prefs.font_size));
        out.push_str(&format!("zebra={}\n", u8::from(self.prefs.zebra)));
        out.push_str(&format!("lines={}\n", u8::from(self.prefs.lines)));
        out.push_str(&format!(
            "fill_width={}\n",
            u8::from(self.prefs.fill_width)
        ));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        fs::write(path, out).map_err(|e| e.to_string())
    }

    /// Определить числовые колонки.
    pub fn detect_numeric(&mut self) {
        self.numeric = gridlogic::detect_numeric(&self.rows, self.header.len());
    }

    /// Итоговое выравнивание колонки.
    ///
    /// Что выбрал пользователь — то и применяется; если он ничего не
    /// выбирал, работает умолчание: числа справа, текст слева.
    pub fn align_of(&self, col: usize) -> gridlogic::Align {
        self.prefs.align(col).unwrap_or_else(|| {
            gridlogic::Align::default_for(self.numeric.get(col).copied().unwrap_or(false))
        })
    }

    /// Индексы строк после фильтра и сортировки.
    pub fn view(&self) -> Vec<usize> {
        self.plan().rows
    }

    /// План показа таблицы: строки, колонки, геометрия.
    pub fn plan(&self) -> gridlogic::Plan {
        gridlogic::plan(
            &self.rows,
            &self.prefs,
            &self.filter,
            self.sort_col,
            self.sort_desc,
            &self.numeric,
            self.footer.is_some(),
        )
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

    /// Строка выделения текстом (для буфера обмена).
    pub fn selected_row_text(&self) -> Option<String> {
        let row = self.rows.get(self.selected?)?;
        Some(row.join("\t"))
    }

    /// Показать таблицу.
    pub fn show(&mut self, ui: &mut egui::Ui, id: &str) {
        self.prefs.sync(self.header.len());
        let plan = self.plan();
        if let Some(reason) = plan.empty {
            self.show_empty(ui, reason);
            return;
        }
        let font = FontId::proportional(self.prefs.font_size);
        let row_h = self.prefs.row_h;
        let head_h = self.prefs.header_h;
        let view = &plan.rows;
        let cols = &plan.cols;
        self.shown = view.len();
        let content_h = plan.content_h;
        let area_h = plan.area_h;
        let grid_id = ui.make_persistent_id(id);
        let mut copied_row: Option<String> = None;
        let mut copied_cell: Option<String> = None;
        let mut picked_cell: Option<(usize, usize)> = None;
        let mut picked_row: Option<usize> = None;

        egui::ScrollArea::both()
            .id_salt(id)
            .max_height(area_h)
            .min_scrolled_height(area_h)
            .show_viewport(ui, |ui, viewport| {
                let mut widths = self.column_widths(ui, &font, cols);
                let pad_sum = PAD * 2.0 * cols.len() as f32;
                let fixed: f32 = cols
                    .iter()
                    .enumerate()
                    .filter(|(k, _)| self.prefs.user_width(cols[*k]).is_none())
                    .map(|(k, _)| widths[k])
                    .sum();
                // Свободное место делим между «гибкими» колонками: те, что
                // пользователь не растянул руками, тянутся до края окна.
                //
                // Если пользователь выбрал «по содержимому», колонки остаются
                // ровно такой ширины, какая нужна их содержимому: пустая или
                // короткая колонка не занимает лишнего места.
                let free = viewport.width() - fixed - pad_sum;
                if self.prefs.fill_width {
                    gridlogic::stretch(&mut widths, cols, &self.prefs, free);
                }
                // Запоминаем итоговые ширины — они попадут в снимок экрана.
                self.last_widths = widths.clone();

                let total_w: f32 = widths.iter().sum::<f32>() + pad_sum;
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
                    let resp = ui.interact(
                        row_rect,
                        grid_id.clone().with(("row", *row_idx)),
                        Sense::click(),
                    );
                    let Some(row) = self.rows.get(*row_idx) else {
                        continue;
                    };
                    // Какая ячейка под курсором: по ней и копируем значение.
                    let mut hover_cell: Option<usize> = None;
                    if resp.hovered() {
                        if let Some(p) = ui.ctx().pointer_hover_pos() {
                            let mut hx = origin.x;
                            for (k, &col) in cols.iter().enumerate() {
                                let w = widths.get(k).copied().unwrap_or(0.0);
                                if p.x >= hx && p.x < hx + w {
                                    hover_cell = Some(col);
                                    break;
                                }
                                hx += w;
                            }
                        }
                    }
                    if resp.double_clicked() {
                        // Двойной клик по строке — копировать строку целиком.
                        copied_row = Some(row.join("\t"));
                    } else if resp.clicked() {
                        picked_row = Some(*row_idx);
                        if let Some(col) = hover_cell {
                            // Обычный клик по ячейке — копировать только её.
                            picked_cell = Some((*row_idx, col));
                            if let Some(v) = row.get(col) {
                                copied_cell = Some(v.clone());
                            }
                        }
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

                    let mut x = origin.x;
                    for (k, &col) in cols.iter().enumerate() {
                        let Some(w) = widths.get(k) else { break };
                        if resp.hovered() && hover_cell == Some(col) {
                            ui.painter().rect_filled(
                                Rect::from_min_size(Pos2::new(x, y), Vec2::new(*w, row_h)),
                                0.0,
                                tint(ACCENT, 26),
                            );
                        } else if self.selected_cell == Some((*row_idx, col)) {
                            ui.painter().rect_filled(
                                Rect::from_min_size(Pos2::new(x, y), Vec2::new(*w, row_h)),
                                0.0,
                                tint(ACCENT, 42),
                            );
                        }
                        let numeric = self.numeric.get(col).copied().unwrap_or(false);
                        let text = row
                            .get(col)
                            .map(|s| self.display(s, numeric))
                            .unwrap_or_default();
                        // На выбранной строке текст светлее — иначе строка
                        // сливается с подложкой выделения.
                        let color = if selected { HEADING } else { TEXT };
                        let galley = fit_text(ui, &font, &text, w - PAD * 2.0, color);
                        let gx = x
                            + gridlogic::align_offset(self.align_of(col), *w, galley.size().x, PAD);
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

                // Итоговая строка. Раньше она рисовалась ниже границы
                // содержимого и потому не была видна вовсе.
                if let Some(footer) = &self.footer {
                    let y = rows_top + view.len() as f32 * row_h;
                    let rect =
                        Rect::from_min_size(Pos2::new(origin.x, y), Vec2::new(total_w, row_h));
                    ui.painter().rect_filled(rect, 0.0, HEAD_BG);
                    ui.painter().hline(
                        egui::Rangef::new(rect.min.x, rect.max.x),
                        rect.min.y,
                        egui::Stroke::new(1.0, LINE),
                    );
                    let mut x = origin.x;
                    for (k, &col) in cols.iter().enumerate() {
                        let Some(w) = widths.get(k) else { break };
                        let Some(cell) = footer.get(col) else {
                            continue;
                        };
                        let galley = fit_text(ui, &font, cell, w - PAD * 2.0, HEADING);
                        let gx = x
                            + gridlogic::align_offset(self.align_of(col), *w, galley.size().x, PAD);
                        let gy = y + (row_h - galley.size().y) / 2.0;
                        ui.painter().galley(Pos2::new(gx, gy), galley, HEADING);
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
                    // Заголовок выравнивается так же, как содержимое колонки:
                    // иначе подпись и числа смотрелись бы из разных краёв.
                    let gx = hx
                        + gridlogic::align_offset(self.align_of(col), *w, galley.size().x, PAD);
                    let gy = header_y + (head_h - galley.size().y) / 2.0;
                    ui.painter().galley(Pos2::new(gx, gy), galley, color);
                    if active {
                        ui.painter().hline(
                            egui::Rangef::new(hx + PAD, hx + w - PAD),
                            head_rect.max.y - 1.0,
                            egui::Stroke::new(2.0, ACCENT),
                        );
                    }
                    // Подсказка: название колонки, её смысл и сортировка.
                    let hint = self.hints.get(col).map(String::as_str).unwrap_or("");
                    resp.on_hover_text(if hint.is_empty() {
                        format!(
                            "{}  ·  клик — сортировка{}",
                            title,
                            if active {
                                if self.sort_desc {
                                    " (по убыванию)"
                                } else {
                                    " (по возрастанию)"
                                }
                            } else {
                                ""
                            }
                        )
                    } else {
                        format!(
                            "{}\n{}\nклик — сортировка{}",
                            title,
                            hint,
                            if active {
                                if self.sort_desc {
                                    " (по убыванию)"
                                } else {
                                    " (по возрастанию)"
                                }
                            } else {
                                ""
                            }
                        )
                    });
                    hx += w;

                    // Граница между колонками — её можно тянуть мышью.
                    {
                        let grip_x = hx;
                        let grip = Rect::from_min_size(
                            Pos2::new(grip_x - 3.0, header_y),
                            Vec2::new(6.0, head_h),
                        );
                        let gr =
                            ui.interact(grip, grid_id.clone().with(("grip", col)), Sense::drag());
                        if gr.dragged() {
                            let cur = self.prefs.user_width(col).unwrap_or(*w);
                            let next = (cur + gr.drag_delta().x).clamp(48.0, 900.0);
                            self.prefs.widths.resize(self.header.len(), 0.0);
                            self.prefs.widths[col] = next;
                            self.layout_dirty = true;
                        }
                        if gr.hovered() {
                            ui.painter().vline(
                                grip_x,
                                egui::Rangef::new(header_y + 4.0, header_y + head_h - 4.0),
                                egui::Stroke::new(1.5, ACCENT),
                            );
                        }
                    }
                }
                if let Some(i) = sort_click {
                    self.toggle_sort(i);
                }
            });

        if let Some(r) = picked_row {
            self.selected = Some(r);
        }
        if let Some((r, c)) = picked_cell {
            self.selected_cell = Some((r, c));
            self.last_copy = self
                .rows
                .get(r)
                .and_then(|row| row.get(c))
                .cloned()
                .unwrap_or_default();
            self.last_copy_at = Some(std::time::Instant::now());
        }
        if let Some(text) = copied_row {
            ui.ctx().copy_text(text);
            self.last_copy = "строка целиком".into();
            self.last_copy_at = Some(std::time::Instant::now());
        } else if let Some(text) = copied_cell {
            ui.ctx().copy_text(text);
        }
        self.show_footer_line(ui, view.len());
    }

    /// Пустое состояние: сказать человеку, что именно не так.
    fn show_empty(&mut self, ui: &mut egui::Ui, reason: Empty) {
        let (icon, title, hint) = match reason {
            Empty::NoData => (
                "▦",
                self.empty_text.clone(),
                "Данных в этой таблице нет. Проверьте, что запись расшифрована.",
            ),
            Empty::NoMatch => (
                "🔍",
                format!("Фильтр «{}» ничего не нашёл", self.filter.trim()),
                "Снимите фильтр или измените запрос — строки в таблице есть.",
            ),
        };
        egui::Frame::new()
            .fill(BG)
            .corner_radius(8.0)
            .inner_margin(egui::Margin::same(18))
            .stroke(egui::Stroke::new(1.0, LINE))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(18.0).color(TEXT_DIM));
                    ui.label(RichText::new(&title).color(TEXT_DIM));
                });
                ui.add_space(4.0);
                ui.label(RichText::new(hint).small().color(TEXT_DIM));
                if reason == Empty::NoMatch && ui.small_button("сбросить фильтр").clicked()
                {
                    self.filter.clear();
                }
            });
    }

    /// Строка под таблицей: сколько показано, что скопировано и как копировать.
    fn show_footer_line(&self, ui: &mut egui::Ui, shown: usize) {
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(format!("показано {} из {}", shown, self.rows.len()))
                    .small()
                    .color(TEXT_DIM),
            );
            // Недавнее копирование видно сразу: иначе непонятно, сработал ли клик.
            let fresh = self
                .last_copy_at
                .map(|t| t.elapsed().as_secs() < 5)
                .unwrap_or(false);
            if fresh && !self.last_copy.is_empty() {
                ui.add_space(10.0);
                let shown_copy: String = self.last_copy.chars().take(60).collect();
                ui.label(
                    RichText::new(format!("✓ скопировано: {}", shown_copy))
                        .small()
                        .color(crate::theme::GOOD),
                );
            }
            if let Some(row) = self.selected.and_then(|i| self.rows.get(i)) {
                ui.add_space(10.0);
                let text = row
                    .iter()
                    .filter(|c| !c.trim().is_empty())
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("  ·  ");
                let text = if text.chars().count() > 120 {
                    let t: String = text.chars().take(120).collect();
                    format!("{}…", t)
                } else {
                    text
                };
                ui.label(RichText::new(format!("выбрано: {}", text)).small().color(TEXT_DIM));
            }
            ui.add_space(10.0);
            ui.label(
                RichText::new("клик по ячейке — скопировать значение · двойной клик по строке — скопировать строку")
                    .small()
                    .color(crate::theme::FAINT),
            );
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
        let mut measure = |text: &str| -> f32 {
            ui.painter()
                .layout_no_wrap(text.to_string(), font.clone(), TEXT)
                .size()
                .x
        };
        let mut w = gridlogic::natural_widths(&self.header, &self.rows, cols, PAD, &mut measure);
        gridlogic::apply_user_widths(&mut w, cols, &self.prefs);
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

/// Разобрать список выравниваний: `0=center,2=right`.
///
/// Пустые элементы пропускаются: колонка без выравнивания получает
/// значение по умолчанию.
fn parse_align_list(s: &str) -> Vec<Option<gridlogic::Align>> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let Some((col, code)) = part.split_once('=') else {
            continue;
        };
        let (Ok(col), Some(align)) = (
            col.trim().parse::<usize>(),
            gridlogic::Align::parse(code),
        ) else {
            continue;
        };
        if out.len() <= col {
            out.resize(col + 1, None);
        }
        out[col] = Some(align);
    }
    out
}

/// Собрать список выравниваний для файла настроек.
///
/// В файл попадают только явно заданные значения: умолчание не пишется,
/// чтобы файл оставался коротким и читаемым.
fn join_align(v: &[Option<gridlogic::Align>]) -> String {
    v.iter()
        .enumerate()
        .filter_map(|(i, a)| a.map(|a| format!("{}={}", i, a.code())))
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
