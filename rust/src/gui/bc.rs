//! Чистый каркас интерфейса в стиле BC и пересобранные страницы макета.
//!
//! Здесь нет старых слоёв вёрстки: шапка, меню, полоса состояния и страницы
//! собираются заново по `docs/ui/BC_hybrid.html`. Рабочая логика, фоновые
//! задачи и действия остаются в родительском модуле `gui.rs`; этот модуль
//! только раскладывает их по макету.

use super::*;

impl App {
    /// Главный каркас: шапка, меню, панель записей, состояние и содержимое.
    pub(crate) fn bc_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        let rect = ctx.content_rect();
        let compact = rect.width() < 1180.0 || rect.height() < 780.0;

        self.bc_header(ui);
        self.bc_nav(ui, compact);
        if self.tab == Tab::Analysis
            && self.analysis_view != AnalysisView::Files
            && !self.analysis_list_collapsed
        {
            self.bc_left_panel(ui);
        }
        self.bc_status(ui);

        egui::CentralPanel::default().show(ui, |ui| {
            ui.spacing_mut().scroll.bar_width = 12.0;
            // Просмотр файлов занимает всю высоту: у него своя прокрутка.
            if self.tab == Tab::Analysis && self.analysis_view == AnalysisView::Files {
                ui.add_space(12.0);
                self.analysis_ui(ui);
                ui.add_space(12.0);
                return;
            }
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .scroll_bar_visibility(
                    egui::containers::scroll_area::ScrollBarVisibility::AlwaysHidden,
                )
                .show(ui, |ui| {
                    ui.add_space(12.0);
                    match self.tab {
                        Tab::Overview => self.bc_overview(ui),
                        Tab::Capture => self.capture_ui(ui),
                        Tab::Analyze => self.analyze_ui(ui),
                        Tab::Analysis => self.bc_analysis(ui),
                        Tab::ClientLogs => self.client_logs_ui(ui),
                        Tab::Base => self.base_ui(ui),
                        Tab::GameAssets => self.game_assets_ui(ui),
                        Tab::Settings => self.bc_settings(ui),
                    }
                    ui.add_space(16.0);
                });
        });
    }

    /// Шапка: бренд, крошки и быстрые действия.
    fn bc_header(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::Panel::top("head")
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(14, 7)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("◆").size(FS_CARD_TITLE).color(ACCENT));
                    ui.label(
                        RichText::new("PWtool")
                            .size(FS_CARD_TITLE)
                            .strong()
                            .color(HEADING),
                    );
                    ui.add_space(8.0);
                    let (sep, _) =
                        ui.allocate_exact_size(Vec2::new(1.0, 18.0), egui::Sense::hover());
                    ui.painter().rect_filled(sep, 0.0, CARD_BORDER);
                    ui.add_space(8.0);
                    ui.label(RichText::new(self.tab.title()).small().color(MUTED));
                    if self.tab == Tab::Analysis {
                        ui.label(RichText::new("/").small().color(FAINT));
                        ui.label(
                            RichText::new(self.analysis_view.title())
                                .small()
                                .strong()
                                .color(TEXT),
                        );
                    }
                    ui.add_space(12.0);
                    if self.stop.is_some() {
                        let (dot, _) =
                            ui.allocate_exact_size(Vec2::splat(9.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 4.0, BAD);
                        ui.label(
                            RichText::new(Self::clock(self.capture_seconds()))
                                .monospace()
                                .strong()
                                .color(HEADING),
                        );
                        if ui
                            .small_button("■ стоп")
                            .on_hover_text("Остановить запись и запустить разбор")
                            .clicked()
                        {
                            if let Some(f) = &self.stop {
                                f.store(false, Ordering::SeqCst);
                            }
                            self.say("остановка записи ... разбор запустится автоматически");
                        }
                    } else if ui
                        .button(RichText::new("●  Запись").strong())
                        .on_hover_text("Начать запись трафика порта 29000")
                        .clicked()
                        && !self.busy
                    {
                        self.start_capture();
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let (dot, _) =
                            ui.allocate_exact_size(Vec2::new(9.0, 9.0), egui::Sense::hover());
                        ui.painter()
                            .circle_filled(dot.center(), 4.0, if self.busy { WARN } else { GOOD });
                        ui.add_space(8.0);
                        if ui.small_button("+").on_hover_text("Крупнее").clicked() {
                            self.zoom = (self.zoom + 0.1).min(1.3);
                            ctx.set_zoom_factor(self.zoom);
                        }
                        if ui
                            .small_button(format!("{}%", (self.zoom * 100.0).round() as i32))
                            .on_hover_text("Вернуть масштаб 100%")
                            .clicked()
                        {
                            self.zoom = 1.0;
                            ctx.set_zoom_factor(1.0);
                        }
                        if ui
                            .small_button("−")
                            .on_hover_text("Мельче — если окно не помещается")
                            .clicked()
                        {
                            self.zoom = (self.zoom - 0.1).max(0.7);
                            ctx.set_zoom_factor(self.zoom);
                        }
                        ui.add_space(8.0);
                        if ui
                            .small_button("⤓ инспект")
                            .on_hover_text("Снимок состояния окна в буфер и файлы")
                            .clicked()
                        {
                            self.take_snapshot(&ctx);
                        }
                        if ui
                            .small_button("⤓ PDF")
                            .on_hover_text("Снимок интерфейса сразу в PDF")
                            .clicked()
                        {
                            self.snapshot_pdf(&ctx);
                        }
                    });
                });
            });
    }

    /// Боковое меню разделов (сворачивается до значков).
    fn bc_nav(&mut self, ui: &mut egui::Ui, compact: bool) {
        let nav_w = if self.nav_collapsed {
            58.0
        } else if compact {
            210.0
        } else {
            238.0
        };
        egui::Panel::left("nav")
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(8, 8)),
            )
            .exact_size(nav_w)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if self.nav_collapsed {
                        if ui
                            .small_button("»")
                            .on_hover_text("Развернуть меню")
                            .clicked()
                        {
                            self.nav_collapsed = false;
                        }
                    } else {
                        ui.label(RichText::new("Разделы").size(FS_MICRO).color(FAINT));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .small_button("«")
                                .on_hover_text("Свернуть меню — таблицы станут шире")
                                .clicked()
                            {
                                self.nav_collapsed = true;
                            }
                        });
                    }
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .id_salt("nav_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let item_w = ui.available_width();
                        for (gi, (group, items)) in Self::nav_groups().iter().enumerate() {
                            if gi > 0 {
                                ui.add_space(12.0);
                            }
                            Self::nav_group_if(ui, group, self.nav_collapsed);
                            for it in items.iter() {
                                if Self::nav_item(
                                    ui,
                                    it.icon,
                                    it.title,
                                    it.hint,
                                    self.tab == it.tab,
                                    item_w,
                                    38.0,
                                    it.color,
                                ) {
                                    self.tab = it.tab;
                                }
                            }
                        }
                        ui.add_space(10.0);
                        if !self.nav_collapsed {
                            ui.separator();
                            ui.add_space(5.0);
                            Self::nav_group(ui, "Для участников");
                        }
                        let label = if self.nav_collapsed {
                            "◉"
                        } else {
                            "↗  Сборщик для участников"
                        };
                        let b = egui::Button::new(RichText::new(label).strong().color(ACCENT))
                            .fill(mix(CARD, ACCENT, 0.16))
                            .stroke(Stroke::new(1.0, CARD_BORDER))
                            .corner_radius(R_CTRL);
                        if ui
                            .add_sized(Vec2::new(item_w, 38.0), b)
                            .on_hover_text("Открыть простое окно записи для участника")
                            .clicked()
                        {
                            self.open_recorder();
                        }
                        if !self.nav_collapsed {
                            ui.add_space(14.0);
                            ui.separator();
                            ui.add_space(8.0);
                            Self::nav_group(ui, "Состояние");
                            let admin = self.pcap.admin;
                            let adapters =
                                self.pcap.devices.as_ref().map(|d| d.len()).unwrap_or(0);
                            Self::status_row(ui, "администратор", if admin { "есть" } else { "нет" },
                                if admin { GOOD } else { WARN });
                            Self::status_row(ui, "адаптеры", &adapters.to_string(),
                                if adapters > 0 { GOOD } else { WARN });
                            ui.add_space(8.0);
                            ui.label(
                                RichText::new(format!("PWtool {}", env!("CARGO_PKG_VERSION")))
                                    .size(FS_TINY)
                                    .color(FAINT),
                            );
                        }
                    });
            });
    }

    /// Левая панель на «Разборах»: у каждой страницы свой список, как в макете.
    ///
    /// Сводка и общие виды показывают записи, «Таблицы» — файлы таблиц,
    /// «Чат» — каналы, «События» — виды событий.
    fn bc_left_panel(&mut self, ui: &mut egui::Ui) {
        egui::Panel::left("analysis_who")
            .resizable(true)
            .default_size(300.0)
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(8, 8)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("analysis_who_scroll")
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.analysis_view {
                        AnalysisView::Tables => self.bc_tables_left(ui),
                        AnalysisView::Chat => self.bc_chat_left(ui),
                        AnalysisView::Events => self.bc_events_left(ui),
                        _ => {
                            self.bc_sessions_left(ui);
                            egui::CollapsingHeader::new("Действия")
                                .id_salt("bc_actions")
                                .show(ui, |ui| self.session_actions_ui(ui));
                        }
                    });
            });
    }

    /// Заголовок плоского списка в левой панели.
    fn bc_list_header(ui: &mut egui::Ui, title: &str) {
        ui.label(RichText::new(title).strong().color(HEADING));
        ui.add_space(3.0);
    }

    /// Плоская строка списка (как в макете: без рамки, активная подсвечена).
    fn bc_row(ui: &mut egui::Ui, text: &str, active: bool, height: f32) -> bool {
        let b = egui::Button::new(
            RichText::new(text)
                .small()
                .color(if active { HEADING } else { TEXT }),
        )
        .fill(if active {
            mix(TILE, ACCENT, 0.22)
        } else {
            Color32::TRANSPARENT
        })
        .stroke(Stroke::NONE)
        .corner_radius(R_CTRL);
        ui.add_sized([ui.available_width(), height], b).clicked()
    }

    /// Слева записи: компактный список или полная таблица.
    fn bc_sessions_left(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("Записи · {}", self.sessions.len()))
                    .strong()
                    .color(HEADING),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .selectable_label(self.analysis_list_table, "▤")
                    .on_hover_text("Полная таблица")
                    .clicked()
                {
                    self.analysis_list_table = true;
                }
                if ui
                    .selectable_label(!self.analysis_list_table, "☰")
                    .on_hover_text("Компактный список")
                    .clicked()
                {
                    self.analysis_list_table = false;
                }
            });
        });
        ui.add_space(4.0);
        if self.analysis_list_table {
            self.session_filters_ui(ui);
            self.session_table_ui(ui);
            return;
        }
        ui.add(
            egui::TextEdit::singleline(&mut self.session_filter)
                .hint_text("дата, время или путь")
                .desired_width(f32::INFINITY),
        );
        ui.checkbox(&mut self.session_only_decoded, "только расшифрованные");
        ui.add_space(4.0);
        let query = self.session_filter.trim().to_lowercase();
        let from = self.session_from.trim().to_string();
        let to = self.session_to.trim().to_string();
        let visible: Vec<usize> = self
            .sessions
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                if self.session_only_decoded && !s.contents.is_decoded() {
                    return false;
                }
                let day = s.name.get(..10).unwrap_or("");
                if !from.is_empty() && day < from.as_str() {
                    return false;
                }
                if !to.is_empty() && day > to.as_str() {
                    return false;
                }
                query.is_empty()
                    || format!("{} {}", s.title(), s.dir.display())
                        .to_lowercase()
                        .contains(&query)
            })
            .map(|(i, _)| i)
            .collect();
        let mut pick = None;
        egui::ScrollArea::vertical()
            .id_salt("bc_sessions")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for i in visible {
                    let selected = self.session_sel == Some(i);
                    let s = &self.sessions[i];
                    let text = format!(
                        "{}\n{} · {}",
                        s.title(),
                        s.contents.state(),
                        fmt::bytes(s.size)
                    );
                    if Self::bc_row(ui, &text, selected, 36.0) {
                        pick = Some(i);
                    }
                }
            });
        if let Some(i) = pick {
            self.select_session(i);
        }
    }

    /// Слева файлы таблиц текущей записи.
    fn bc_tables_left(&mut self, ui: &mut egui::Ui) {
        let files = self.table_files.clone();
        let active = self.table_path.clone();
        let mut pick = None;
        Self::bc_list_header(ui, &format!("Таблицы · {}", files.len()));
        egui::ScrollArea::vertical()
            .id_salt("bc_tables_left")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for path in &files {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| path.display().to_string());
                    if Self::bc_row(ui, &name, active.as_ref() == Some(path), 24.0) {
                        pick = Some(path.clone());
                    }
                }
            });
        if let Some(p) = pick {
            self.open_table_in(p);
        }
    }

    /// Слева каналы чата.
    fn bc_chat_left(&mut self, ui: &mut egui::Ui) {
        let pairs = self.chat.as_ref().map(|l| l.channels()).unwrap_or_default();
        let aliases = self.chat_aliases.clone();
        let mut current = self.chat_channel.clone();
        Self::bc_list_header(ui, "Каналы");
        egui::ScrollArea::vertical()
            .id_salt("bc_chat_left")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if Self::bc_row(ui, "Все каналы", current == "все", 24.0) {
                    current = "все".into();
                }
                for (kind, id) in &pairs {
                    let label = chat::channel_label(kind, id, &aliases);
                    let key = format!("{}|{}", kind, id);
                    if Self::bc_row(ui, &label, current == key, 24.0) {
                        current = key;
                    }
                }
            });
        if current != self.chat_channel {
            self.chat_channel = current;
            self.fill_chat_grid();
        }
    }

    /// Слева виды событий.
    fn bc_events_left(&mut self, ui: &mut egui::Ui) {
        let kinds = [events::Kind::Hit, events::Kind::Chat, events::Kind::Zone];
        let mut current = self.events_filter;
        Self::bc_list_header(ui, "Виды событий");
        if Self::bc_row(ui, "Все", current.is_none(), 24.0) {
            current = None;
        }
        for k in kinds {
            if Self::bc_row(ui, k.title(), current == Some(k), 24.0) {
                current = Some(k);
            }
        }
        self.events_filter = current;
    }

    /// Нижняя полоса состояния.
    fn bc_status(&mut self, ui: &mut egui::Ui) {
        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(NAV)
                    .inner_margin(egui::Margin::symmetric(14, 3)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let last = self
                        .log
                        .last()
                        .map(String::as_str)
                        .unwrap_or("готов к работе");
                    let (dot, _) =
                        ui.allocate_exact_size(Vec2::new(9.0, 9.0), egui::Sense::hover());
                    ui.painter()
                        .circle_filled(dot.center(), 4.0, if self.busy { WARN } else { GOOD });
                    ui.add(
                        egui::Label::new(RichText::new(last).small().color(MUTED)).truncate(),
                    )
                    .on_hover_text(last);
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        Self::pill(ui, if self.busy { "работает" } else { "готов" },
                            if self.busy { WARN } else { GOOD });
                        ui.add_space(8.0);
                        ui.label(
                            RichText::new(format!(
                                "{} записей · {} персонажей",
                                self.sessions.len(),
                                self.database.characters.len()
                            ))
                            .small()
                            .color(FAINT),
                        );
                    });
                });
            });
    }

    /// «Разборы» в раскладке BC: список записей уже в левой панели.
    fn bc_analysis(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let (icon, hint) = if self.analysis_list_collapsed {
                ("☰", "Развернуть список записей")
            } else {
                ("«", "Свернуть список записей")
            };
            if ui.small_button(icon).on_hover_text(hint).clicked() {
                self.analysis_list_collapsed = !self.analysis_list_collapsed;
            }
            if let Some(s) = self.session_sel.and_then(|i| self.sessions.get(i)) {
                ui.label(RichText::new(s.title()).small().color(MUTED));
            }
        });
        ui.add_space(4.0);
        self.analysis_tabs_and_content(ui);
    }

    /// Обзор: что умеет программа, плитками и карточками.
    fn bc_overview(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "⌂",
            "Обзор",
            "Все возможности программы на одной странице.",
        );
        let sessions = self.sessions.len().to_string();
        let chars = self.database.characters.len().to_string();
        let guilds = self.database.guilds.len().to_string();
        let reports = self.saved.len().to_string();
        Self::tiles_row(
            ui,
            &[
                (&sessions, "записей", ACCENT),
                (&chars, "персонажей", GOOD),
                (&guilds, "гильдий", WARN),
                (&reports, "сохранённых отчётов", ACCENT_2),
            ],
        );
        let mut tab = self.tab;
        let mut view = self.analysis_view;
        let mut clicked: Option<(Tab, AnalysisView)> = None;
        Self::card(ui, "Что можно сделать", |ui| {
            ui.horizontal_wrapped(|ui| {
                if Self::feature_card(ui, "◉", "Захват", "Записать трафик игры и сразу его разобрать",
                    Tab::Capture, None, &mut tab, &mut view) { clicked = Some((Tab::Capture, view)); }
                if Self::feature_card(ui, "✧", "Расшифровка", "pcap/pcapng, ключи, восстановление",
                    Tab::Analyze, None, &mut tab, &mut view) { clicked = Some((Tab::Analyze, view)); }
                if Self::feature_card(ui, "▧", "Разборы", "Любой разбор выбранной записи",
                    Tab::Analysis, Some(AnalysisView::Summary), &mut tab, &mut view) { clicked = Some((Tab::Analysis, view)); }
                if Self::feature_card(ui, "◈", "База", "Накопленные данные и происхождение значений",
                    Tab::Base, None, &mut tab, &mut view) { clicked = Some((Tab::Base, view)); }
                if Self::feature_card(ui, "▦", "Игровые ресурсы", "Атласы иконок и справочники",
                    Tab::GameAssets, None, &mut tab, &mut view) { clicked = Some((Tab::GameAssets, view)); }
                if Self::feature_card(ui, "⚙", "Настройки", "Окно, трей, масштаб, пути",
                    Tab::Settings, None, &mut tab, &mut view) { clicked = Some((Tab::Settings, view)); }
            });
        });
        if let Some((t, v)) = clicked {
            self.tab = t;
            self.analysis_view = v;
        }
    }

    /// Настройки в стиле BC: одна колонка, разделы, сохранение сразу.
    fn bc_settings(&mut self, ui: &mut egui::Ui) {
        Self::screen_header(
            ui,
            "⚙",
            "Настройки",
            "Окно, трей, таблицы и пути. Изменения сохраняются сразу.",
        );
        Self::card(ui, "Окно и трей", |ui| {
            let mut changed = false;
            changed |= ui
                .checkbox(
                    &mut self.close_to_tray,
                    "При закрытии окна сворачиваться в трей, а не выходить",
                )
                .changed();
            if changed {
                if let Err(e) =
                    workspace::write_setting("window", "close_to_tray", self.close_to_tray)
                {
                    self.say(format!("не удалось сохранить настройку: {}", e));
                } else {
                    self.say(format!(
                        "закрытие окна: {}",
                        if self.close_to_tray { "сворачивать в трей" } else { "выходить" }
                    ));
                }
            }
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!(
                    "Вернуть окно: {} · повторный запуск · значок в трее.",
                    self.tray.hotkey_text()
                ))
                .small()
                .color(MUTED),
            );
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Свернуть в трей сейчас").clicked() {
                    let ctx = ui.ctx();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
                    self.hidden = true;
                    self.tray.notify(&format!(
                        "PWtool в трее. {} — открыть окно.",
                        self.tray.hotkey_text()
                    ));
                }
                if ui.button("Вернуть окно").clicked() {
                    self.tray.request_restore();
                }
            });
        });
        Self::card(ui, "Таблицы и масштаб", |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Масштаб:").small().color(MUTED));
                let mut zoom = self.zoom;
                if ui.add(egui::Slider::new(&mut zoom, 0.7..=1.3).text("×")).changed() {
                    self.zoom = zoom;
                    ui.ctx().set_zoom_factor(zoom);
                }
                if ui.small_button("100%").clicked() {
                    self.zoom = 1.0;
                    ui.ctx().set_zoom_factor(1.0);
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Раскладка колонок сохраняется отдельно для каждой таблицы (table_layout.ini).",
                )
                .small()
                .color(MUTED),
            );
        });
        Self::card(ui, "Пути и данные", |ui| {
            let places: [(&str, PathBuf); 5] = [
                ("Настройки", workspace::settings_dir()),
                ("Таблицы", workspace::tables_dir()),
                ("Отчёты", workspace::reports_dir()),
                ("Записи", workspace::recordings()),
                ("База", db::ensure_dir()),
            ];
            egui::Grid::new("settings_paths")
                .num_columns(3)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    for (name, path) in &places {
                        ui.label(RichText::new(*name).small().strong().color(MUTED));
                        ui.add(
                            egui::Label::new(
                                RichText::new(path.display().to_string()).small().color(FAINT),
                            )
                            .truncate(),
                        )
                        .on_hover_text(path.display().to_string());
                        if ui.small_button("открыть").clicked() {
                            match actions::open_folder(path) {
                                Ok(()) => self.say(format!("открыта папка «{}»", name)),
                                Err(e) => self.say(format!("не удалось открыть: {}", e)),
                            }
                        }
                        ui.end_row();
                    }
                });
        });
        Self::card(ui, "О программе", |ui| {
            ui.label(
                RichText::new(format!(
                    "PWtool {} · перехват и расшифровка Perfect World, таблицы, история гильдии, разбор боя.",
                    env!("CARGO_PKG_VERSION")
                ))
                .small(),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Корень проекта: {}", workspace::root_text()))
                    .small()
                    .color(MUTED),
            );
            ui.add_space(4.0);
            if ui.small_button("открыть корень проекта").clicked() {
                match actions::open_folder(&workspace::root()) {
                    Ok(()) => self.say("открыт корень проекта"),
                    Err(e) => self.say(format!("не удалось открыть: {}", e)),
                }
            }
        });
    }
}
