// Графический интерфейс: три шага — перехват, расшифровка, таблица.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

use eframe::egui::{self, Color32, RichText, Stroke};

use crate::{actions, history, monitor};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Capture,
    Analyze,
    Table,
}

enum Job {
    Capture(actions::CaptureStats, String),
    Analyze {
        lines: Vec<String>,
        info: String,
        dir: PathBuf,
        saved: Option<history::Saved>,
    },
    Error(String),
}

pub fn run() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1180.0, 820.0])
            .with_min_inner_size([880.0, 600.0])
            .with_title("PWtool — Perfect World"),
        ..Default::default()
    };
    eframe::run_native(
        "PWtool",
        options,
        Box::new(|cc| {
            let mut visuals = egui::Visuals::dark();
            visuals.panel_fill = Color32::from_rgb(17, 19, 25);
            visuals.window_fill = Color32::from_rgb(24, 27, 35);
            visuals.extreme_bg_color = Color32::from_rgb(12, 14, 19);
            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(25, 28, 36);
            visuals.widgets.inactive.bg_fill = Color32::from_rgb(39, 44, 56);
            visuals.widgets.hovered.bg_fill = Color32::from_rgb(53, 61, 77);
            visuals.widgets.active.bg_fill = Color32::from_rgb(58, 100, 162);
            visuals.selection.bg_fill = Color32::from_rgb(45, 90, 150);
            visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, Color32::from_rgb(65, 73, 90));
            cc.egui_ctx.set_visuals(visuals);
            cc.egui_ctx.style_mut_of(egui::Theme::Dark, |s| {
                s.text_styles.insert(
                    egui::TextStyle::Body,
                    egui::FontId::proportional(14.0),
                );
                s.text_styles.insert(
                    egui::TextStyle::Heading,
                    egui::FontId::proportional(20.0),
                );
            });
            Ok(Box::new(App::new()) as Box<dyn eframe::App>)
        }),
    )
    .map_err(|e| e.to_string())
}

struct App {
    tab: Tab,
    devices: Vec<String>,
    dev_idx: usize,
    capture_file: String,
    pcap_file: String,
    out_dir: String,
    stop: Option<Arc<AtomicBool>>,
    rx: Option<Receiver<Job>>,
    monitor_rx: Option<Receiver<Vec<monitor::DevStats>>>,
    dev_stats: Vec<monitor::DevStats>,
    monitor_stop: Arc<AtomicBool>,
    busy: bool,
    log: Vec<String>,
    header: Vec<String>,
    rows: Vec<Vec<String>>,
    filter: String,
    sort_col: Option<usize>,
    sort_desc: bool,
    saved: Vec<history::Saved>,
    selected: Option<usize>,
    table_files: Vec<PathBuf>,
    table_idx: usize,
    table_path: Option<PathBuf>,
}

impl App {
    fn new() -> Self {
        let (devices, log) = match actions::device_list() {
            Ok(d) => (d, Vec::new()),
            Err(e) => (Vec::new(), vec![format!("адаптеры: {}", e)]),
        };
        // По умолчанию берем реальный адаптер, а не виртуальный Miniport.
        let dev_idx = devices
            .iter()
            .position(|d| {
                let s = d.to_lowercase();
                (s.contains("wi-fi") || s.contains("ethernet") || s.contains("realtek"))
                    && !s.contains("virtual")
                    && !s.contains("miniport")
            })
            .unwrap_or(0);
        let saved = history::list();
        let selected = if saved.is_empty() { None } else { Some(0) };
        let (header, rows) = saved
            .first()
            .map(|s| (s.header.clone(), s.data.clone()))
            .unwrap_or_default();
        let first_dir = saved.first().map(|s| s.dir.clone());
        let mut app = Self {
            tab: Tab::Capture,
            devices,
            dev_idx,
            capture_file: actions::default_capture_name(),
            pcap_file: String::new(),
            out_dir: "result".into(),
            stop: None,
            rx: None,
            monitor_rx: None,
            dev_stats: Vec::new(),
            monitor_stop: Arc::new(AtomicBool::new(true)),
            busy: false,
            log,
            header,
            rows,
            filter: String::new(),
            sort_col: None,
            sort_desc: true,
            saved,
            selected,
            table_files: Vec::new(),
            table_idx: 0,
            table_path: None,
        };
        if let Some(dir) = first_dir {
            app.load_table_files(&dir, "clan.csv");
        }
        app.start_monitor();
        app
    }

    fn start_monitor(&mut self) {
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(true));
        if let Ok(devs) = actions::raw_devices() {
            monitor::spawn(devs, tx, stop.clone());
            self.monitor_rx = Some(rx);
            self.monitor_stop = stop;
        }
    }

    fn say(&mut self, s: impl Into<String>) {
        self.log.push(s.into());
        if self.log.len() > 200 {
            self.log.remove(0);
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if let Some(rx) = &self.monitor_rx {
            match rx.try_recv() {
                Ok(stats) => {
                    self.dev_stats = stats;
                    ctx.request_repaint_after(Duration::from_millis(250));
                }
                Err(TryRecvError::Disconnected) => self.monitor_rx = None,
                Err(TryRecvError::Empty) => {}
            }
        }
        let Some(rx) = &self.rx else { return };
        match rx.try_recv() {
            Ok(Job::Capture(s, path)) => {
                self.stop = None;
                self.busy = false;
                // Следующая запись не должна перезаписать предыдущий .pcap.
                self.capture_file = actions::default_capture_name();
                let verdict = if s.syn > 0 {
                    "SYN есть — рукопожатие поймано"
                } else {
                    "SYN нет — нужен ключ из keys.txt"
                };
                self.say(format!(
                    "готово: {} пакетов (GNET {}, SYN {}, {} КБ) -> {}. {}",
                    s.packets, s.gnet, s.syn, s.bytes / 1024, path, verdict
                ));
            }
            Ok(Job::Analyze { lines, info, dir, saved }) => {
                self.busy = false;
                for l in lines {
                    self.say(l);
                }
                self.say("--- ключи и статистика ---");
                for l in info.lines() {
                    self.say(l.to_string());
                }
                if let Some(s) = saved {
                    self.say(format!("сохранено: {} ({})", s.dir.display(), s.saved));
                    self.saved.insert(0, s);
                    self.selected = Some(0);
                }
                self.load_table_files(&dir, "clan.csv");
                if !self.rows.is_empty() {
                    self.tab = Tab::Table;
                }
            }
            Ok(Job::Error(e)) => {
                self.busy = false;
                self.stop = None;
                self.say(format!("ошибка: {}", e));
            }
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(Duration::from_millis(120));
            }
            Err(TryRecvError::Disconnected) => {
                self.busy = false;
                self.rx = None;
            }
        }
    }

    fn start_capture(&mut self) {
        let path = PathBuf::from(&self.capture_file);
        let label = self.capture_file.clone();
        let (tx, rx) = mpsc::channel();
        let flag = Arc::new(AtomicBool::new(true));
        let worker = flag.clone();
        let dev = self.dev_idx;
        self.stop = Some(flag);
        self.rx = Some(rx);
        self.busy = true;
        self.say(format!("запись в {} ...", path.display()));
        std::thread::spawn(move || {
            match actions::capture(&path, Some(dev), worker) {
                Ok(n) => {
                    let _ = tx.send(Job::Capture(n, label));
                }
                Err(e) => {
                    let _ = tx.send(Job::Error(e));
                }
            }
        });
    }

    fn start_analyze(&mut self) {
        let pcap = PathBuf::from(&self.pcap_file);
        let dir = PathBuf::from(&self.out_dir);
        let cfg = actions::config_path();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        self.busy = true;
        self.say(format!("разбор {} ...", pcap.display()));
        std::thread::spawn(move || {
            let job = (|| -> Result<Job, String> {
                let (dec, seen, count) = actions::decode_file(&pcap, &dir)?;
                let mut lines = vec![format!("пакетов GNET: {} в {} соединениях", seen, count)];
                lines.extend(actions::make_tables(&dir, &cfg, &dec)?);
                let saved = history::save_dir(&pcap, &dir).ok().flatten();
                Ok(Job::Analyze { lines, info: dec.info, dir, saved })
            })();
            let _ = tx.send(job.unwrap_or_else(Job::Error));
        });
    }

    fn visible_rows(&self) -> Vec<Vec<String>> {
        let needle = self.filter.to_lowercase();
        let mut out: Vec<Vec<String>> = self
            .rows
            .iter()
            .filter(|r| {
                needle.is_empty()
                    || r.iter().any(|c| c.to_lowercase().contains(&needle))
            })
            .cloned()
            .collect();
        if let Some(col) = self.sort_col {
            out.sort_by(|a, b| {
                let x = a.get(col).map(String::as_str).unwrap_or("");
                let y = b.get(col).map(String::as_str).unwrap_or("");
                let ord = match (x.parse::<f64>(), y.parse::<f64>()) {
                    (Ok(n), Ok(m)) => n.partial_cmp(&m).unwrap_or(std::cmp::Ordering::Equal),
                    _ => x.cmp(y),
                };
                if self.sort_desc { ord.reverse() } else { ord }
            });
        }
        out
    }

    fn load_table_files(&mut self, dir: &Path, prefer: &str) {
        let mut files: Vec<PathBuf> = fs::read_dir(dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some("csv"))
            .collect();
        files.sort();
        if let Some(i) = files.iter().position(|p| {
            p.file_name().and_then(|x| x.to_str()) == Some(prefer)
        }) {
            let p = files.remove(i);
            files.insert(0, p);
        }
        self.table_files = files;
        self.show_table(0);
    }

    fn show_table(&mut self, idx: usize) {
        self.table_idx = idx;
        self.table_path = None;
        self.header.clear();
        self.rows.clear();
        if let Some(p) = self.table_files.get(idx).cloned() {
            match actions::read_csv(&p) {
                Ok((header, rows)) => {
                    self.header = header;
                    self.rows = rows;
                    self.table_path = Some(p);
                }
                Err(e) => self.say(format!("ошибка чтения {}: {}", p.display(), e)),
            }
        }
        self.filter.clear();
        self.sort_col = None;
    }

    fn open_table_file(&mut self) {
        let Some(path) = self.table_path.clone() else {
            self.say("нет файла таблицы");
            return;
        };
        #[cfg(windows)]
        let result = std::process::Command::new("explorer").arg(&path).spawn();
        #[cfg(not(windows))]
        let result = std::process::Command::new("xdg-open").arg(&path).spawn();
        match result {
            Ok(_) => self.say(format!("открыт файл: {}", path.display())),
            Err(e) => self.say(format!("не удалось открыть: {}", e)),
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx();
        self.poll(ctx);

        egui::Panel::top("head").show(ui, |ui| {
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("PWtool").heading().color(Color32::from_rgb(120, 190, 255)));
                ui.label(RichText::new("перехват и таблицы Perfect World").color(Color32::GRAY));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let dot = if self.busy { Color32::from_rgb(255, 190, 80) } else { Color32::from_rgb(90, 200, 130) };
                    ui.colored_label(dot, if self.busy { "работает" } else { "готов" });
                });
            });
            ui.add_space(12.0);
        });

        egui::Panel::left("nav").exact_size(196.0).show(ui, |ui| {
            ui.add_space(18.0);
            ui.label(RichText::new("ШАГИ").small().color(Color32::GRAY));
            ui.add_space(8.0);
            for (n, tab, text) in [
                (1, Tab::Capture, "Перехват"),
                (2, Tab::Analyze, "Расшифровка"),
                (3, Tab::Table, "Таблица"),
            ] {
                let active = self.tab == tab;
                let btn = egui::Button::new(
                    RichText::new(format!("{}   {}", n, text)).strong(),
                )
                .fill(if active {
                    Color32::from_rgb(45, 90, 150)
                } else {
                    Color32::from_rgb(32, 36, 46)
                });
                if ui.add_sized([172.0, 42.0], btn).clicked() {
                    self.tab = tab;
                }
                ui.add_space(6.0);
            }
            ui.add_space(20.0);
            ui.separator();
            ui.add_space(10.0);
            ui.label(RichText::new("Совет").strong().color(Color32::from_rgb(120, 190, 255)));
            ui.label(RichText::new("Первый раз — запись до входа в игру. Потом ключ берётся из keys.txt и перезаходить не нужно.").small().color(Color32::GRAY));
        });

        egui::Panel::bottom("status").show(ui, |ui| {
            ui.add_space(6.0);
            let last = self.log.last().map(String::as_str).unwrap_or("готов к работе");
            ui.label(RichText::new(last).small().color(Color32::from_rgb(180, 190, 205)));
            ui.add_space(6.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.add_space(14.0);
                match self.tab {
                    Tab::Capture => self.capture_ui(ui),
                    Tab::Analyze => self.analyze_ui(ui),
                    Tab::Table => self.table_ui(ui),
                }
                ui.add_space(20.0);
            });
        });
    }
}

impl App {
    fn card(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
        egui::Frame::new()
            .fill(Color32::from_rgb(24, 27, 35))
            .corner_radius(10.0)
            .inner_margin(16.0)
            .stroke(Stroke::new(1.0, Color32::from_rgb(48, 54, 68)))
            .show(ui, |ui| {
                ui.label(RichText::new(title).heading());
                ui.add_space(10.0);
                body(ui);
            });
        ui.add_space(14.0);
    }

    fn capture_ui(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "1. Перехват трафика", |ui| {
            ui.label("Выберите сетевой адаптер и имя файла. Запись захватывает только порт 29000.");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label("Адаптер:");
                egui::ComboBox::from_id_salt("dev")
                    .width(430.0)
                    .selected_text(
                        self.devices
                            .get(self.dev_idx)
                            .cloned()
                            .unwrap_or_else(|| "не найден".into()),
                    )
                    .show_ui(ui, |ui| {
                        for (i, d) in self.devices.iter().enumerate() {
                            ui.selectable_value(&mut self.dev_idx, i, d);
                        }
                    });
                if ui.button("обновить").clicked() {
                    match actions::device_list() {
                        Ok(d) => {
                            self.devices = d;
                            self.dev_idx = 0;
                            self.say("список адаптеров обновлён");
                            self.start_monitor();
                        }
                        Err(e) => self.say(format!("адаптеры: {}", e)),
                    }
                }
            });
            ui.add_space(4.0);
            ui.label(
                RichText::new("Номера адаптеров совпадают с командой pwtool devices. Если нужного нет — запустите от имени администратора и нажмите «обновить».")
                    .small()
                    .color(Color32::GRAY),
            );
            ui.add_space(8.0);
            ui.label(RichText::new("Активность адаптеров прямо сейчас (обновляется само):").small());
            ui.label(
                RichText::new("GNET — пакеты игры, SYN — рукопожатие. Нужен адаптер, у которого растёт GNET.")
                    .small()
                    .color(Color32::GRAY),
            );
            egui::Grid::new("dev_stats").striped(true).show(ui, |ui| {
                ui.label(RichText::new("адаптер").small());
                ui.label(RichText::new("пакетов").small());
                ui.label(RichText::new("GNET").small());
                ui.label(RichText::new("SYN").small());
                ui.label(RichText::new("данных").small());
                ui.end_row();
                for (i, d) in self.devices.iter().enumerate() {
                    let st = self.dev_stats.get(i).cloned().unwrap_or_default();
                    let mut name = if d.len() > 52 { format!("{}...", &d[..52]) } else { d.clone() };
                    if !st.error.is_empty() {
                        name.push_str(" (нет доступа)");
                    }
                    let color = if i == self.dev_idx {
                        Color32::from_rgb(120, 190, 255)
                    } else if st.gnet > 0 {
                        Color32::from_rgb(120, 220, 150)
                    } else {
                        Color32::GRAY
                    };
                    ui.label(RichText::new(name).small().color(color));
                    ui.label(RichText::new(st.total.to_string()).small());
                    ui.label(RichText::new(st.gnet.to_string()).small().color(if st.gnet > 0 { Color32::from_rgb(120, 220, 150) } else { Color32::GRAY }));
                    ui.label(RichText::new(st.syn.to_string()).small().color(if st.syn > 0 { Color32::from_rgb(120, 220, 150) } else { Color32::GRAY }));
                    ui.label(RichText::new(format!("{} КБ", st.bytes / 1024)).small());
                    ui.end_row();
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Файл:");
                ui.add_sized([380.0, 24.0], egui::TextEdit::singleline(&mut self.capture_file));
            });
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                if self.stop.is_none() {
                    let b = egui::Button::new(RichText::new("● Начать запись").strong())
                        .fill(Color32::from_rgb(46, 120, 90));
                    if ui.add_enabled(!self.busy, b).clicked() {
                        self.start_capture();
                    }
                } else {
                    let b = egui::Button::new(RichText::new("■ Остановить").strong())
                        .fill(Color32::from_rgb(160, 65, 65));
                    if ui.add(b).clicked() {
                        if let Some(f) = &self.stop {
                            f.store(false, Ordering::SeqCst);
                        }
                        self.say("остановка записи ...");
                    }
                }
                ui.label(RichText::new("затем откройте окно клана в игре (G)").small().color(Color32::GRAY));
            });
            ui.add_space(12.0);
            ui.label(
                RichText::new("Первый раз запускайте запись на экране входа, ДО нажатия «Войти в игру». После удачной расшифровки ключ сохраняется в keys.txt: новые записи того же сеанса расшифровываются без рукопожатия. Если вы вышли и вошли заново — нужна новая запись с рукопожатием.")
                    .small()
                    .color(Color32::from_rgb(255, 190, 110)),
            );
        });
        self.log_ui(ui);
    }

    fn analyze_ui(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "2. Расшифровка", |ui| {
            ui.label("Укажите сохранённый .pcap/.pcapng и папку для результата.");
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.add_sized([120.0, 24.0], egui::TextEdit::singleline(&mut self.pcap_file).hint_text("файл записи"));
                if ui.button("выбрать ...").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .add_filter("Захват", &["pcap", "pcapng"])
                        .pick_file()
                    {
                        self.pcap_file = p.to_string_lossy().into_owned();
                        if self.out_dir == "result" {
                            let mut d = p;
                            d.set_extension("");
                            self.out_dir = format!("{}_result", d.file_name().unwrap_or_default().to_string_lossy());
                        }
                    }
                }
            });
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.add_sized([120.0, 24.0], egui::TextEdit::singleline(&mut self.out_dir).hint_text("папка результата"));
                if ui.button("папка ...").clicked() {
                    if let Some(d) = rfd::FileDialog::new().pick_folder() {
                        self.out_dir = d.to_string_lossy().into_owned();
                    }
                }
            });
            ui.add_space(14.0);
            let b = egui::Button::new(RichText::new("Расшифровать и собрать таблицы").strong())
                .fill(Color32::from_rgb(46, 100, 160));
            if ui.add_enabled(!self.busy && !self.pcap_file.is_empty(), b).clicked() {
                self.start_analyze();
            }
        });
        self.log_ui(ui);
    }

    fn table_ui(&mut self, ui: &mut egui::Ui) {
        Self::card(ui, "Сохранённые таблицы", |ui| {
            let labels: Vec<String> = self.saved.iter().map(|s| s.label.clone()).collect();
            if labels.is_empty() {
                ui.label("Сохранённых таблиц пока нет — расшифруйте запись на шаге 2.");
            } else {
                let mut sel = self.selected.unwrap_or(0).min(labels.len() - 1);
                let before = sel;
                egui::ComboBox::from_id_salt("saved_table")
                    .width(370.0)
                    .selected_text(&labels[sel])
                    .show_ui(ui, |ui| {
                        for (i, l) in labels.iter().enumerate() {
                            ui.selectable_value(&mut sel, i, l);
                        }
                    });
                if sel != before {
                    self.selected = Some(sel);
                    if let Some(s) = self.saved.get(sel) {
                        let dir = s.dir.clone();
                        let header = s.header.clone();
                        let data = s.data.clone();
                        self.load_table_files(&dir, "clan.csv");
                        if self.table_files.is_empty() {
                            self.header = header;
                            self.rows = data;
                        }
                    }
                }
                if let Some(s) = self.saved.get(sel) {
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("Дата сохранения: {}", s.saved)).small());
                    ui.label(RichText::new(format!("Строк: {}", s.rows_count)).small());
                    ui.label(
                        RichText::new(format!("Источник: {}", s.source))
                            .small()
                            .color(Color32::GRAY),
                    );
                    ui.label(
                        RichText::new(format!("Папка: {}", s.dir.display()))
                            .small()
                            .color(Color32::GRAY),
                    );
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Сохранить текущую таблицу").clicked() {
                    let src = self
                        .selected
                        .and_then(|i| self.saved.get(i))
                        .map(|s| PathBuf::from(&s.source))
                        .unwrap_or_else(|| PathBuf::from(&self.pcap_file));
                    let name = self
                        .table_path
                        .as_ref()
                        .and_then(|p| p.file_stem())
                        .and_then(|s| s.to_str())
                        .unwrap_or("clan")
                        .to_string();
                    let header = self.header.clone();
                    let rows = self.rows.clone();
                    match history::save_rows(&src, &name, &header, &rows, None) {
                        Ok(s) => {
                            self.say(format!("сохранено: {} ({})", s.dir.display(), s.saved));
                            self.saved.insert(0, s);
                            self.selected = Some(0);
                        }
                        Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                    }
                }
                if ui.button("Открыть папку сохранения").clicked() {
                    let _ = std::process::Command::new("explorer")
                        .arg(history::folder())
                        .spawn();
                }
            });
        });
        Self::card(ui, "3. Таблица", |ui| {
            ui.horizontal(|ui| {
                ui.label("Таблица:");
                let names: Vec<String> = self
                    .table_files
                    .iter()
                    .map(|p| {
                        p.file_name()
                            .and_then(|s| s.to_str())
                            .unwrap_or("?")
                            .to_string()
                    })
                    .collect();
                if names.is_empty() {
                    ui.label("нет CSV — расшифруйте запись на шаге 2");
                } else {
                    let mut picked = self.table_idx.min(names.len() - 1);
                    egui::ComboBox::from_id_salt("table_file")
                        .width(200.0)
                        .selected_text(&names[picked])
                        .show_ui(ui, |ui| {
                            for (i, n) in names.iter().enumerate() {
                                ui.selectable_value(&mut picked, i, n);
                            }
                        });
                    if picked != self.table_idx {
                        self.show_table(picked);
                    }
                }
                if ui.button("Открыть файл").clicked() {
                    self.open_table_file();
                }
            });
            ui.horizontal(|ui| {
                ui.label("Поиск:");
                ui.add_sized([260.0, 24.0], egui::TextEdit::singleline(&mut self.filter).hint_text("ник, титул ..."));
                ui.label(RichText::new(format!("строк: {}", self.rows.len())).color(Color32::GRAY));
                if ui.button("сохранить CSV копию").clicked() {
                    let name = self
                        .table_path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .and_then(|s| s.to_str())
                        .unwrap_or("clan.csv")
                        .to_string();
                    if let Some(path) = rfd::FileDialog::new()
                        .set_file_name(&name)
                        .save_file()
                    {
                        let src = self.table_path.clone();
                        match src {
                            Some(s) => match fs::copy(&s, &path) {
                                Ok(_) => self.say(format!("сохранено: {}", path.display())),
                                Err(e) => self.say(format!("ошибка сохранения: {}", e)),
                            },
                            None => self.say("нет результата для сохранения"),
                        }
                    }
                }
            });
            ui.add_space(10.0);
            if self.rows.is_empty() {
                ui.label("Пока нет данных. Запустите расшифровку на шаге 2.");
            } else {
                let rows = self.visible_rows();
                egui::ScrollArea::vertical().max_height(520.0).show(ui, |ui| {
                    egui::Grid::new("clan_grid").striped(true).spacing([10.0, 4.0]).show(ui, |ui| {
                        for (i, h) in self.header.iter().enumerate() {
                            let mark = if self.sort_col == Some(i) {
                                if self.sort_desc { " ▼" } else { " ▲" }
                            } else {
                                ""
                            };
                            if ui.button(RichText::new(format!("{}{}", h, mark)).strong()).clicked() {
                                if self.sort_col == Some(i) {
                                    self.sort_desc = !self.sort_desc;
                                } else {
                                    self.sort_col = Some(i);
                                    self.sort_desc = true;
                                }
                            }
                        }
                        ui.end_row();
                        for r in rows {
                            for c in r {
                                ui.label(c);
                            }
                            ui.end_row();
                        }
                    });
                });
                ui.add_space(6.0);
                ui.label(RichText::new("Нажмите на заголовок столбца, чтобы отсортировать.").small().color(Color32::GRAY));
            }
        });
    }

    fn log_ui(&mut self, ui: &mut egui::Ui) {
        if self.log.is_empty() {
            return;
        }
        Self::card(ui, "Журнал", |ui| {
            egui::ScrollArea::vertical().max_height(150.0).stick_to_bottom(true).show(ui, |ui| {
                for l in &self.log {
                    ui.label(RichText::new(l).small().monospace());
                }
            });
        });
    }
}
