//! Упрощённый режим для людей, которые только собирают записи для автора PWtool.
//!
//! Запуск: `pwtool recorder`. Создаёт пакет из исходного pcap и заполненной
//! пользователем карточки; расшифровка остаётся в основной программе автора.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;

use eframe::egui::{self, RichText};

use crate::{actions, theme, time, workspace};

const WINDOW_TITLE: &str = "PWtool — сбор записи";
const OUTPUT_DIR: &str = "Записи для отправки";

const APP_BG: egui::Color32 = theme::RECORDER_BG;
const APP_SURFACE: egui::Color32 = theme::RECORDER_SURFACE;
const APP_TILE: egui::Color32 = theme::RECORDER_TILE;
const APP_BORDER: egui::Color32 = theme::RECORDER_BORDER;
const APP_ACCENT: egui::Color32 = theme::RECORDER_ACCENT;
const APP_ACCENT_2: egui::Color32 = theme::RECORDER_ACCENT_2;
const APP_TEXT: egui::Color32 = theme::RECORDER_TEXT;
const APP_MUTED: egui::Color32 = theme::RECORDER_MUTED;
const APP_GOOD: egui::Color32 = theme::RECORDER_GOOD;
const APP_WARN: egui::Color32 = theme::RECORDER_WARN;

#[derive(Clone, Copy, Default)]
struct RecorderStats {
    packets: usize,
    gnet: usize,
    syn: usize,
    incoming: usize,
    outgoing: usize,
    bytes: usize,
    connections: usize,
    handshakes: usize,
    keys: usize,
    decoded: usize,
}

struct CaptureOutcome {
    stats: RecorderStats,
    key_count: usize,
}

enum RecorderMessage {
    Progress(RecorderStats),
    Finished {
        result: Result<CaptureOutcome, String>,
        directory: PathBuf,
    },
}

struct RecorderApp {
    nickname: String,
    status: String,
    error: Option<String>,
    output: Option<PathBuf>,
    stop: Option<Arc<AtomicBool>>,
    rx: Option<Receiver<RecorderMessage>>,
    live_stats: RecorderStats,
    admin: bool,
    adapters: usize,
    tray: crate::tray::Tray,
    hidden: bool,
    quitting: bool,
}

impl RecorderApp {
    fn new() -> Self {
        let pcap = actions::pcap_status();
        Self {
            nickname: String::new(),
            status: "Готово к записи".into(),
            error: None,
            output: None,
            stop: None,
            rx: None,
            live_stats: RecorderStats::default(),
            admin: pcap.admin,
            adapters: pcap.devices.map(|v| v.len()).unwrap_or(0),
            tray: crate::tray::Tray::new(),
            hidden: false,
            quitting: false,
        }
    }

    fn running(&self) -> bool {
        self.stop.is_some()
    }

    fn start(&mut self) {
        self.error = None;
        self.live_stats = RecorderStats::default();
        let directory = match new_export_folder() {
            Ok(p) => p,
            Err(e) => {
                self.error = Some(format!("Не удалось создать папку записи: {}", e));
                return;
            }
        };
        let pcap_path = directory.join("запись.pcap");
        let started_at = time::now_unix();
        let stop = Arc::new(AtomicBool::new(true));
        let worker_stop = stop.clone();
        let (tx, rx) = mpsc::channel();
        let progress_tx = tx.clone();
        let nickname = self.nickname.trim().to_owned();
        let worker_dir = directory.clone();
        self.stop = Some(stop);
        self.rx = Some(rx);
        self.output = Some(directory);
        self.status = "Идёт запись. Выполните нужное действие в игре, затем нажмите «Остановить».".into();

        std::thread::spawn(move || {
            let capture_result = capture_with_session_keys(
                &pcap_path,
                &worker_dir,
                worker_stop,
                progress_tx,
            );
            let ended_at = time::now_unix();
            let manifest_result = write_manifest(
                &worker_dir,
                &nickname,
                started_at,
                ended_at,
                capture_result.as_ref().ok().map(|outcome| &outcome.stats),
                capture_result.as_ref().ok().map(|outcome| outcome.key_count).unwrap_or(0),
                capture_result.as_ref().err().map(String::as_str),
            );
            let result = match (capture_result, manifest_result) {
                (Ok(outcome), Ok(())) => Ok(outcome),
                (Err(error), _) => Err(error),
                (Ok(_), Err(error)) => Err(format!("не удалось сохранить описание.txt: {}", error)),
            };
            let _ = tx.send(RecorderMessage::Finished {
                result,
                directory: worker_dir,
            });
        });
    }

    fn minimize_to_tray(&mut self, ctx: &egui::Context) {
        if cfg!(windows) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            self.hidden = true;
            self.tray.notify(&format!(
                "Сборщик PWtool в трее. {} — вернуть окно.",
                self.tray.hotkey_text()
            ));
        }
    }

    fn stop(&mut self) {
        if let Some(stop) = &self.stop {
            stop.store(false, Ordering::SeqCst);
            self.status = "Останавливаю запись и сохраняю карточку…".into();
        }
    }

    fn poll_worker(&mut self) {
        loop {
            let message = self.rx.as_ref().and_then(|rx| rx.try_recv().ok());
            let Some(message) = message else { break };
            match message {
                RecorderMessage::Progress(stats) => self.live_stats = stats,
                RecorderMessage::Finished { result, directory } => {
                    self.stop = None;
                    self.rx = None;
                    self.output = Some(directory);
                    match result {
                        Ok(outcome) => {
                            self.live_stats = outcome.stats;
                            self.status = if outcome.stats.gnet == 0 {
                                "Игровой трафик не обнаружен. Проверьте запись и при необходимости повторите её.".into()
                            } else if outcome.key_count == 0 {
                                "Запись готова, но ключ не пойман. Обычно нужно начать запись до входа в игру.".into()
                            } else {
                                format!("Готово: записан трафик и сохранено ключей: {}. Отправьте автору все 3 файла.", outcome.key_count)
                            };
                        }
                        Err(e) => {
                            self.error = Some(format!("Не удалось выполнить захват: {}", e));
                            self.status = "Запись не завершена. Проверьте права запуска и попробуйте ещё раз.".into();
                        }
                    }
                    break;
                }
            }
        }
    }
}

impl Drop for RecorderApp {
    fn drop(&mut self) {
        if let Some(stop) = &self.stop {
            stop.store(false, Ordering::SeqCst);
        }
    }
}

impl eframe::App for RecorderApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tray.set_context(ctx.clone());
        if cfg!(windows) {
            if self.tray.quit_requested() {
                self.quitting = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
            if self.tray.take_restore() {
                self.hidden = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                ctx.request_repaint();
            }
            if ctx.input(|i| i.viewport().close_requested()) {
                if self.quitting {
                    self.hidden = false;
                } else {
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                    if !self.hidden {
                        self.minimize_to_tray(ctx);
                    }
                }
            }
        }
        self.poll_worker();
        if self.running() {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Frame::new()
                .fill(APP_SURFACE)
                .stroke(egui::Stroke::new(1.0, APP_ACCENT))
                .corner_radius(14.0)
                .inner_margin(egui::Margin::same(18))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new("PWTOOL  /  РЕЖИМ УЧАСТНИКА")
                            .small()
                            .strong()
                            .color(APP_ACCENT_2),
                    );
                    ui.add_space(5.0);
                    ui.heading(
                        RichText::new("Сбор записи для расшифровки")
                            .size(26.0)
                            .strong()
                            .color(APP_TEXT),
                    );
                    ui.label(
                        RichText::new("Запишите игровой сеанс — программа сохранит трафик, ключи и статистику для автора.")
                            .color(APP_MUTED),
                    );
                });
            ui.add_space(12.0);

            panel(ui, "Как записать", |ui| {
                instruction(ui, "1", "Запустите PWtool от имени администратора.", "Это нужно Windows для записи сетевого трафика.");
                instruction(ui, "2", "Нажмите «Начать запись» до входа в игру.", "Так выше шанс, что в записи будет начало соединения.");
                instruction(ui, "3", "Выполните нужное действие в игре.", "Например, откройте нужный экран, поговорите с NPC или повторите заданный эпизод.");
                instruction(ui, "4", "Вернитесь сюда и нажмите «Остановить».", "Затем отправьте автору все файлы из созданной папки: запись, ключи и описание.");
            });

            ui.add_space(10.0);
            panel(ui, "Данные участника", |ui| {
                ui.horizontal(|ui| {
                    ui.label("Ник:");
                    ui.add_enabled(
                        !self.running(),
                        egui::TextEdit::singleline(&mut self.nickname)
                            .hint_text("необязательно"),
                    );
                });
            });

            ui.add_space(10.0);
            panel(ui, "Управление", |ui| {
                ui.horizontal(|ui| {
                    if !self.running() {
                        let button = egui::Button::new(RichText::new("●  Начать запись").strong().color(theme::ON_COLOR_GREEN))
                            .fill(APP_GOOD)
                            .min_size(egui::vec2(180.0, 42.0));
                        if ui.add(button).clicked() {
                            self.start();
                        }
                    } else {
                        let button = egui::Button::new(RichText::new("■  Остановить").strong().color(theme::ON_COLOR_RED))
                            .fill(theme::BAD)
                            .min_size(egui::vec2(180.0, 42.0));
                        if ui.add(button).clicked() {
                            self.stop();
                        }
                    }
                    if let Some(directory) = &self.output {
                        if ui.button("Открыть папку записи").clicked() {
                            if let Err(e) = actions::open_folder(directory) {
                                self.error = Some(e);
                            }
                        }
                    }
                    if cfg!(windows)
                        && ui
                            .button("Свернуть в трей")
                            .on_hover_text(format!("Скрыть с панели задач; вернуть: {}", self.tray.hotkey_text()))
                            .clicked()
                    {
                        let ctx = ui.ctx().clone();
                        self.minimize_to_tray(&ctx);
                    }
                });
                ui.add_space(6.0);
                ui.label(RichText::new(&self.status).color(APP_ACCENT));
                if self.running() {
                    ui.label(RichText::new("В файл попадают только пакеты игрового TCP-порта 29000. Это всё равно игровые сетевые данные — не публикуйте запись открыто.").small().color(APP_MUTED));
                }
                if let Some(directory) = &self.output {
                    ui.add_space(2.0);
                    ui.label(RichText::new(format!("Папка: {}", directory.display())).small().monospace().color(APP_MUTED));
                    if !self.running() {
                        ui.label(RichText::new("Отправьте автору «запись.pcap», «keys.txt» и «описание.txt».").small().strong());
                    }
                }
            });

            ui.add_space(10.0);
            panel(ui, "Статистика захвата", |ui| {
                let s = self.live_stats;
                ui.horizontal_wrapped(|ui| {
                    metric_tile(ui, "Пакеты", s.packets, APP_MUTED);
                    metric_tile(ui, "GNET", s.gnet, if s.gnet > 0 { APP_GOOD } else { APP_MUTED });
                    metric_tile(ui, "SYN", s.syn, if s.syn > 0 { APP_GOOD } else { APP_MUTED });
                    metric_tile(ui, "Соединения", s.connections, APP_ACCENT);
                    metric_tile(ui, "Рукопожатия", s.handshakes, if s.handshakes > 0 { APP_GOOD } else { APP_MUTED });
                    metric_tile(ui, "Ключи", s.keys, if s.keys > 0 { APP_GOOD } else { APP_MUTED });
                    metric_tile(ui, "Расшифровано", s.decoded, APP_ACCENT_2);
                });
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("Входящих: {}", s.incoming)).small().color(APP_MUTED));
                    ui.label(RichText::new(format!("Исходящих: {}", s.outgoing)).small().color(APP_MUTED));
                    ui.label(RichText::new(format!("Объём трафика: {} КБ", s.bytes / 1024)).small().color(APP_MUTED));
                });
                if self.running() && s.packets == 0 {
                    ui.add_space(4.0);
                    ui.label(RichText::new("Ожидание игрового трафика…").small().color(APP_WARN));
                }
            });

            if !self.admin {
                warning(ui, "PWtool запущен без прав администратора. Закройте его и запустите правой кнопкой мыши → «Запуск от имени администратора».");
            } else if self.adapters == 0 {
                warning(ui, "Сетевые адаптеры не найдены. Убедитесь, что компьютер подключён к сети.");
            }
            if let Some(error) = &self.error {
                warning(ui, error);
            }
            ui.add_space(6.0);
            ui.label(RichText::new("Важно: keys.txt позволяет расшифровывать эту запись. Отправляйте всю папку только автору напрямую и не публикуйте её открыто.").small().color(APP_WARN));
        });
    }
}

pub fn run() -> Result<(), String> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 780.0])
            .with_min_inner_size([680.0, 620.0])
            .with_title(WINDOW_TITLE),
        ..Default::default()
    };
    eframe::run_native(
        WINDOW_TITLE,
        options,
        Box::new(|cc| {
            install_recorder_theme(&cc.egui_ctx);
            Ok(Box::new(RecorderApp::new()))
        }),
    )
    .map_err(|e| e.to_string())
}

fn install_recorder_theme(ctx: &egui::Context) {
    theme::install(ctx);
    let mut visuals = egui::Visuals::dark();
    visuals.override_text_color = Some(APP_TEXT);
    visuals.panel_fill = APP_BG;
    visuals.window_fill = APP_BG;
    visuals.extreme_bg_color = theme::RECORDER_EXTREME;
    visuals.faint_bg_color = APP_TILE;
    visuals.hyperlink_color = APP_ACCENT;
    visuals.selection.bg_fill = theme::tint(APP_ACCENT, 75);
    visuals.selection.stroke = egui::Stroke::new(1.0, APP_ACCENT);
    visuals.widgets.noninteractive.bg_fill = APP_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = APP_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, APP_BORDER);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0, APP_TEXT);
    visuals.widgets.inactive.bg_fill = APP_TILE;
    visuals.widgets.inactive.weak_bg_fill = APP_TILE;
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, APP_BORDER);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0, APP_TEXT);
    visuals.widgets.hovered.bg_fill = APP_SURFACE;
    visuals.widgets.hovered.weak_bg_fill = APP_SURFACE;
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, APP_ACCENT);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0, APP_TEXT);
    visuals.widgets.active.bg_fill = APP_ACCENT;
    visuals.widgets.active.weak_bg_fill = APP_ACCENT;
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, APP_ACCENT);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0, APP_BG);
    visuals.widgets.open.bg_fill = APP_SURFACE;
    visuals.widgets.open.weak_bg_fill = APP_SURFACE;
    ctx.set_visuals(visuals);
}

fn panel(ui: &mut egui::Ui, title: &str, body: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::group(ui.style())
        .fill(APP_SURFACE)
        .stroke(egui::Stroke::new(1.0, APP_BORDER))
        .corner_radius(10.0)
        .inner_margin(egui::Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(title).strong().size(15.0).color(APP_TEXT));
            ui.add_space(7.0);
            body(ui);
        });
}

fn instruction(ui: &mut egui::Ui, number: &str, title: &str, detail: &str) {
    ui.horizontal_top(|ui| {
        ui.label(RichText::new(number).strong().color(APP_ACCENT_2));
        ui.vertical(|ui| {
            ui.label(RichText::new(title).strong().color(APP_TEXT));
            ui.label(RichText::new(detail).small().color(APP_MUTED));
        });
    });
    ui.add_space(4.0);
}

fn metric_tile(ui: &mut egui::Ui, title: &str, value: usize, color: egui::Color32) {
    egui::Frame::new()
        .fill(APP_TILE)
        .stroke(egui::Stroke::new(1.0, APP_BORDER))
        .corner_radius(8.0)
        .inner_margin(egui::Margin::symmetric(10, 7))
        .show(ui, |ui| {
            ui.set_min_width(92.0);
            ui.label(RichText::new(title).small().color(APP_MUTED));
            ui.label(RichText::new(value.to_string()).size(20.0).strong().color(color));
        });
}

fn warning(ui: &mut egui::Ui, message: &str) {
    ui.add_space(8.0);
    ui.label(RichText::new(message).color(APP_WARN).strong());
}

fn capture_with_session_keys(
    pcap_path: &Path,
    package_dir: &Path,
    stop: Arc<AtomicBool>,
    progress_tx: mpsc::Sender<RecorderMessage>,
) -> Result<CaptureOutcome, String> {
    let work_dir = package_dir.join(".capture-work");
    fs::create_dir(&work_dir).map_err(|e| format!("не удалось подготовить рабочую папку: {}", e))?;
    let (event_tx, event_rx) = mpsc::channel();
    let capture_pcap = pcap_path.to_path_buf();
    let capture_work = work_dir.clone();
    let worker = std::thread::spawn(move || {
        actions::capture_live(&capture_pcap, &capture_work, None, stop, event_tx)
    });

    let mut handshake_connections = Vec::new();
    let mut decoded_connections = std::collections::HashSet::new();
    let mut live_stats = RecorderStats::default();
    while let Ok(event) = event_rx.recv() {
        let mut publish = false;
        match event {
            actions::LiveEvent::Stats {
                packets,
                gnet,
                syn,
                incoming,
                outgoing,
                bytes,
                connections,
            } => {
                live_stats.packets = packets;
                live_stats.gnet = gnet;
                live_stats.syn = syn;
                live_stats.incoming = incoming;
                live_stats.outgoing = outgoing;
                live_stats.bytes = bytes;
                live_stats.connections = connections;
                publish = true;
            }
            actions::LiveEvent::Handshake { conn, .. } => {
                if !handshake_connections.contains(&conn) {
                    handshake_connections.push(conn);
                    live_stats.handshakes = handshake_connections.len();
                    live_stats.keys = live_stats.handshakes;
                    publish = true;
                }
            }
            actions::LiveEvent::Decoded { conn, .. } => {
                if decoded_connections.insert(conn) {
                    live_stats.decoded = decoded_connections.len();
                    publish = true;
                }
            }
            _ => {}
        }
        if publish {
            let _ = progress_tx.send(RecorderMessage::Progress(live_stats));
        }
    }
    let capture_result = worker
        .join()
        .map_err(|_| "поток захвата аварийно завершился".to_string())?;

    let (key_text, key_count) = crate::keys::export_for_connections(&handshake_connections);
    let key_write = fs::write(package_dir.join("keys.txt"), key_text)
        .map_err(|e| format!("не удалось сохранить keys.txt: {}", e));
    let _ = fs::remove_dir_all(&work_dir);
    key_write?;

    let summary = capture_result?;
    Ok(CaptureOutcome {
        stats: RecorderStats {
            packets: summary.packets,
            gnet: summary.gnet,
            syn: summary.syn,
            incoming: summary.incoming,
            outgoing: summary.outgoing,
            bytes: summary.bytes,
            connections: summary.connections,
            handshakes: summary.handshakes,
            keys: key_count,
            decoded: summary.decoded,
        },
        key_count,
    })
}

fn new_export_folder() -> Result<PathBuf, String> {
    let root = workspace::root().join(OUTPUT_DIR);
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let stamp = workspace::session_stamp();
    for index in 0..10_000_u32 {
        let name = if index == 0 { stamp.clone() } else { format!("{}_{}", stamp, index) };
        let directory = root.join(name);
        match fs::create_dir(&directory) {
            Ok(()) => return Ok(directory),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("не удалось подобрать свободное имя папки".into())
}

fn write_manifest(
    directory: &Path,
    nickname: &str,
    started_at: i64,
    ended_at: i64,
    stats: Option<&RecorderStats>,
    key_count: usize,
    error: Option<&str>,
) -> Result<(), String> {
    let mut text = String::from("PWtool — карточка записи для расшифровки\n========================================\n\n");
    text.push_str(&format!("Начало: {}\n", time::format_datetime(started_at)));
    text.push_str(&format!("Окончание: {}\n", time::format_datetime(ended_at)));
    text.push_str(&format!("Ник / имя: {}\n\n", clean_line(nickname)));
    if let Some(stats) = stats {
        let pcap_size = fs::metadata(directory.join("запись.pcap"))
            .map(|m| m.len())
            .unwrap_or(0);
        text.push_str(&format!("Пакетов всего: {}\nGNET: {}\nSYN: {}\nСоединений: {}\nРукопожатий: {}\nКлючей: {}\nРасшифровано: {}\nВходящих: {}\nИсходящих: {}\nОбъём сетевого трафика: {} байт\nРазмер pcap: {} байт\n", stats.packets, stats.gnet, stats.syn, stats.connections, stats.handshakes, stats.keys, stats.decoded, stats.incoming, stats.outgoing, stats.bytes, pcap_size));
    }
    text.push_str(&format!("Сохранено ключей: {}\n", key_count));
    if let Some(error) = error {
        text.push_str(&format!("Ошибка захвата: {}\n", clean_line(error)));
    }
    text.push_str("\nФайлы\n------\nзапись.pcap — исходная запись игрового TCP-трафика (порт 29000).\nkeys.txt — ключи, полученные именно из рукопожатий этой записи.\nописание.txt — эта карточка.\n\nФайл keys.txt позволяет расшифровать запись. Отправьте все три файла автору напрямую, не публикуйте их открыто.\n");
    fs::write(directory.join("описание.txt"), text).map_err(|e| e.to_string())
}

fn clean_line(value: &str) -> String {
    value.replace('\r', " ").replace('\n', " ").trim().to_owned()
}
