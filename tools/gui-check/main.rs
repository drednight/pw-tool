//! Проверка исправления гонки в задачах интерфейса — на настоящем коде.
//!
//! `extracted.rs` и `poll_body.rs` вырезаны из `rust/src/gui.rs` скриптом
//! `extract.py` без единой правки: там настоящие `JobSlot`, `is_final` и
//! тело `poll`. Здесь только окружение: заглушки egui и тип события `Job`.
//!
//! Что проверяется:
//!   1. события двух задач не путаются между собой;
//!   2. «Остановить» гасит ту задачу, которую запустили;
//!   3. ошибка посторонней задачи не снимает кнопку «Остановить»
//!      у идущей записи трафика;
//!   4. «занято» держится, пока жива хоть одна задача;
//!   5. завершившаяся задача убирается из списка.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::time::Duration;

// ── Заглушки вместо egui ────────────────────────────────────────────────
mod egui {
    pub struct Context;
    impl Context {
        pub fn request_repaint_after(&self, _d: std::time::Duration) {}
    }
}

/// Событие задачи. Настоящий `enum Job` из gui.rs тянет за собой отчёты и
/// базу, поэтому здесь — только те два варианта, что нужны для проверки.
pub enum Job {
    /// Обычное событие (например, прирост числа пакетов).
    Live(u32),
    /// Итог задачи.
    Done(String),
}

include!("extracted.rs");

/// Минимальное окружение для настоящего `poll`.
struct App {
    jobs: Vec<JobSlot>,
    stop: Option<Arc<AtomicBool>>,
    busy: bool,
    monitor_rx: Option<Receiver<Vec<()>>>,
    dev_stats: Vec<()>,
    log: Vec<String>,
}

/// Настоящий код разбора очередей — вырезан из gui.rs без правок.
#[path = "poll_body.rs"]
mod poll_body;

impl App {
    /// Запустить задачу. `cancelable` — умеет ли она останавливаться.
    fn start(&mut self, cancelable: bool) -> (mpsc::Sender<Job>, Option<Arc<AtomicBool>>) {
        let (tx, rx) = mpsc::channel::<Job>();
        let stop = if cancelable {
            let flag = Arc::new(AtomicBool::new(true));
            self.stop = Some(flag.clone());
            Some(flag)
        } else {
            None
        };
        self.jobs.push(JobSlot {
            rx,
            stop: stop.clone(),
            done: false,
            closed: false,
        });
        self.busy = true;
        (tx, stop)
    }
}

fn check(name: &str, ok: bool) {
    println!("{} {}", if ok { "[ок]  " } else { "[СБОЙ]" }, name);
    assert!(ok, "проверка не пройдена: {}", name);
}

fn new_app() -> App {
    App {
        jobs: Vec::new(),
        stop: None,
        busy: false,
        monitor_rx: None,
        dev_stats: Vec::new(),
        log: Vec::new(),
    }
}

fn main() {
    // ── 1. События двух задач не путаются ────────────────────────────────
    {
        let mut app = new_app();
        let (tx_a, _) = app.start(false);
        let (tx_b, _) = app.start(false);
        tx_a.send(Job::Live(1)).unwrap();
        tx_b.send(Job::Live(2)).unwrap();
        tx_a.send(Job::Live(3)).unwrap();
        app.poll(&egui::Context);
        check("обе задачи живы после событий", app.jobs.len() == 2);
        check("слоты не помечены как завершённые", app.jobs.iter().all(|s| !s.done));
        check("«занято» держится", app.busy);
    }

    // ── 2. «Остановить» гасит ту задачу, которую запустили ──────────────
    {
        let mut app = new_app();
        let (_tx_a, flag_a) = app.start(true);
        let (_tx_b, flag_b) = app.start(true);
        let fa = flag_a.unwrap();
        let fb = flag_b.unwrap();
        check("у каждой задачи свой флаг остановки", !Arc::ptr_eq(&fa, &fb));
        fb.store(false, Ordering::SeqCst);
        check("флаг задачи A не тронут", fa.load(Ordering::SeqCst));
        check("флаг задачи B сброшен", !fb.load(Ordering::SeqCst));
    }

    // ── 3. Ошибка посторонней задачи не снимает кнопку «Остановить» ─────
    {
        let mut app = new_app();
        let (tx_a, _) = app.start(true);
        let (tx_b, _) = app.start(true);
        app.poll(&egui::Context);
        check("флаг остановки на месте", app.stop.is_some());
        // Посторонняя задача падает: её слот закрыт, слот записи жив.
        drop(tx_b);
        app.poll(&egui::Context);
        check("слот упавшей задачи убран", app.jobs.len() == 1);
        check("кнопка «Остановить» у записи осталась", app.stop.is_some());
        // Падает сама запись — тогда кнопка и «занято» должны уйти.
        drop(tx_a);
        app.poll(&egui::Context);
        check("после падения записи флаг остановки снят", app.stop.is_none());
        check("после падения записи «занято» снято", !app.busy);
    }

    // ── 4. «Занято» держится, пока жива хоть одна задача ──────────────────
    {
        let mut app = new_app();
        let (tx_a, _) = app.start(false);
        let (tx_b, _) = app.start(false);
        app.poll(&egui::Context);
        check("две живые задачи — «занято»", app.busy);
        tx_a.send(Job::Done("A".into())).unwrap();
        app.poll(&egui::Context);
        check("итог одной из двух задач не снимает «занято»", app.busy);
        tx_b.send(Job::Done("B".into())).unwrap();
        app.poll(&egui::Context);
        check("итог последней задачи снимает «занято»", !app.busy);
    }

    // ── 5. Завершившаяся задача убирается из списка ──────────────────────
    {
        let mut app = new_app();
        let (tx_a, _) = app.start(false);
        let (tx_b, _) = app.start(false);
        app.poll(&egui::Context);
        check("в списке две задачи", app.jobs.len() == 2);
        drop(tx_a);
        app.poll(&egui::Context);
        check("задача с закрытым каналом убрана", app.jobs.len() == 1);
        check("оставшаяся задача жива", app.busy);
        drop(tx_b);
        app.poll(&egui::Context);
        check("все задачи убраны", app.jobs.is_empty());
        check("«занято» снято", !app.busy);
    }

    println!("\nвсе проверки пройдены");
}
