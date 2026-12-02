// Проверки новых функций на настоящих примерах из репозитория.
//
// Здесь не пустые заглушки: берутся реальные файлы `examples\session` и
// `examples\traffic` и проверяется, что новые функции дают осмысленный
// результат — а не просто не падают.
//
// Модуль собирается только для тестов: `#[cfg(test)] mod selftest;`.

use std::path::{Path, PathBuf};

/// Корень репозитория: на два уровня выше от `rust\src`.
///
/// Переменная `PWTOOL_REPO` нужна для проверяющего крейта, который собирает
/// эти же файлы из другого места: без неё примеры не нашлись бы и проверки
/// молча проходили бы, ничего не проверяя.
fn repo_root() -> PathBuf {
    if let Ok(dir) = std::env::var("PWTOOL_REPO") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_default()
}

fn example(rel: &str) -> PathBuf {
    repo_root().join("examples").join(rel)
}

/// Есть ли такой файл. В сборке без примеров проверки просто пропускаются.
fn exists(path: &Path) -> bool {
    path.exists()
}

#[test]
fn integrity_scores_real_stream_higher_than_noise() {
    let path = example("session/s2c.bin");
    if !exists(&path) {
        return;
    }
    let good = std::fs::read(&path).expect("s2c.bin");
    let verdict = crate::integrity::check(&good);
    assert!(
        verdict.score() >= 60,
        "настоящий поток должен оцениваться высоко, а не {}",
        verdict.score()
    );

    // Шум той же длины должен оцениваться заметно ниже.
    let mut noise = good.clone();
    let mut x: u32 = 0x1234_5678;
    for b in noise.iter_mut() {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        *b = (x >> 16) as u8;
    }
    let noisy = crate::integrity::check(&noise);
    assert!(
        noisy.score() < verdict.score(),
        "шум не должен оцениваться выше настоящих данных: {} против {}",
        noisy.score(),
        verdict.score()
    );
}

#[test]
fn integrity_report_is_readable() {
    let path = example("session/s2c.bin");
    if !exists(&path) {
        return;
    }
    let good = std::fs::read(path).unwrap();
    let report = crate::integrity::check(&good).report();
    assert!(!report.is_empty());
    assert!(
        report.contains("100") || report.contains('/'),
        "в отчёте должна быть оценка"
    );
}

#[test]
fn batch_runs_over_the_examples_folder() {
    let dir = example(".");
    if !exists(&dir) {
        return;
    }
    let report = crate::batch::batch_in(&dir);
    let summary = report.summary();
    assert!(!summary.is_empty(), "сводка не должна быть пустой");
    assert!(
        report.markdown().to_lowercase().contains("запис"),
        "в отчёте должно быть видно, что записи обработаны"
    );
}

#[test]
fn events_are_ordered_by_time() {
    let dir = example("session");
    if !exists(&dir) {
        return;
    }
    let events = crate::events::build(&dir);
    assert!(
        !events.is_empty(),
        "в настоящем потоке должны найтись удары или потери"
    );
    let times: Vec<f64> = events.iter().filter_map(|e| e.time).collect();
    for w in times.windows(2) {
        assert!(w[0] <= w[1], "события должны идти по порядку времени");
    }
}

#[test]
fn anomaly_report_is_not_empty() {
    let path = example("session/s2c.bin");
    if !exists(&path) {
        return;
    }
    let s2c = std::fs::read(path).unwrap();
    let anomalies = crate::events::anomalies(&s2c);
    let md = crate::events::markdown(&anomalies);
    assert!(!md.is_empty(), "отчёт по аномалиям не должен быть пустым");
}

#[test]
fn comparison_of_two_records_works() {
    let a = example("session");
    let b = example("traffic");
    if !exists(&a) || !exists(&b) {
        return;
    }
    let sa = crate::compare::snapshot(&a).expect("снимок первой записи");
    let sb = crate::compare::snapshot(&b).expect("снимок второй записи");
    let diff = crate::compare::diff(&sa, &sb);
    let md = crate::compare::markdown(&sa, &sb, &diff);
    assert!(!md.is_empty(), "сравнение должно давать отчёт");
    assert_ne!(
        sa.packets, sb.packets,
        "записи разные, пакетов должно быть разное число"
    );
}

#[test]
fn type_stats_survive_empty_input() {
    assert!(crate::compare::type_stats(&[]).is_empty());
}

#[test]
fn wizard_and_digest_do_not_fail() {
    let wizard = crate::setup::build();
    assert!(!wizard.steps.is_empty(), "мастер должен иметь шаги");
    assert!(
        wizard.headline().contains("шаг") || wizard.headline().contains("настроено"),
        "заголовок мастера: {}",
        wizard.headline()
    );

    let digest = crate::setup::digest();
    assert!(digest.decoded <= digest.sessions);
    assert!(crate::setup::human_bytes(1024).contains("КБ"));
}

#[test]
fn export_writes_all_tables_into_one_file() {
    let dir = std::env::temp_dir().join("pwtool_selftest_export");
    let _ = std::fs::remove_dir_all(&dir);
    let tables = dir.join(crate::sessions::TABLES_DIR);
    std::fs::create_dir_all(&tables).unwrap();
    std::fs::write(tables.join("one.csv"), "a;b\n1;2\n").unwrap();
    std::fs::write(tables.join("two.csv"), "c;d\n3;4\n").unwrap();

    let path = crate::export::export_all_tables(&dir).expect("выгрузка должна создаться");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("# one"));
    assert!(text.contains("# two"));
    assert!(text.contains("1;2") && text.contains("3;4"));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keys_keep_the_server_fingerprint() {
    let key = crate::keys::CachedKey {
        conn: crate::net::ConnKey {
            src: u32::from(std::net::Ipv4Addr::new(10, 0, 0, 1)),
            sport: 5000,
            dst: u32::from(std::net::Ipv4Addr::new(10, 0, 0, 2)),
            dport: 29000,
        },
        key_c: [0x33; 16],
        key_s: [0x44; 16],
        cli_seq: 5,
        srv_seq: 6,
        server: "10.0.0.2:29000".to_string(),
    };
    assert_eq!(key.server_id(), "10.0.0.2:29000");
}

/// Поток, похожий на настоящий: пакеты с повторяющимися типами.
fn realistic_stream() -> Vec<u8> {
    let mut out = Vec::new();
    for i in 0..40 {
        let kind = [100u32, 200, 300][i % 3];
        let mut head = Vec::new();
        // Тип пакета — varint.
        if kind < 0x80 {
            head.push(kind as u8);
        } else {
            head.push(0x80 | (kind >> 8) as u8);
            head.push(kind as u8);
        }
        // Длина — varint.
        let len = 32u32;
        head.push(len as u8);
        out.extend_from_slice(&head);
        out.extend(std::iter::repeat(0xAB).take(len as usize));
    }
    out
}

#[test]
fn recover_finds_the_exact_key_shift() {
    // Сдвиг 37 байт: столько байт ключевого потока уже израсходовано,
    // когда запись началась с середины соединения.
    let plain = realistic_stream();
    let key = [3u8; 16];
    let mut rc = crate::crypto::Rc4::new(&key);
    rc.skip(37);
    let cipher = rc.crypt(&plain);

    let (skip, score) = crate::recover::find_server_skip(&key, &cipher, 64)
        .expect("сдвиг должен найтись");
    assert_eq!(skip, 37, "найден сдвиг {}, ожидался 37", skip);
    assert!(score >= 70, "оценка слишком низкая: {}", score);
}

#[test]
fn recover_rejects_random_data() {
    let mut buf = Vec::new();
    let mut x: u32 = 999;
    for _ in 0..4096 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        buf.push((x >> 16) as u8);
    }
    let key = [1u8; 16];
    assert!(crate::recover::find_server_skip(&key, &buf, 0).is_none());
}

#[test]
fn search_across_sessions_groups_results() {
    let base = example(".");
    if !exists(&base) {
        return;
    }
    let matches = crate::batch::search_all(&base, "гильдия");
    let grouped = crate::batch::group_by_session(&matches);
    // Поиск не обязан что-то найти, но группировка должна работать.
    for (name, count) in &grouped {
        assert!(*count > 0, "в группе {} должно быть больше нуля", name);
    }
}
