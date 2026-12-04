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
    // Строгая проверка: сессионные пакеты есть и цепочка длинная.
    assert!(
        verdict.is_real(),
        "настоящий поток должен проходить строгую проверку: {}",
        verdict.report()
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
    assert!(
        !noisy.is_real(),
        "шум не должен проходить строгую проверку"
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

    // Ищем сдвиг в клиентском направлении: там после RC4 обычный GNET.
    let hit = crate::recover::find_client_skip(&key, &cipher, 64)
        .expect("сдвиг должен найтись");
    assert_eq!(hit.skip, 37, "найден сдвиг {}, ожидался 37", hit.skip);
    assert!(hit.score >= 70, "оценка слишком низкая: {}", hit.score);
}

/// Настоящая запись из репозитория: подбор сдвига обязан найти нулевой
/// сдвиг и длинную цепочку пакетов.
///
/// Проверка важна тем, что вскрывает главную ошибку прошлого подхода:
/// серверный поток после RC4 — это MPPC, а не GNET. Если проверять его как
/// GNET, правильный ключ не проходит, а неправильный — проходит.
#[test]
fn recover_finds_shift_on_real_capture() {
    let pcap = example("session/capture_1795785005.pcap");
    if !exists(&pcap) {
        return;
    }
    // Ключи этой записи: клиентский и серверный.
    let key_c: [u8; 16] = [
        0xb2, 0x3c, 0xf8, 0xbf, 0xb3, 0x92, 0x99, 0x30, 0xa8, 0x1b, 0x4d, 0x87, 0xed, 0x36, 0x41,
        0x8c,
    ];
    let key_s: [u8; 16] = [
        0xd8, 0x9b, 0x03, 0x49, 0x43, 0x6a, 0x60, 0x09, 0x66, 0x39, 0xf9, 0xf8, 0xd3, 0x82, 0x42,
        0xc8,
    ];

    let mut rd = match pwcap::pcapio::PcapReader::open(&pcap.to_string_lossy()) {
        Ok(rd) => rd,
        Err(_) => return,
    };
    let link = rd.linktype as i32;
    let mut sessions: std::collections::HashMap<crate::net::ConnKey, crate::gnet::Session> =
        std::collections::HashMap::new();
    while let Ok(Some((ts, p))) = rd.next_packet() {
        if let Some(seg) = crate::net::parse_frame(&p, link) {
            sessions
                .entry(seg.conn)
                .or_insert_with(|| crate::gnet::Session::new(seg.conn))
                .feed_at(seg, ts);
        }
    }
    // Берём соединение с самым большим клиентским потоком.
    let mut best: Option<&crate::gnet::Session> = None;
    for s in sessions.values() {
        let n = s.encrypted_client_stream().len();
        if best.map_or(true, |b| n > b.encrypted_client_stream().len()) {
            best = Some(s);
        }
    }
    let Some(sess) = best else {
        return;
    };
    let client_cipher = sess.encrypted_client_stream();
    let server_cipher = sess.encrypted_server_stream();

    // Клиент: после RC4 обычный GNET — длинная цепочка, сдвиг 0.
    let hit_c = crate::recover::find_client_skip(&key_c, &client_cipher, 4096)
        .expect("клиентский сдвиг должен найтись");
    assert_eq!(hit_c.skip, 0, "найден сдвиг {}, ожидался 0", hit_c.skip);
    assert!(hit_c.score >= 70, "оценка слишком низкая: {}", hit_c.score);

    // Сервер: после RC4 — MPPC. Проверять его как GNET нельзя.
    let mut rc = crate::crypto::Rc4::new(&key_s);
    let plain_s = rc.crypt(&server_cipher);
    let mut out = Vec::new();
    let st = crate::mppc::decode_chunk_resync_stats(&plain_s, &mut out);
    assert_eq!(st.blocks, 789, "ожидалось 789 блоков MPPC");
    assert_eq!(st.bad, 0, "блоки MPPC не должны быть испорчены");
    // Распакованный серверный поток — тоже GNET, и он читается целиком.
    let chain = crate::gnet::chain_len(&out);
    assert!(
        chain > 700,
        "распакованный поток должен читаться как GNET, а цепочка {}",
        chain
    );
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
    assert!(crate::recover::find_client_skip(&key, &buf, 0).is_none());
    assert!(crate::recover::find_server_skip(&key, &buf, 0).is_none());
}

/// Хвост записи гильда (пакет типа 4815) на настоящей записи.
///
/// Хвост — 15 байт в конце записи. Раскладка проверена на 101 гильде из
/// `examples/session/s2c.bin`:
///
/// * `хвост[0]` — всегда `02` (что это, не выяснено);
/// * `хвост[2]` — число участников;
/// * `хвост[5..7]` — «Фонд» (смысл не выяснен);
/// * `хвост[7..11]` — ранг гильда (0, 1 или 2), постоянен для гильда;
/// * `хвост[11..15]` — идентификатор мастера.
///
/// Проверка нужна, чтобы правка таблицы не сломала разбор молча: если
/// раскладка изменится, тест это заметит.
#[test]
fn guild_tail_layout_is_stable() {
    let path = example("session/s2c.bin");
    if !exists(&path) {
        return;
    }
    let data = std::fs::read(&path).expect("s2c.bin");
    let mut tails: Vec<Vec<u8>> = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        let Some((kind, q)) = crate::gnet::cuint(&data, p) else {
            break;
        };
        let Some((len, q2)) = crate::gnet::cuint(&data, q) else {
            break;
        };
        let body_end = q2 + len as usize;
        if body_end > data.len() {
            break;
        }
        if kind == 4815 {
            let body = &data[q2..body_end];
            if body.len() >= 15 {
                tails.push(body[body.len() - 15..].to_vec());
            }
        }
        p = body_end;
    }
    assert!(!tails.is_empty(), "в записи должны быть пакеты типа 4815");
    for t in &tails {
        assert_eq!(t[0], 2, "хвост[0] всегда 02, а не {:#x}", t[0]);
        assert!(
            (1..=250).contains(&t[2]),
            "число участников вне диапазона: {}",
            t[2]
        );
        let rank = u32::from_be_bytes([t[7], t[8], t[9], t[10]]);
        assert!(rank <= 2, "ранг должен быть 0, 1 или 2, а не {}", rank);
    }
    // Фонд — u16 в хвосте[5..7]: он всегда помещается в 16 бит.
    for t in &tails {
        let fund = u16::from_be_bytes([t[5], t[6]]);
        assert!(fund > 0, "фонд не должен быть нулевым");
    }
    // Число участников и фонд независимы: если бы фонд был производной от
    // числа участников, корреляция была бы близка к единице.
    let members: Vec<f64> = tails.iter().map(|t| f64::from(t[2])).collect();
    let funds: Vec<f64> = tails
        .iter()
        .map(|t| f64::from(u16::from_be_bytes([t[5], t[6]])))
        .collect();
    let n = members.len() as f64;
    let mx = members.iter().sum::<f64>() / n;
    let my = funds.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut dx = 0.0;
    let mut dy = 0.0;
    for (x, y) in members.iter().zip(funds.iter()) {
        num += (x - mx) * (y - my);
        dx += (x - mx) * (x - mx);
        dy += (y - my) * (y - my);
    }
    let corr = if dx > 0.0 && dy > 0.0 {
        num / (dx * dy).sqrt()
    } else {
        0.0
    };
    assert!(
        corr.abs() < 0.9,
        "фонд слишком сильно связан с числом участников (корреляция {:.2}) — \
         это другая величина, а не производная от неё",
        corr
    );
}

/// «Фонд» гильда — самостоятельная величина, а не производная от числа
/// участников. Проверено на ДВУХ записях одного и того же гильда.
///
/// Вторая запись (2026-12-03) лежит в репозитории: `PWtool\Записи\`. В
/// ней 34 гильда, 26 из них есть и в первой (2026-11-27). Итог:
///
/// * «Фонд» изменился у всех 26 общих гильдов — это не константа;
/// * корреляция «Фонда» между записями — 0,91: величина устойчива и
///   принадлежит именно гильду;
/// * корреляция изменения «Фонда» с изменением числа участников — 0,09:
///   фонд не растёт просто потому, что участников стало больше;
/// * отношение «Фонд / участники» тоже устойчиво (корреляция 0,91 между
///   записями) — то есть у каждого гильда своя ставка, а сама сумма
///   накапливается.
///
/// Итог: «Фонд» — накопленная сумма при стабильной для гильда ставке
/// (похоже на вклады или сумму очков), а не счётчик участников.
#[test]
fn guild_fund_is_an_accumulated_sum_not_a_member_count() {
    // Первая запись — в примерах, вторая — в папке записей репозитория.
    let first = example("session/таблицы/guilds.csv");
    let second = repo_root()
        .join("PWtool")
        .join("Записи")
        .join("2026-12-03_14-23-49")
        .join("таблицы")
        .join("guilds.csv");
    if !exists(&first) || !exists(&second) {
        return;
    }

    // Читаем таблицу «Сцена;ID;Название;Участников;Фонд;Ранг;Мастер».
    let read = |path: &Path| -> std::collections::BTreeMap<u32, (u32, u32, u32)> {
        let text = std::fs::read_to_string(path).expect("guilds.csv");
        let mut out = std::collections::BTreeMap::new();
        for line in text.lines().skip(1) {
            if line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split(';').collect();
            if f.len() < 7 {
                continue;
            }
            if let (Ok(gid), Ok(mem), Ok(fund), Ok(rank)) = (
                f[1].parse::<u32>(),
                f[3].parse::<u32>(),
                f[4].parse::<u32>(),
                f[5].parse::<u32>(),
            ) {
                out.insert(gid, (mem, fund, rank));
            }
        }
        out
    };
    let a = read(&first);
    let b = read(&second);
    assert!(a.len() > 50, "в первой записи должно быть много гильдов");
    assert!(b.len() > 10, "во второй записи тоже должны быть гильды");

    let common: Vec<(u32, &(u32, u32, u32), &(u32, u32, u32))> = a
        .iter()
        .filter(|(gid, _)| b.contains_key(gid))
        .map(|(gid, v)| (*gid, v, &b[gid]))
        .collect();
    assert!(
        common.len() >= 20,
        "общих гильдов должно быть не меньше 20, а не {}",
        common.len()
    );

    // Фонд изменился у всех общих гильдов.
    let changed = common.iter().filter(|(_, x, y)| x.1 != y.1).count();
    assert_eq!(
        changed,
        common.len(),
        "фонд должен меняться: значит, это не константа гильда"
    );

    // Ранг, наоборот, постоянен — значит, поля разобраны верно.
    for (gid, x, y) in &common {
        assert_eq!(x.2, y.2, "ранг гильда {} изменился: {} → {}", gid, x.2, y.2);
    }

    // Изменение фона не объясняется изменением числа участников.
    let corr = |xs: &[f64], ys: &[f64]| -> f64 {
        let n = xs.len() as f64;
        let mx = xs.iter().sum::<f64>() / n;
        let my = ys.iter().sum::<f64>() / n;
        let mut num = 0.0;
        let mut dx = 0.0;
        let mut dy = 0.0;
        for (x, y) in xs.iter().zip(ys.iter()) {
            num += (x - mx) * (y - my);
            dx += (x - mx) * (x - mx);
            dy += (y - my) * (y - my);
        }
        if dx > 0.0 && dy > 0.0 {
            num / (dx * dy).sqrt()
        } else {
            0.0
        }
    };
    let dfund: Vec<f64> = common
        .iter()
        .map(|(_, x, y)| (y.1 as f64) - (x.1 as f64))
        .collect();
    let dmem: Vec<f64> = common
        .iter()
        .map(|(_, x, y)| (y.0 as f64) - (x.0 as f64))
        .collect();
    let c = corr(&dfund, &dmem);
    assert!(
        c.abs() < 0.5,
        "изменение фона слишком closely связано с числом участников \
         (корреляция {:.2}) — это была бы производная, а не накопленная сумма",
        c
    );

    // Ставка на участника устойчива: отношение фона к числу участников
    // между записями ведёт себя так же, как сам фонд.
    let ratio_a: Vec<f64> = common
        .iter()
        .map(|(_, x, _)| f64::from(x.1) / f64::from(x.0.max(1)))
        .collect();
    let ratio_b: Vec<f64> = common
        .iter()
        .map(|(_, _, y)| f64::from(y.1) / f64::from(y.0.max(1)))
        .collect();
    let fund_a: Vec<f64> = common.iter().map(|(_, x, _)| f64::from(x.1)).collect();
    let fund_b: Vec<f64> = common.iter().map(|(_, _, y)| f64::from(y.1)).collect();
    let c_ratio = corr(&ratio_a, &ratio_b);
    let c_fund = corr(&fund_a, &fund_b);
    assert!(
        c_fund > 0.7,
        "фонд должен быть устойчив между записями (корреляция {:.2})",
        c_fund
    );
    assert!(
        c_ratio > 0.7,
        "ставка на участника должна быть устойчива (корреляция {:.2})",
        c_ratio
    );
}

/// Время в хвосте записи типа 92 — Unix-время в секундах.
///
/// Проверено на трёх записях из `examples/session/s2c.bin`: значения
/// 1795783131, 1795781445 и 1795724760 дают 27.11.2026 12:38:51,
/// 27.11.2026 12:10:45 и 26.11.2026 20:26:00 UTC. Первая запись попадает
/// Ключевой столбец таблицы гильдов — не первый.
///
/// В `guilds.csv` первый столбец — сцена, и он одинаков у всех 101 строки.
/// Если бы ключом считался первый столбец, все строки склеились бы в одну и
/// сравнение двух записей показывало бы пустоту.
#[test]
fn guilds_key_column_is_not_the_scene() {
    let path = example("session/таблицы/guilds.csv");
    if !exists(&path) {
        return;
    }
    let text = std::fs::read_to_string(&path).expect("guilds.csv");
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header: Vec<String> = lines
        .next()
        .expect("заголовок")
        .split(';')
        .map(|s| s.trim_start_matches('\u{feff}').to_string())
        .collect();
    let rows: Vec<Vec<String>> = lines
        .map(|l| l.split(';').map(|s| s.to_string()).collect())
        .collect();
    assert!(rows.len() > 50, "в таблице гильдов должно быть много строк");

    let kc = crate::sidebyside::key_column(&rows);
    // Первый столбец у всех строк одинаковый — значит, он не ключ.
    assert_ne!(kc, 0, "ключ не должен быть первым столбцом");
    assert_eq!(
        header.get(kc).map(|s| s.as_str()),
        Some("ID"),
        "ключом должен стать столбец ID, а не {:?}",
        header.get(kc)
    );

    // Сравнение самой таблицы с собой: всё совпадает, ничего не «только в
    // одной из записей».
    let out = crate::sidebyside::compare(&rows, &rows);
    let (same, changed, only_first, only_second) = crate::sidebyside::counts(&out);
    assert_eq!((same, changed, only_first, only_second), (rows.len(), 0, 0, 0));

    // Сдвиг «Фонда» у одной строки — ровно одна изменённая строка.
    let mut second = rows.clone();
    let fund = header.iter().position(|h| h == "Фонд").expect("столбец Фонд");
    second[0][fund] = "1".to_string();
    let out = crate::sidebyside::compare(&rows, &second);
    let (_, changed, only_first, only_second) = crate::sidebyside::counts(&out);
    assert_eq!(changed, 1);
    assert_eq!((only_first, only_second), (0, 0));
}

/// в окно той же записи (`capture_1.pcap` идёт до 12:38:44).
///
/// Единица важна: если бы это был счётчик тиков, а не Unix-время, привязка
/// записей ко времени была бы неверной.
#[test]
fn type92_tail_timestamp_is_unix_time() {
    let path = example("session/s2c.bin");
    if !exists(&path) {
        return;
    }
    let data = std::fs::read(&path).expect("s2c.bin");
    let mut times: Vec<u32> = Vec::new();
    let mut p = 0usize;
    while p < data.len() {
        let Some((kind, q)) = crate::gnet::cuint(&data, p) else {
            break;
        };
        let Some((len, q2)) = crate::gnet::cuint(&data, q) else {
            break;
        };
        let body_end = q2 + len as usize;
        if body_end > data.len() {
            break;
        }
        if kind == 92 {
            let body = &data[q2..body_end];
            if body.len() >= 18 {
                let b = body.len();
                times.push(u32::from_be_bytes([
                    body[b - 18],
                    body[b - 17],
                    body[b - 16],
                    body[b - 15],
                ]));
            }
        }
        p = body_end;
    }
    assert!(!times.is_empty(), "в записи должны быть пакеты типа 92");
    for t in &times {
        // Unix-время в разумном диапазоне: 2001-09-09 … 2033.
        assert!(
            (1_000_000_000..2_000_000_000).contains(t),
            "время {} не похоже на Unix-время в секундах",
            t
        );
    }
    // Известные значения — чтобы правка разбора не сдвинула поле молча.
    times.sort_unstable();
    assert_eq!(
        times,
        vec![1795724760, 1795781445, 1795783131],
        "изменились значения времени в записях типа 92"
    );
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
