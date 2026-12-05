use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::{base, db, workspace};

pub struct MergeResult {
    pub output_dir: PathBuf,
    pub report_path: PathBuf,
    pub summary: String,
}

pub fn merge_sources(
    database_files: &[PathBuf],
    selected_record_dirs: &[PathBuf],
    output_parent: &Path,
) -> Result<MergeResult, String> {
    let database_files = canonical_files(database_files)?;
    let record_dirs = expand_record_dirs(selected_record_dirs)?;
    if database_files.is_empty() && record_dirs.is_empty() {
        return Err("выберите хотя бы одну базу или папку записи".into());
    }

    fs::create_dir_all(output_parent)
        .map_err(|error| format!("не удалось создать папку результата: {}", error))?;
    let output_parent = output_parent
        .canonicalize()
        .map_err(|error| format!("не удалось открыть папку результата: {}", error))?;
    if record_dirs.iter().any(|dir| output_parent.starts_with(dir)) {
        return Err("папка результата не должна находиться внутри папки записи".into());
    }

    let (stage_dir, output_dir) = create_unique_output(&output_parent)?;
    let result = build_output(&stage_dir, &output_dir, &database_files, &record_dirs);
    match result {
        Ok((summary, report_text)) => {
            let report_path = stage_dir.join("объединение_отчёт.txt");
            fs::write(&report_path, report_text).map_err(|error| {
                format!(
                    "не удалось сохранить отчёт: {}; частичный результат оставлен в {}",
                    error,
                    stage_dir.display()
                )
            })?;
            fs::rename(&stage_dir, &output_dir).map_err(|error| {
                format!(
                    "не удалось завершить сборку: {}; частичный результат оставлен в {}",
                    error,
                    stage_dir.display()
                )
            })?;
            Ok(MergeResult {
                report_path: output_dir.join("объединение_отчёт.txt"),
                output_dir,
                summary,
            })
        }
        Err(error) => Err(format!(
            "{}; частичный результат оставлен в {}",
            error,
            stage_dir.display()
        )),
    }
}

fn build_output(
    stage_dir: &Path,
    output_dir: &Path,
    database_files: &[PathBuf],
    record_dirs: &[PathBuf],
) -> Result<(String, String), String> {
    let mut record_added = 0usize;
    let mut record_skipped = 0usize;
    let mut record_characters = 0usize;
    let mut record_guilds = 0usize;
    let mut record_facts = 0usize;
    let mut record_observations = 0usize;
    let mut database_reports = Vec::new();

    for record_dir in record_dirs {
        let analysis = if record_dir.join("s2c.bin").is_file() {
            Some(crate::damage::analyze_dir(record_dir).map_err(|error| {
                format!(
                    "не удалось разобрать бой в {}: {}",
                    record_dir.display(),
                    error
                )
            })?)
        } else {
            None
        };
        let merge = db::absorb_into(record_dir, analysis.as_ref(), stage_dir)
            .map_err(|error| format!("запись {}: {}", record_dir.display(), error))?;
        if merge.skipped {
            record_skipped += 1;
        } else {
            record_added += 1;
            record_characters += merge.new_characters;
            record_guilds += merge.new_guilds;
            record_facts += merge.new_facts;
            record_observations += merge.new_observations;
        }
    }

    let store = base::Base::open(stage_dir)?;
    for database_file in database_files {
        let report = store
            .merge_database(database_file)
            .map_err(|error| format!("база {}: {}", database_file.display(), error))?;
        database_reports.push((database_file.clone(), report));
    }
    store.link_character_candidates()?;
    drop(store);

    let database = db::Database::load_from(stage_dir);
    database.save_to(stage_dir)?;

    let mut summary_lines = vec![
        format!(
            "Записи: добавлено {}, повторов пропущено {}",
            record_added, record_skipped
        ),
        format!(
            "Из записей: персонажей +{}, гильдий +{}, фактов +{}, наблюдений +{}",
            record_characters, record_guilds, record_facts, record_observations
        ),
    ];
    let mut report_lines = vec![
        "Объединение баз PWtool".to_string(),
        format!("Создано: {}", workspace::session_stamp()),
        format!("Папка результата: {}", output_dir.display()),
        String::new(),
        "Папки записей-источников:".to_string(),
    ];
    report_lines.extend(
        record_dirs
            .iter()
            .map(|path| format!("  {}", path.display())),
    );
    report_lines.push("Базы SQLite-источники:".to_string());
    report_lines.extend(
        database_files
            .iter()
            .map(|path| format!("  {}", path.display())),
    );
    report_lines.extend([
        String::new(),
        format!(
            "Папки записей: обработано {}, повторов пропущено {}",
            record_added, record_skipped
        ),
        format!(
            "Из записей: персонажей +{}, гильдий +{}, фактов +{}, наблюдений +{}",
            record_characters, record_guilds, record_facts, record_observations
        ),
    ]);
    let mut total_conflicts = 0usize;
    let mut total_unmerged_facts = 0usize;
    for (path, report) in &database_reports {
        total_conflicts += report.conflict_count;
        total_unmerged_facts += report.unmerged_facts;
        summary_lines.push(format!(
            "{}: записей +{}, повторов {}, наблюдений +{}, конфликтов {}",
            path.file_name()
                .map(|name| name.to_string_lossy())
                .unwrap_or_default(),
            report.added_sessions,
            report.duplicate_sessions,
            report.added_observations,
            report.conflict_count
        ));
        report_lines.push(String::new());
        report_lines.push(format!("База-источник: {}", path.display()));
        report_lines.push(format!(
            "Добавлено записей: {}; повторов пропущено: {}",
            report.added_sessions, report.duplicate_sessions
        ));
        report_lines.push(format!(
            "Добавлено наблюдений: {}; персонажей: {}; гильдий: {}; новых фактов: {}",
            report.added_observations,
            report.added_characters,
            report.added_guilds,
            report.added_facts
        ));
        report_lines.push(format!(
            "Конфликтов: {}; фактов без надёжного происхождения не объединено: {}",
            report.conflict_count, report.unmerged_facts
        ));
        for conflict in &report.conflicts {
            report_lines.push(format!("  {}", conflict));
        }
        if report.conflict_count > report.conflicts.len() {
            report_lines.push(format!(
                "  ... ещё {} конфликтов не перечислено",
                report.conflict_count - report.conflicts.len()
            ));
        }
    }
    summary_lines.push(format!(
        "Всего конфликтов: {}; фактов без происхождения пропущено: {}",
        total_conflicts, total_unmerged_facts
    ));
    report_lines.push(String::new());
    report_lines.push(format!("Итого конфликтов: {}", total_conflicts));
    report_lines.push(format!(
        "Фактов без надёжного происхождения пропущено: {}",
        total_unmerged_facts
    ));
    Ok((summary_lines.join("\n"), report_lines.join("\n")))
}

fn canonical_files(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut unique = BTreeSet::new();
    let mut result = Vec::new();
    for path in paths {
        let canonical = path
            .canonicalize()
            .map_err(|error| format!("не удалось открыть {}: {}", path.display(), error))?;
        if !canonical.is_file() {
            return Err(format!("это не файл базы: {}", canonical.display()));
        }
        if unique.insert(canonical.clone()) {
            result.push(canonical);
        }
    }
    Ok(result)
}

fn expand_record_dirs(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut result = Vec::new();
    let mut unique = BTreeSet::new();
    for selected in paths {
        let selected = selected
            .canonicalize()
            .map_err(|error| format!("не удалось открыть {}: {}", selected.display(), error))?;
        if !selected.is_dir() {
            return Err(format!("это не папка записи: {}", selected.display()));
        }
        if looks_like_recording(&selected) {
            push_unique(&mut result, &mut unique, selected);
            continue;
        }
        let entries = fs::read_dir(&selected)
            .map_err(|error| format!("не удалось прочитать {}: {}", selected.display(), error))?;
        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;
            let path = entry.path();
            if path.is_dir() && looks_like_recording(&path) {
                let canonical = path
                    .canonicalize()
                    .map_err(|error| format!("не удалось открыть {}: {}", path.display(), error))?;
                push_unique(&mut result, &mut unique, canonical);
            }
        }
        if !result.iter().any(|path| path.starts_with(&selected)) {
            return Err(format!(
                "в {} не найдены папки записей с таблицами или потоками",
                selected.display()
            ));
        }
    }
    Ok(result)
}

fn push_unique(result: &mut Vec<PathBuf>, unique: &mut BTreeSet<PathBuf>, path: PathBuf) {
    if unique.insert(path.clone()) {
        result.push(path);
    }
}

fn looks_like_recording(path: &Path) -> bool {
    ["s2c.bin", "c2s.bin", "запись.pcap", "запись.pcapng"]
        .iter()
        .any(|name| path.join(name).is_file())
        || ["таблицы", "tables"]
            .iter()
            .any(|name| path.join(name).is_dir())
}

fn create_unique_output(parent: &Path) -> Result<(PathBuf, PathBuf), String> {
    let stamp = workspace::session_stamp();
    for suffix in 0..1000 {
        let name = if suffix == 0 {
            format!("Объединённая_{}", stamp)
        } else {
            format!("Объединённая_{}_{}", stamp, suffix)
        };
        let output = parent.join(&name);
        let stage = parent.join(format!(".{}.сборка", name));
        if output.exists() || stage.exists() {
            continue;
        }
        fs::create_dir(&stage)
            .map_err(|error| format!("не удалось создать временную папку результата: {}", error))?;
        return Ok((stage, output));
    }
    Err("не удалось подобрать свободное имя папки результата".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn распознаёт_папку_записи_и_её_родительскую_папку() {
        let root = std::env::temp_dir().join(format!(
            "pwtool_merge_dirs_{}_{}",
            std::process::id(),
            workspace::session_stamp()
        ));
        let record = root.join("record");
        fs::create_dir_all(record.join("таблицы")).unwrap();
        assert!(looks_like_recording(&record));
        assert_eq!(
            expand_record_dirs(&[root.clone()]).unwrap(),
            vec![record.canonicalize().unwrap()]
        );
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn создаёт_отдельную_базу_из_папки_записи() {
        let root = std::env::temp_dir().join(format!(
            "pwtool_merge_record_{}_{}",
            std::process::id(),
            workspace::session_stamp()
        ));
        let record = root.join("record");
        let source_database_dir = root.join("source");
        let output_parent = root.join("out");
        fs::create_dir_all(record.join("таблицы")).unwrap();
        fs::create_dir_all(&source_database_dir).unwrap();
        fs::write(
            record.join("таблицы").join("clan.csv"),
            "id;Никнейм;Класс;Уровень;Должность;Доблесть\n42;Игрок;Воин;105;Рядовой;10\n",
        )
        .unwrap();
        let source = base::Base::open(&source_database_dir).unwrap();
        let mut characters = std::collections::BTreeMap::new();
        characters.insert(
            99,
            crate::db::Character {
                id: 99,
                nickname: "Из базы".into(),
                ..Default::default()
            },
        );
        source.save_characters(&characters).unwrap();
        let source_path = source.path().to_path_buf();
        drop(source);

        let result = merge_sources(&[source_path], &[record], &output_parent).unwrap();
        let merged = base::Base::open(&result.output_dir).unwrap();
        assert_eq!(
            merged.characters().unwrap().get(&42).unwrap().nickname,
            "Игрок"
        );
        assert_eq!(
            merged.characters().unwrap().get(&99).unwrap().nickname,
            "Из базы"
        );
        assert!(result.report_path.is_file());
        let report_text = fs::read_to_string(&result.report_path).unwrap();
        assert!(report_text.contains(&result.output_dir.display().to_string()));
        assert!(!report_text.contains(".сборка"));
        drop(merged);
        let _ = fs::remove_dir_all(root);
    }
}
