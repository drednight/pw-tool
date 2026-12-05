#!/usr/bin/env python3
"""Вырезать из rust/src/gui.rs настоящие куски кода для проверки.

Берём как есть (без переписывания):
  * `struct JobSlot` — слот фоновой задачи;
  * `fn is_final`   — признак итогового события;
  * тело `fn poll`  — разбор очередей за кадр.

`poll` — метод `impl App`, поэтому вырезается вместе с шапкой `impl App {`
и вставляется в проверку как продолжение её `impl App`.

`handle_job` не берём: он тянет весь `App` (egui, отчёты, база). Его роль в
проверке — только снять/поставить `busy` и `stop`, а это как раз то, что
проверяется отдельно.
"""
import os

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
GUI = os.path.join(ROOT, "rust", "src", "gui.rs")
OUT = os.path.join(HERE, "extracted.rs")

src = open(GUI, encoding="utf-8").read()


def block(start_marker, end_marker, text):
    i = text.index(start_marker)
    j = text.index(end_marker, i)
    return text[i:j]


slot = block(
    "/// Фоновая задача интерфейса",
    "/// Событие, которым фоновая задача завершается.",
    src,
)
isfinal = block(
    "/// Событие, которым фоновая задача завершается.",
    "struct App {",
    src,
)
poll = block(
    "    fn poll(&mut self, ctx: &egui::Context) {",
    "    fn handle_job(&mut self, job: Job) {",
    src,
)

out = [
    "// Сгенерировано extract.py из rust/src/gui.rs — правки не вносились.",
    "",
    slot,
    isfinal,
]

open(OUT, "w", encoding="utf-8").write("\n".join(out))

# Тело poll — отдельным файлом: это `impl App { ... }` целиком, и проверка
# подключает его через `#[path]`.
# `poll` делаем публичным, а `handle_job` — заглушкой: в настоящей
# программе он тянет отчёты и базу, а здесь нужно только снять состояние.
open(os.path.join(HERE, "poll_body.rs"), "w", encoding="utf-8").write(
    "use super::*;\n\nimpl App {\n"
    + poll.replace("fn poll(", "pub fn poll(")
    + """
    /// Заглушка: в настоящей программе здесь разбор отчётов и базы.
    fn handle_job(&mut self, job: Job) {
        match job {
            Job::Done(_) => self.busy = false,
            Job::Live(_) => {}
        }
    }
}
"""
)
print("записано:", OUT, len("\n".join(out)), "байт")
