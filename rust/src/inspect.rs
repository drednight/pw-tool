// Снимок состояния окна — для разбора вёрстки.
//
// Когда что-то «поехало» (текст вылез за панель, таблица не видна,
// раздел выглядит пустым), нужен не скриншот, а точный список того,
// что программа считает своим состоянием: размеры, колонки, фильтры,
// что выбрано. По нему видно причину, а не симптом.
//
// Модуль намеренно без egui: его можно проверить обычными тестами и
// использовать из любого места. Данные сюда собирает интерфейс.

use std::fmt::Write;

/// Состояние одной таблицы.
#[derive(Clone, Debug, Default)]
pub struct GridInfo {
    /// Идентификатор таблицы (её ключ в table_layout.ini).
    pub id: String,
    /// Человеческое название раздела, где таблица показана.
    pub title: String,
    /// Все колонки, как они есть в данных.
    pub header: Vec<String>,
    /// Колонки, которые видны сейчас (в порядке показа).
    pub visible: Vec<String>,
    /// Спрятанные колонки.
    pub hidden: Vec<String>,
    /// Ширина каждой видимой колонки в пикселях.
    pub widths: Vec<(String, f32)>,
    /// Сколько строк всего.
    pub rows_total: usize,
    /// Сколько строк видно после фильтра.
    pub rows_shown: usize,
    /// Текст фильтра.
    pub filter: String,
    /// Колонка сортировки и направление.
    pub sort: Option<(String, bool)>,
    /// Высота видимой области таблицы.
    pub area_h: f32,
    /// Высота всего содержимого (шапка + строки + итог).
    pub content_h: f32,
    /// Высота строки.
    pub row_h: f32,
    /// Выделенная строка (первые ячейки).
    pub selected: Option<String>,
    /// Первые строки текущего представления — в порядке видимых колонок.
    /// Нужны, чтобы в HTML-снимке было видно, что реально выводится.
    pub sample: Vec<Vec<String>>,
}

impl GridInfo {
    pub fn new(id: &str, title: &str) -> Self {
        Self {
            id: id.to_string(),
            title: title.to_string(),
            ..Default::default()
        }
    }

    /// Заполнить сведения о колонках.
    ///
    /// `widths` — ширины в порядке показа (то есть в порядке `visible`).
    pub fn set_columns(
        &mut self,
        header: &[String],
        visible: &[usize],
        hidden: &[usize],
        widths: &[f32],
    ) {
        self.visible = visible
            .iter()
            .filter_map(|i| header.get(*i).cloned())
            .collect();
        self.hidden = hidden
            .iter()
            .filter_map(|i| header.get(*i).cloned())
            .collect();
        self.widths = visible
            .iter()
            .enumerate()
            .map(|(k, i)| {
                let name = header.get(*i).cloned().unwrap_or_default();
                (name, widths.get(k).copied().unwrap_or(0.0))
            })
            .collect();
    }

    /// Записать образцы строк в порядке видимых колонок.
    pub fn set_sample(&mut self, rows: &[Vec<String>], visible: &[usize], max: usize) {
        self.sample = rows
            .iter()
            .take(max)
            .map(|r| {
                visible
                    .iter()
                    .map(|&i| r.get(i).cloned().unwrap_or_default())
                    .collect()
            })
            .collect();
    }

    /// Свободный текст для снимка: что таблица показывает сейчас.
    pub fn describe(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "таблица «{}»  [{}]", self.title, self.id);
        let _ = writeln!(
            s,
            "  строк: {} всего, {} показано",
            self.rows_total, self.rows_shown
        );
        let _ = writeln!(
            s,
            "  высота: область {:.0} px, содержимое {:.0} px, строка {:.0} px",
            self.area_h, self.content_h, self.row_h
        );
        let filter = if self.filter.trim().is_empty() {
            "нет"
        } else {
            self.filter.trim()
        };
        let _ = writeln!(s, "  фильтр: {}", filter);
        let sort = match &self.sort {
            Some((c, desc)) => format!("{} ({})", c, if *desc { "↓" } else { "↑" }),
            None => "нет".to_string(),
        };
        let _ = writeln!(s, "  сортировка: {}", sort);
        if let Some(sel) = &self.selected {
            let _ = writeln!(s, "  выбрано: {}", sel);
        }
        let _ = writeln!(s, "  колонки (видимы):");
        for (name, w) in &self.widths {
            let _ = writeln!(s, "    {:<28} {:>6.0} px", name, w);
        }
        if !self.hidden.is_empty() {
            let _ = writeln!(s, "  скрыты: {}", self.hidden.join(", "));
        }
        s
    }
}

/// Узел дерева вёрстки.
///
/// Дерево показывает, из чего собрана текущая страница: окно, меню,
/// раздел, карточки и таблицы. По нему видно, где вёрстка «поехала»:
/// узел без ширины, таблица шире окна, раздел без содержимого.
#[derive(Clone, Debug, Default)]
pub struct LayoutNode {
    /// Что это: «окно», «меню», «раздел», «карточка», «таблица»…
    pub kind: String,
    /// Заголовок узла.
    pub title: String,
    /// Подробности: «строк», «колонок», «фильтр»…
    pub details: Vec<(String, String)>,
    /// Размер узла в пикселях (ширина, высота), если известен.
    pub size: Option<(f32, f32)>,
    /// Дочерние узлы.
    pub children: Vec<LayoutNode>,
}

impl LayoutNode {
    pub fn new(kind: &str, title: &str) -> Self {
        Self {
            kind: kind.to_string(),
            title: title.to_string(),
            ..Default::default()
        }
    }

    /// Добавить подробность «имя — значение».
    pub fn detail(&mut self, name: &str, value: impl Into<String>) -> &mut Self {
        self.details.push((name.to_string(), value.into()));
        self
    }

    /// Задать размер узла.
    pub fn size(&mut self, w: f32, h: f32) -> &mut Self {
        self.size = Some((w, h));
        self
    }

    /// Добавить дочерний узел.
    pub fn child(&mut self, node: LayoutNode) -> &mut Self {
        self.children.push(node);
        self
    }
}

/// Стили HTML-снимка — палитра та же, что в `theme.rs`.
const HTML_CSS: &str = r#"
body{background:#0b0d13;color:#cdd5e4;font:13.5px/1.45 "Segoe UI",Inter,system-ui,sans-serif;padding:18px}
.win{border:1px solid #292f3c;border-radius:12px;overflow:hidden;background:#0b0d13}
.top{display:flex;align-items:center;gap:12px;padding:10px 16px;border-bottom:1px solid #292f3c;background:#0f1219}
.logo{font-weight:700;color:#eaf0fa}
.sep{width:1px;height:20px;background:#292f3c}
.crumb{color:#8e99ac;font-size:12px}
.crumb b{color:#cdd5e4}
.main{padding:18px 20px}
.card{background:#141820;border:1px solid #292f3c;border-left:3px solid #60a5fa;border-radius:12px;padding:16px 18px;margin-bottom:14px}
.card.alt{border-left-color:#a78bfa}
.card h2{font-size:15px;color:#eaf0fa;margin-bottom:4px;font-weight:650}
.hint{color:#8e99ac;font-size:12px;margin-bottom:10px}
.hint code{background:#1c212b;border:1px solid #292f3c;border-radius:4px;padding:1px 6px;font-size:12px;color:#cdd5e4}
.tiles{display:flex;gap:10px;flex-wrap:wrap}
.tile{background:#1c212b;border:1px solid #292f3c;border-radius:10px;padding:10px 14px;min-width:118px}
.tile .v{font-weight:700}
.tile .c{font-size:12px;color:#8e99ac;margin-top:2px}
table{width:100%;border-collapse:collapse;font-size:12px;table-layout:fixed}
th{position:sticky;top:0;background:#1e232e;text-align:left;padding:8px 10px;font-weight:600;color:#8e99ac;border-bottom:1px solid #3b4455;overflow:hidden;text-overflow:ellipsis}
tbody tr:nth-child(even){background:#171b24}
td{padding:6px 10px;border-bottom:1px solid #292f3c;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.note{color:#8e99ac;font-size:12px;margin-top:8px}
.node{padding:4px 0;border-bottom:1px solid #1c212b;font-size:12.5px}
.node .k{color:#5eced6}
.node .dim{color:#687284;margin-left:8px}
.log{background:#1c212b;border:1px solid #292f3c;border-radius:8px;padding:10px 12px;color:#cdd5e4;font-size:12px;white-space:pre-wrap;max-height:320px;overflow:auto}
"#;

/// Снимок окна целиком.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// Размер окна и масштаб.
    pub window: Vec<(String, String)>,
    /// Где мы сейчас: раздел и подраздел.
    pub place: Vec<(String, String)>,
    /// Таблицы на экране.
    pub grids: Vec<GridInfo>,
    /// Прочие замечания: состояние окружения, счётчики.
    pub notes: Vec<(String, String)>,
    /// Последние строки журнала.
    pub log: Vec<String>,
    /// Дерево вёрстки: из чего собрана текущая страница.
    pub tree: Vec<LayoutNode>,
    /// Фрагменты исходника интерфейса, которые рисуют текущий раздел.
    pub code: Vec<(String, String)>,
}

impl Snapshot {
    pub fn new() -> Self {
        Self::default()
    }

    /// Добавить пару «имя — значение».
    pub fn put(&mut self, name: &str, value: impl Into<String>) {
        self.window.push((name.to_string(), value.into()));
    }

    /// Добавить сведения о том, где мы находимся.
    pub fn place(&mut self, name: &str, value: impl Into<String>) {
        self.place.push((name.to_string(), value.into()));
    }

    /// Добавить заметку.
    pub fn note(&mut self, name: &str, value: impl Into<String>) {
        self.notes.push((name.to_string(), value.into()));
    }

    /// JSON дерева вёрстки — для машинной обработки.
    ///
    /// Формат простой и стабильный: разбор в любом языке.
    pub fn json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str("  \"version\": 1,\n");
        s.push_str(&json_pairs("window", &self.window, 1));
        s.push_str(&json_pairs("place", &self.place, 1));
        s.push_str(&json_pairs("notes", &self.notes, 1));
        s.push_str("  \"grids\": [\n");
        for (i, g) in self.grids.iter().enumerate() {
            s.push_str("    {\n");
            s.push_str(&format!("      \"id\": {},\n", json_str(&g.id)));
            s.push_str(&format!("      \"title\": {},\n", json_str(&g.title)));
            s.push_str(&format!(
                "      \"rows_total\": {},\n      \"rows_shown\": {},\n",
                g.rows_total, g.rows_shown
            ));
            s.push_str(&format!(
                "      \"filter\": {},\n",
                json_str(&g.filter.trim())
            ));
            let sort = match &g.sort {
                Some((c, desc)) => format!("{{\"column\": {}, \"desc\": {}}}", json_str(c), desc),
                None => "null".to_string(),
            };
            s.push_str(&format!("      \"sort\": {},\n", sort));
            s.push_str(&format!(
                "      \"area_h\": {:.1},\n      \"content_h\": {:.1},\n      \"row_h\": {:.1},\n",
                g.area_h, g.content_h, g.row_h
            ));
            s.push_str(&format!(
                "      \"selected\": {},\n",
                match &g.selected {
                    Some(v) => json_str(v),
                    None => "null".to_string(),
                }
            ));
            s.push_str("      \"columns\": [\n");
            for (k, (name, w)) in g.widths.iter().enumerate() {
                s.push_str(&format!(
                    "        {{\"name\": {}, \"width\": {:.1}}}{}\n",
                    json_str(name),
                    w,
                    if k + 1 == g.widths.len() { "" } else { "," }
                ));
            }
            s.push_str("      ],\n");
            s.push_str("      \"hidden\": [");
            for (k, h) in g.hidden.iter().enumerate() {
                if k > 0 {
                    s.push_str(", ");
                }
                s.push_str(&json_str(h));
            }
            s.push_str("],\n");
            // Образцы строк — в порядке видимых колонок: видно, что
            // таблица показывает на самом деле.
            s.push_str("      \"sample\": [");
            for (r, row) in g.sample.iter().enumerate() {
                if r > 0 {
                    s.push_str(", ");
                }
                s.push('[');
                for (c, cell) in row.iter().enumerate() {
                    if c > 0 {
                        s.push_str(", ");
                    }
                    s.push_str(&json_str(cell));
                }
                s.push(']');
            }
            s.push_str("]\n");
            s.push_str(if i + 1 == self.grids.len() {
                "    }\n"
            } else {
                "    },\n"
            });
        }
        s.push_str("  ],\n");
        s.push_str("  \"tree\": [\n");
        for (i, node) in self.tree.iter().enumerate() {
            json_node(node, 2, &mut s);
            if i + 1 < self.tree.len() {
                s.push(',');
            }
            s.push('\n');
        }
        s.push_str("  ],\n");
        s.push_str("  \"log\": [\n");
        for (i, line) in self.log.iter().enumerate() {
            s.push_str(&format!(
                "    {}{}\n",
                json_str(line),
                if i + 1 < self.log.len() { "," } else { "" }
            ));
        }
        s.push_str("  ]\n");
        s.push_str("}\n");
        s
    }

    /// HTML-вид дерева вёрстки.
    ///
    /// Сделано в той же палитре, что и сам интерфейс, чтобы вёрстку можно
    /// было смотреть и обсуждать в браузере — и печатать в PDF.
    pub fn html(&self) -> String {
        let mut s = String::new();
        s.push_str("<!doctype html>\n<html lang=\"ru\"><head><meta charset=\"utf-8\">\n");
        s.push_str("<title>PWtool — снимок интерфейса</title><style>\n");
        s.push_str(HTML_CSS);
        s.push_str("</style></head><body>\n<div class=\"win\">\n");
        s.push_str(
            "  <div class=\"top\"><span class=\"logo\">PWtool</span><span class=\"sep\"></span>\n",
        );
        s.push_str(&format!(
            "    <span class=\"crumb\">снимок &nbsp;/&nbsp; <b>{}</b></span>\n",
            html_escape(&self.place_label())
        ));
        s.push_str("  </div>\n  <div class=\"body\">\n    <div class=\"main\">\n");

        // Сводка.
        s.push_str("      <div class=\"card\">\n        <h2>Состояние окна</h2>\n        <div class=\"tiles\">\n");
        for (k, v) in self.window.iter().chain(self.place.iter()) {
            s.push_str(&format!(
                "          <div class=\"tile\"><div class=\"v\" style=\"font-size:14px\">{}</div><div class=\"c\">{}</div></div>\n",
                html_escape(v),
                html_escape(k)
            ));
        }
        s.push_str("        </div>\n      </div>\n");

        // Дерево вёрстки.
        s.push_str("      <div class=\"card\"><h2>Дерево вёрстки</h2>\n");
        s.push_str("        <div class=\"hint\">узлы показывают, из чего собрана страница и какие у них размеры</div>\n");
        for node in &self.tree {
            html_node(node, 0, &mut s);
        }
        s.push_str("      </div>\n");

        // Таблицы.
        for g in &self.grids {
            s.push_str(&format!(
                "      <div class=\"card alt\"><h2>{}</h2>\n",
                html_escape(&g.title)
            ));
            s.push_str(&format!(
                "        <div class=\"hint\">идентификатор <code>{}</code> &nbsp;•&nbsp; строк: {} всего, {} показано &nbsp;•&nbsp; фильтр: {}</div>\n",
                html_escape(&g.id),
                g.rows_total,
                g.rows_shown,
                html_escape(if g.filter.trim().is_empty() { "нет" } else { g.filter.trim() })
            ));
            s.push_str("        <table><thead><tr>");
            for (name, w) in &g.widths {
                s.push_str(&format!(
                    "<th style=\"width:{:.0}px\">{}</th>",
                    w,
                    html_escape(name)
                ));
            }
            s.push_str("</tr></thead><tbody>");
            for row in &g.sample {
                s.push_str("<tr>");
                for cell in row {
                    s.push_str(&format!("<td>{}</td>", html_escape(cell)));
                }
                s.push_str("</tr>");
            }
            s.push_str("</tbody></table>\n");
            if !g.hidden.is_empty() {
                s.push_str(&format!(
                    "        <div class=\"note\">скрытые колонки: {}</div>\n",
                    html_escape(&g.hidden.join(", "))
                ));
            }
            s.push_str("      </div>\n");
        }

        // Журнал.
        if !self.log.is_empty() {
            s.push_str("      <div class=\"card\"><h2>Журнал</h2>\n        <pre class=\"log\">");
            for line in &self.log {
                s.push_str(&html_escape(line));
                s.push('\n');
            }
            s.push_str("</pre>\n      </div>\n");
        }

        s.push_str("    </div>\n  </div>\n</div>\n</body></html>\n");
        s
    }

    /// Название текущего места: «Разборы / Бой».
    pub fn place_label(&self) -> String {
        let mut parts = Vec::new();
        for (_, v) in &self.place {
            parts.push(v.clone());
        }
        parts.join(" / ")
    }

    /// Снимок в Markdown — чтобы его можно было отдать в PDF.
    ///
    /// PDF делается внешним скриптом `tools/md_to_pdf.py`, который умеет
    /// только Markdown. Поэтому из снимка делается Markdown-версия, а она
    /// уже превращается в PDF тем же путём, что и обычные отчёты.
    pub fn markdown(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "# PWtool: снимок интерфейса");
        let _ = writeln!(s);
        fn section(s: &mut String, title: &str, pairs: &[(String, String)]) {
            let _ = writeln!(s, "## {}", title);
            let _ = writeln!(s);
            if !pairs.is_empty() {
                let _ = writeln!(s, "| что | значение |");
                let _ = writeln!(s, "|---|---|");
                for (k, v) in pairs {
                    let _ = writeln!(s, "| {} | {} |", md_cell(k), md_cell(v));
                }
                let _ = writeln!(s);
            }
        }
        section(&mut s, "Окно", &self.window);
        section(&mut s, "Где мы", &self.place);
        if !self.grids.is_empty() {
            let _ = writeln!(s, "## Таблицы");
            let _ = writeln!(s);
            for g in &self.grids {
                let _ = writeln!(s, "### {}", md_cell(&g.title));
                let _ = writeln!(s);
                let _ = writeln!(
                    s,
                    "- строк: {} всего, {} показано",
                    g.rows_total, g.rows_shown
                );
                let _ = writeln!(
                    s,
                    "- высота: область {:.0} px, содержимое {:.0} px, строка {:.0} px",
                    g.area_h, g.content_h, g.row_h
                );
                let _ = writeln!(s, "- фильтр: {}", md_cell(g.filter.trim()));
                let _ = writeln!(s);
            }
        }
        section(&mut s, "Состояние", &self.notes);
        if !self.log.is_empty() {
            let _ = writeln!(s, "## Журнал");
            let _ = writeln!(s);
            let _ = writeln!(s, "```");
            for line in &self.log {
                let _ = writeln!(s, "{}", line);
            }
            let _ = writeln!(s, "```");
            let _ = writeln!(s);
        }
        if !self.code.is_empty() {
            let _ = writeln!(s, "## Фрагменты интерфейса");
            let _ = writeln!(s);
            for (name, body) in &self.code {
                let _ = writeln!(s, "### {}", md_cell(name));
                let _ = writeln!(s);
                let _ = writeln!(s, "```");
                let _ = writeln!(s, "{}", body);
                let _ = writeln!(s, "```");
                let _ = writeln!(s);
            }
        }
        s
    }

    /// Готовый текст снимка — то, что уходит разработчику.
    pub fn text(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "=== PWtool: снимок интерфейса ===");
        let _ = writeln!(s);
        if !self.window.is_empty() {
            let _ = writeln!(s, "-- ОКНО --");
            for (k, v) in &self.window {
                let _ = writeln!(s, "  {:<22} {}", k, v);
            }
            let _ = writeln!(s);
        }
        if !self.place.is_empty() {
            let _ = writeln!(s, "-- ГДЕ МЫ --");
            for (k, v) in &self.place {
                let _ = writeln!(s, "  {:<22} {}", k, v);
            }
            let _ = writeln!(s);
        }
        if !self.grids.is_empty() {
            let _ = writeln!(s, "-- ТАБЛИЦЫ --");
            for g in &self.grids {
                let _ = write!(s, "{}", g.describe());
            }
            let _ = writeln!(s);
        }
        if !self.notes.is_empty() {
            let _ = writeln!(s, "-- СОСТОЯНИЕ --");
            for (k, v) in &self.notes {
                let _ = writeln!(s, "  {:<22} {}", k, v);
            }
            let _ = writeln!(s);
        }
        if !self.log.is_empty() {
            let _ = writeln!(s, "-- ЖУРНАЛ (последние строки) --");
            for line in &self.log {
                let _ = writeln!(s, "  {}", line);
            }
            let _ = writeln!(s);
        }
        if !self.code.is_empty() {
            let _ = writeln!(s, "-- КОД ТЕКУЩЕГО РАЗДЕЛА --");
            for (name, code) in &self.code {
                let _ = writeln!(s, "  {}", name);
                for line in code.lines() {
                    let _ = writeln!(s, "  {}", line);
                }
            }
        }
        s
    }
}

// ---------------------------------------------------------------------------
/// Значение для таблицы Markdown: `|` и перенос строки внутри ячейки
/// ломают разметку, поэтому их заменяют.
fn md_cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

// Вспомогательное: JSON, HTML и куски исходника.
//
// Здесь нет egui — всё проверяется обычными тестами.
// ---------------------------------------------------------------------------

/// Экранирование строки для JSON.
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Блок «имя — значение» в JSON.
fn json_pairs(name: &str, items: &[(String, String)], indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let inner = "  ".repeat(indent + 1);
    let mut s = format!("  \"{}\": {{\n", name);
    for (i, (k, v)) in items.iter().enumerate() {
        s.push_str(&format!(
            "{}{}: {}{}\n",
            inner,
            json_str(k),
            json_str(v),
            if i + 1 == items.len() { "" } else { "," }
        ));
    }
    s.push_str(&format!("{}}},\n", pad));
    s
}

/// Один узел дерева в JSON.
fn json_node(node: &LayoutNode, indent: usize, out: &mut String) {
    let pad = "  ".repeat(indent);
    let inner = "  ".repeat(indent + 1);
    out.push_str(&format!("{}{{\n", pad));
    out.push_str(&format!("{}\"kind\": {},\n", inner, json_str(&node.kind)));
    out.push_str(&format!("{}\"title\": {},\n", inner, json_str(&node.title)));
    out.push_str(&format!("{}\"details\": {{", inner));
    for (i, (k, v)) in node.details.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        out.push_str(&format!("{}: {}", json_str(k), json_str(v)));
    }
    out.push_str("},\n");
    match node.size {
        Some((w, h)) => out.push_str(&format!(
            "{}\"size\": {{\"w\": {:.1}, \"h\": {:.1}}},\n",
            inner, w, h
        )),
        None => out.push_str(&format!("{}\"size\": null,\n", inner)),
    }
    if node.children.is_empty() {
        out.push_str(&format!("{}\"children\": []\n", inner));
    } else {
        out.push_str(&format!("{}\"children\": [\n", inner));
        for (i, c) in node.children.iter().enumerate() {
            json_node(c, indent + 2, out);
            if i + 1 < node.children.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str(&format!("{}]\n", inner));
    }
    out.push_str(&format!("{}}}", pad));
}

/// Экранирование текста для HTML.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c => out.push(c),
        }
    }
    out
}

/// Узел дерева в HTML — вложенным списком.
fn html_node(node: &LayoutNode, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth + 2);
    let size = match node.size {
        Some((w, h)) => format!("{:.0} × {:.0} px", w, h),
        None => "размер неизвестен".to_string(),
    };
    out.push_str(&format!(
        "{}<div class=\"node\" style=\"margin-left:{}px\"><span class=\"k\">{}</span> <b>{}</b> <span class=\"dim\">{}</span>",
        pad,
        depth * 18,
        html_escape(&node.kind),
        html_escape(&node.title),
        html_escape(&size)
    ));
    if !node.details.is_empty() {
        out.push_str("<span class=\"dim\">");
        for (i, (k, v)) in node.details.iter().enumerate() {
            if i > 0 {
                out.push_str(" · ");
            }
            out.push_str(&format!("{}: {}", html_escape(k), html_escape(v)));
        }
        out.push_str("</span>");
    }
    out.push_str("</div>\n");
    for c in &node.children {
        html_node(c, depth + 1, out);
    }
}

/// Исходник интерфейса, вшитый в программу.
///
/// Нужен, чтобы снимок показывал тот код, который сейчас на экране:
/// пользователь присылает снимок, а в нём — и состояние, и исходник.
pub const GUI_SRC: &str = include_str!("gui.rs");

/// Вырезать тело функции по имени.
///
/// Ищется строка `fn имя(`, а тело заканчивается на первой строке с
/// такой же отступной строкой `}`. Для этого проекта (rustfmt, отступ
/// 4 пробела) такой поиск надёжен.
pub fn source_of(fn_name: &str) -> Option<String> {
    let needle = format!("fn {}", fn_name);
    let lines: Vec<&str> = GUI_SRC.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.trim_start().starts_with(&needle) && l.contains('('))?;
    let indent = lines[start].len() - lines[start].trim_start().len();
    let mut end = start;
    for (i, line) in lines.iter().enumerate().skip(start + 1) {
        let this_indent = line.len() - line.trim_start().len();
        if line.trim() == "}" && this_indent == indent {
            end = i;
            break;
        }
    }
    Some(lines[start..=end].join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grid() -> GridInfo {
        let header = vec!["ID".to_string(), "Ник".to_string(), "Урон".to_string()];
        let mut g = GridInfo::new("grid_damage", "Разбор боя");
        g.set_columns(&header, &[0, 2], &[1], &[120.0, 240.0]);
        g.rows_total = 100;
        g.rows_shown = 7;
        g.filter = "тест".into();
        g.sort = Some(("Урон".into(), true));
        g.area_h = 420.0;
        g.content_h = 1000.0;
        g.row_h = 26.0;
        g.selected = Some("12".into());
        g
    }

    #[test]
    fn grid_info_lists_visible_and_hidden_columns() {
        let g = grid();
        assert_eq!(g.visible, vec!["ID", "Урон"]);
        assert_eq!(g.hidden, vec!["Ник"]);
        assert_eq!(g.widths[0].1, 120.0);
        assert_eq!(g.widths[1].1, 240.0);
    }

    #[test]
    fn describe_mentions_everything_needed() {
        let text = grid().describe();
        assert!(text.contains("строк: 100 всего, 7 показано"));
        assert!(text.contains("фильтр: тест"));
        assert!(text.contains("сортировка: Урон"));
        assert!(text.contains("ID"));
        assert!(text.contains("скрыты: Ник"));
    }

    #[test]
    fn snapshot_text_contains_all_sections() {
        let mut s = Snapshot::new();
        s.put("окно", "1600×900");
        s.place("раздел", "Разборы");
        s.note("прав", "есть");
        s.grids.push(grid());
        s.log.push("готово".into());
        let text = s.text();
        assert!(text.contains("-- ОКНО --"));
        assert!(text.contains("-- ГДЕ МЫ --"));
        assert!(text.contains("-- ТАБЛИЦЫ --"));
        assert!(text.contains("-- СОСТОЯНИЕ --"));
        assert!(text.contains("-- ЖУРНАЛ"));
        assert!(text.contains("1600×900"));
        assert!(text.contains("готово"));
    }

    #[test]
    fn markdown_snapshot_can_go_to_pdf() {
        // PDF делает внешний скрипт, который умеет только Markdown.
        // Значит, снимок должен быть в Markdown: с заголовками, таблицей
        // и без символов, ломающих разметку.
        let mut s = Snapshot::new();
        s.put("окно", "1600×900");
        s.place("раздел", "Разборы");
        s.note("прав", "есть");
        s.grids.push(grid());
        s.log.push("готово".into());
        let md = s.markdown();
        assert!(md.contains("# PWtool: снимок интерфейса"));
        assert!(md.contains("## Окно"));
        assert!(md.contains("## Где мы"));
        assert!(md.contains("## Таблицы"));
        assert!(md.contains("## Состояние"));
        assert!(md.contains("## Журнал"));
        assert!(md.contains("| что | значение |"));
        assert!(md.contains("1600×900"));
        assert!(md.contains("готово"));
        // Вертикальная черта в значении не должна ломать таблицу.
        s.note("путь", "a|b");
        let md = s.markdown();
        assert!(md.contains("a\\|b"), "вертикальная черта экранирована");
    }

    #[test]
    fn empty_snapshot_is_still_valid() {
        let text = Snapshot::new().text();
        assert!(text.contains("снимок интерфейса"));
    }

    #[test]
    fn json_has_tree_and_grids() {
        let mut s = Snapshot::new();
        s.put("окно", "1600×900");
        s.grids.push(grid());
        let mut node = LayoutNode::new("раздел", "Разборы");
        node.size(1200.0, 800.0);
        node.detail("подраздел", "Бой");
        let mut t = LayoutNode::new("таблица", "Разбор боя");
        t.size(1180.0, 420.0);
        node.child(t);
        s.tree.push(node);
        let j = s.json();
        assert!(j.starts_with('{'));
        assert!(j.contains(r#""version": 1"#));
        assert!(j.contains(r#""kind": "раздел""#));
        assert!(j.contains(r#""title": "Разборы""#));
        assert!(j.contains(r#""size": {"w": 1200.0, "h": 800.0}"#));
        assert!(j.contains(r#""grids": ["#));
        assert!(j.trim_end().ends_with('}'));
    }

    /// Образец JSON для независимой проверки другим парсером.
    ///
    /// Специально кладём в строки то, что ломает наивную сборку JSON:
    /// кавычки, обратный слэш, перевод строки, табуляцию, управляющий
    /// символ и не-ASCII. Путь берётся из `PWTOOL_JSON_SAMPLE` — если
    /// переменной нет, тест просто ничего не пишет.
    #[test]
    fn json_sample_is_written_for_external_parser() {
        let Ok(path) = std::env::var("PWTOOL_JSON_SAMPLE") else {
            return;
        };
        let mut s = Snapshot::new();
        s.put("окно", "1600×900");
        s.put("кавычки", "он сказал \"привет\" — \\путь");
        s.place("раздел", "Разборы\n\tБой");
        s.note("управляющий", "\u{0007}звонок");
        let mut g = grid();
        g.set_sample(
            &[vec![
                "1".to_string(),
                "ник \"с\" кавычками".to_string(),
                "100".to_string(),
            ]],
            &[0, 2],
            8,
        );
        s.grids.push(g);
        let mut node = LayoutNode::new("раздел", "Разборы");
        node.size(1200.0, 800.0);
        node.detail("подраздел", "Бой \"строка\"");
        let mut t = LayoutNode::new("таблица", "Разбор боя");
        t.size(1180.0, 420.0);
        node.child(t);
        s.tree.push(node);
        s.log.push("готово \"да\"".into());
        s.log.push("строка\nвторая".into());
        if let Some(dir) = std::path::Path::new(&path).parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        std::fs::write(&path, s.json()).expect("записать образец JSON");
    }

    #[test]
    fn json_contains_row_samples() {
        let mut s = Snapshot::new();
        let mut g = grid();
        g.set_sample(
            &[vec!["1".to_string(), "ник".to_string(), "100".to_string()]],
            &[0, 2],
            8,
        );
        s.grids.push(g);
        let j = s.json();
        assert!(j.contains(r#""sample": [["1", "100"]]"#), "{}", j);
    }

    #[test]
    fn json_escapes_quotes_and_newlines() {
        assert_eq!(json_str("a\"b"), r#""a\"b""#);
        assert_eq!(json_str("строка\nвторая"), r#""строка\nвторая""#);
    }

    #[test]
    fn html_contains_tables_and_tree() {
        let mut s = Snapshot::new();
        s.place("раздел", "Разборы");
        s.place("подраздел", "Бой");
        let mut g = grid();
        g.set_sample(&[vec!["1".to_string(), "100".to_string()]], &[0, 1], 8);
        s.grids.push(g);
        let mut node = LayoutNode::new("таблица", "Разбор боя");
        node.size(1180.0, 420.0);
        s.tree.push(node);
        let h = s.html();
        assert!(h.contains("<!doctype html>"));
        assert!(h.contains("Разборы / Бой"));
        assert!(h.contains(r#"<th style="width:120px">ID</th>"#));
        assert!(h.contains("<td>1</td>"));
        assert!(h.contains("Дерево вёрстки"));
    }

    #[test]

    fn html_escapes_markup() {
        assert_eq!(html_escape("<b>&\""), "&lt;b&gt;&amp;&quot;");
    }

    #[test]
    fn source_of_finds_a_known_function() {
        let code = source_of("grid_info").expect("функция grid_info есть в gui.rs");
        assert!(code.contains("fn grid_info"));
        assert!(code.contains("GridInfo::new"));
    }

    #[test]
    fn source_of_missing_function_is_none() {
        assert!(source_of("такой_функции_нет").is_none());
    }

    #[test]
    fn sample_keeps_visible_column_order() {
        let mut g = grid();
        let rows = vec![vec!["a".to_string(), "b".to_string(), "c".to_string()]];
        g.set_sample(&rows, &[2, 0], 8);
        assert_eq!(g.sample, vec![vec!["c".to_string(), "a".to_string()]]);
    }
}
