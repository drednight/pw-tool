// Единая визуальная система PWtool.
//
// Раньше каждый модуль держал свои краски: в `gui.rs` был один набор, в
// `datagrid.rs` — другой, и страницы выглядели будто из разных программ.
// Теперь всё берётся отсюда: правишь один раз — меняется всё приложение.
//
// Тема построена на тёмном сине-графитовом фоне: светлая типографика,
// контрастные карточки и яркий голубой акцент — как в сборщике для участников.

use eframe::egui::{self, Color32, FontId, Stroke, Vec2};

// ── Поверхности ────────────────────────────────────────────────
// От самой глубокой (фон окна) к самой светлой (наведение курсора).
/// Чем выше уровень, тем ближе к пользователю.
pub const BG: Color32 = Color32::from_rgb(20, 22, 26);
pub const NAV: Color32 = Color32::from_rgb(27, 30, 35);
pub const CARD: Color32 = Color32::from_rgb(34, 38, 44);
pub const TILE: Color32 = Color32::from_rgb(43, 47, 54);
pub const TILE_HOVER: Color32 = Color32::from_rgb(54, 59, 67);
pub const CARD_BORDER: Color32 = Color32::from_rgb(58, 63, 71);
pub const BORDER_STRONG: Color32 = Color32::from_rgb(82, 88, 97);

// ── Акцент и смысловые цвета ───────────────────────────────────
/// Основной акцент: кнопки, активный раздел, ссылки.
pub const ACCENT: Color32 = Color32::from_rgb(106, 160, 240);
/// Второй акцент: разборы, отчёты, «умные» блоки.
pub const ACCENT_2: Color32 = Color32::from_rgb(96, 190, 180);
/// Успех: разобрано, работает, найдено.
pub const GOOD: Color32 = Color32::from_rgb(92, 200, 150);
/// Внимание: не полностью, не хватает ключа.
pub const WARN: Color32 = Color32::from_rgb(240, 186, 98);
/// Ошибка: не разобрано, сломано, идёт запись.
pub const BAD: Color32 = Color32::from_rgb(240, 90, 96);
/// Справка: нейтральная подсказка.
pub const INFO: Color32 = Color32::from_rgb(130, 190, 235);

// ── Таблицы ────────────────────────────────────────────────────
/// Фон сетки таблицы.
pub const GRID_BG: Color32 = Color32::from_rgb(24, 27, 31);
/// Строка заголовка таблицы.
pub const GRID_HEAD: Color32 = Color32::from_rgb(45, 50, 58);
/// Чередующаяся строка — чуть темнее фона.
pub const GRID_ZEBRA: Color32 = Color32::from_rgb(31, 35, 40);
/// Выделенная строка.
///
/// В egui 0.37 `from_rgba_unmultiplied` — обычная функция, а не const,
/// поэтому для констант есть отдельный вариант `_const`.
pub const GRID_SELECTED: Color32 = Color32::from_rgba_unmultiplied_const(80, 130, 200, 110);

// ── Текст ──────────────────────────────────────────────────────
/// Заголовки и важные значения.
pub const HEADING: Color32 = Color32::from_rgb(240, 242, 245);
/// Обычный текст.
pub const TEXT: Color32 = Color32::from_rgb(214, 219, 226);
/// Пояснения и подписи.
pub const MUTED: Color32 = Color32::from_rgb(158, 166, 176);
/// Едва заметный текст: подписи колонок, счётчики.
pub const FAINT: Color32 = Color32::from_rgb(120, 128, 138);

// ── Текст на цветной подложке ──────────────────────────────────
// Кнопка залита смысловым цветом — текст на ней должен быть тёмным.
pub const ON_COLOR: Color32 = Color32::from_rgb(10, 18, 32);
pub const ON_COLOR_GREEN: Color32 = Color32::from_rgb(10, 24, 24);
pub const ON_COLOR_RED: Color32 = Color32::from_rgb(36, 14, 24);

// Алиасы позволяют сборщику сохранить собственные настройки визуалов, но
// использовать ту же палитру, что и основное приложение.
pub const RECORDER_BG: Color32 = BG;
pub const RECORDER_EXTREME: Color32 = Color32::from_rgb(8, 12, 22);
pub const RECORDER_SURFACE: Color32 = CARD;
pub const RECORDER_TILE: Color32 = TILE;
pub const RECORDER_BORDER: Color32 = CARD_BORDER;
pub const RECORDER_ACCENT: Color32 = ACCENT;
pub const RECORDER_ACCENT_2: Color32 = ACCENT_2;
pub const RECORDER_TEXT: Color32 = HEADING;
pub const RECORDER_MUTED: Color32 = MUTED;
pub const RECORDER_GOOD: Color32 = GOOD;
pub const RECORDER_WARN: Color32 = WARN;

/// Текст обычной строки журнала.
pub const LOG_TEXT: Color32 = TEXT;

// ── Категориальная палитра ─────────────────────────────────────
// Плитки показателей и коды локаций должны различаться между собой,
// но выглядеть частью одной темы. Раньше эти цвета были разбросаны по
// модулям, и половина совпадала с темой, а половина — нет.
/// Фиолетовый: периоды, «умные» блоки, второй акцент.
pub const C_VIOLET: Color32 = Color32::from_rgb(167, 139, 250);
/// Жёлтый: золото, награды, добыча.
pub const C_GOLD: Color32 = Color32::from_rgb(250, 204, 21);
/// Тёплый жёлтый: золото гильдии (чуть темнее предыдущего).
pub const C_AMBER: Color32 = Color32::from_rgb(251, 191, 36);
/// Бирюзовый: предметы, инвентарь.
pub const C_TEAL: Color32 = Color32::from_rgb(45, 212, 191);
/// Оранжевый: хранилища, торговля.
pub const C_ORANGE: Color32 = Color32::from_rgb(251, 146, 60);
/// Красный: опасность, потери.
pub const C_RED: Color32 = Color32::from_rgb(248, 113, 113);
/// Голубой: вода, локации.
pub const C_SKY: Color32 = Color32::from_rgb(56, 189, 248);
/// Розовый: главные точки, элитные зоны.
pub const C_PINK: Color32 = Color32::from_rgb(244, 63, 94);
/// Зелёный: обычные зоны, безопасность.
pub const C_GREEN: Color32 = Color32::from_rgb(74, 222, 128);
/// Нейтральный серый: прочие коды.
pub const C_NEUTRAL: Color32 = Color32::from_rgb(148, 163, 184);

// ── Типографика ───────────────────────────────────────────────
// Шрифтовая шкала: размер берётся отсюда, а не пишется числом в
// каждом месте. Иначе появляется десяток «случайных» кеглей, и
// интерфейс выглядит собранным из разных программ.
/// Заголовок экрана.
pub const FS_TITLE: f32 = 21.0;
/// Заголовок карточки.
pub const FS_CARD_TITLE: f32 = 15.0;
/// Крупное значение в плитке.
pub const FS_VALUE: f32 = 19.0;
/// Обычный текст (совпадает с Body из темы).
pub const FS_BODY: f32 = 13.5;
/// Мелкий текст: пояснения и подписи.
pub const FS_SMALL: f32 = 12.0;
/// Совсем мелкий: счётчики и подписи колонок.
pub const FS_TINY: f32 = 11.0;
/// Едва заметный: метки над полями.
pub const FS_MICRO: f32 = 10.5;
/// Значок раздела.
pub const FS_ICON: f32 = 14.0;
/// Цветная точка в плашке.
pub const FS_DOT: f32 = 9.0;
/// Крупный значок в пустом состоянии.
pub const FS_EMPTY: f32 = 30.0;
/// Значок предупреждения.
pub const FS_WARN: f32 = 16.0;
/// Огромный показатель (проценты покрытия).
pub const FS_HUGE: f32 = 26.0;

// ── Геометрия ──────────────────────────────────────────────────
/// Радиус карточек.
pub const R_CARD: f32 = 8.0;
/// Радиус кнопок и полей ввода.
pub const R_CTRL: f32 = 5.0;
/// Радиус плашек (по сути круг).
pub const R_PILL: f32 = 999.0;
/// Отступ между карточками.
pub const GAP: f32 = 12.0;
/// Внутренний отступ карточки.
pub const PAD: f32 = 14.0;
/// Внутренний отпуск ячейки таблицы.
pub const CELL_PAD: f32 = 12.0;
/// Высота строки заголовка таблицы.
pub const GRID_HEADER_H: f32 = 34.0;
/// Высота строки таблицы.
pub const GRID_ROW_H: f32 = 28.0;

/// Цвет с прозрачностью — для подложек и мягких подсветок.
pub fn tint(c: Color32, alpha: u8) -> Color32 {
    let [r, g, b, _] = c.to_array();
    Color32::from_rgba_unmultiplied(r, g, b, alpha)
}

/// Смешать два цвета: `t = 0` — первый, `t = 1` — второй.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let [ar, ag, ab, _] = a.to_array();
    let [br, bg, bb, _] = b.to_array();
    let l = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(l(ar, br), l(ag, bg), l(ab, bb))
}

/// Насколько успешно что-то разобрано: цвет по доле.
pub fn level_color(fraction: f32) -> Color32 {
    match fraction {
        f if f >= 0.9 => GOOD,
        f if f >= 0.6 => WARN,
        _ => BAD,
    }
}

/// Применить тему к окну: цвета виджетов, шрифты, отступы.
pub fn install(ctx: &egui::Context) {
    install_system_fonts(ctx);

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG;
    visuals.window_fill = CARD;
    visuals.override_text_color = Some(TEXT);
    visuals.extreme_bg_color = RECORDER_EXTREME;
    visuals.faint_bg_color = TILE;
    visuals.hyperlink_color = ACCENT;
    visuals.selection.bg_fill = tint(ACCENT, 70);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT);

    // Обычные элементы (поля ввода, флажки).
    visuals.widgets.noninteractive.bg_fill = TILE;
    visuals.widgets.noninteractive.weak_bg_fill = TILE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.noninteractive.corner_radius = egui::CornerRadius::from(R_CTRL);

    // Кнопки: спокойные в покое, заметные при наведении.
    visuals.widgets.inactive.bg_fill = TILE;
    visuals.widgets.inactive.weak_bg_fill = TILE;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0, BORDER_STRONG);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0, TEXT);
    visuals.widgets.inactive.corner_radius = egui::CornerRadius::from(R_CTRL);

    visuals.widgets.hovered.bg_fill = TILE_HOVER;
    visuals.widgets.hovered.weak_bg_fill = TILE_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0, HEADING);

    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.weak_bg_fill = ACCENT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0, ON_COLOR);

    visuals.widgets.open.bg_fill = TILE_HOVER;
    visuals.widgets.open.weak_bg_fill = TILE_HOVER;

    ctx.set_visuals(visuals);

    ctx.style_mut_of(egui::Theme::Dark, |s| {
        // Шрифтовая шкала: заголовок — средний — мелкий. Размеры держат
        // иерархию без десятка разных кеглей.
        s.text_styles
            .insert(egui::TextStyle::Heading, FontId::proportional(FS_VALUE));
        s.text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(FS_BODY));
        s.text_styles
            .insert(egui::TextStyle::Small, FontId::proportional(FS_SMALL));
        s.text_styles
            .insert(egui::TextStyle::Monospace, FontId::monospace(12.0));
        // Текст переносится всегда — и в вертикальных, и в горизонтальных
        // рядах. По умолчанию egui переносит только в вертикальных, и
        // длинная строка в ряду вылезала за карточку.
        s.wrap_mode = Some(egui::TextWrapMode::Wrap);
        // Плотность как в макете: строки и элементы чуть теснее, чтобы
        // широкие таблицы помещались без лишней прокрутки.
        s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        s.spacing.button_padding = Vec2::new(10.0, 5.0);
        s.spacing.window_margin = egui::Margin::same(12);
        s.spacing.interact_size.y = 22.0;
    });
}

#[cfg(windows)]
/// Поставить системные шрифты: Segoe UI основным, Consolas для чисел и ID,
/// Segoe UI Symbol запасным для значков разделов (◈, ▦, ⚔).
///
/// Раньше здесь был только Symbol-шрифт, и обычный текст рисовался
/// встроенным шрифтом egui — интерфейс выглядел иначе, чем макет.
fn install_system_fonts(ctx: &egui::Context) {
    let Ok(windir) = std::env::var("WINDIR") else {
        return;
    };
    let dir = std::path::PathBuf::from(windir).join("Fonts");
    let mut fonts = egui::FontDefinitions::default();
    let mut add = |file: &str, name: &str, family: egui::FontFamily, front: bool| {
        let Ok(bytes) = std::fs::read(dir.join(file)) else {
            return;
        };
        fonts.font_data.insert(
            name.to_owned(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        if let Some(list) = fonts.families.get_mut(&family) {
            if front {
                list.insert(0, name.to_owned());
            } else {
                list.push(name.to_owned());
            }
        }
    };
    add("segoeui.ttf", "segoeui", egui::FontFamily::Proportional, true);
    add("consola.ttf", "consola", egui::FontFamily::Monospace, true);
    add("seguisym.ttf", "seguisym", egui::FontFamily::Proportional, false);
    add("seguisym.ttf", "seguisym", egui::FontFamily::Monospace, false);
    ctx.set_fonts(fonts);
}

#[cfg(not(windows))]
fn install_system_fonts(_ctx: &egui::Context) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_color_follows_coverage_thresholds() {
        assert_eq!(level_color(1.0), GOOD);
        assert_eq!(level_color(0.9), GOOD);
        assert_eq!(level_color(0.89), WARN);
        assert_eq!(level_color(0.6), WARN);
        assert_eq!(level_color(0.59), BAD);
        assert_eq!(level_color(0.0), BAD);
    }

    #[test]
    fn tint_keeps_color_and_sets_alpha() {
        let c = Color32::from_rgb(10, 20, 30);
        let t = tint(c, 128);
        // egui хранит цвет с предумноженной альфой; наружу отдаём исходный.
        let [r, g, b, a] = t.to_srgba_unmultiplied();
        assert_eq!((r, g, b), (10, 20, 30));
        assert_eq!(a, 128);
    }

    #[test]
    fn mix_moves_from_first_to_second() {
        let a = Color32::from_rgb(0, 0, 0);
        let b = Color32::from_rgb(100, 200, 40);
        let mid = mix(a, b, 0.5);
        let [r, g, bl, _] = mid.to_array();
        assert!((45..=55).contains(&r), "красный ≈ 50, получилось {}", r);
        assert!((95..=105).contains(&g), "зелёный ≈ 100, получилось {}", g);
        assert!((15..=25).contains(&bl), "синий ≈ 20, получилось {}", bl);
        // Крайние точки не выходят за границы.
        assert_eq!(mix(a, b, 0.0), a);
        assert_eq!(mix(a, b, 1.0), b);
    }

    #[test]
    fn mix_clamps_out_of_range_t() {
        let a = Color32::from_rgb(0, 0, 0);
        let b = Color32::from_rgb(10, 10, 10);
        assert_eq!(mix(a, b, -1.0), a);
        assert_eq!(mix(a, b, 2.0), b);
    }
}
