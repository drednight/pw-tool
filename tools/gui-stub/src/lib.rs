#![allow(dead_code, unused_variables, unused_mut, unreachable_code, non_snake_case, non_camel_case_types, clippy::all)]
// Заглушка egui/eframe — только для проверки типов.
//
// Нужна, чтобы собрать `gui.rs` и `datagrid.rs` без настоящего egui:
// в песочнице нет доступа к crates.io, а без сборки нельзя поймать
// ошибку типов или заимствований в интерфейсе.
//
// Сигнатуры сняты с egui 0.37 (их же сверяет `tools/check_egui_api.py`).
// Тела методов пустые: ничего не рисуется, важна только форма.

pub mod egui {
    use std::collections::HashMap;
    use std::sync::Arc;

    // ─────────────────────────── цвет ───────────────────────────

    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Default)]
    pub struct Color32 {
        pub r: u8,
        pub g: u8,
        pub b: u8,
        pub a: u8,
    }

    impl Color32 {
        pub const fn from_rgb(r: u8, g: u8, b: u8) -> Self {
            Self { r, g, b, a: 255 }
        }
        pub const fn from_rgba_unmultiplied(r: u8, g: u8, b: u8, a: u8) -> Self {
            Self { r, g, b, a }
        }
        pub const fn from_rgba_unmultiplied_const(r: u8, g: u8, b: u8, a: u8) -> Self {
            Self { r, g, b, a }
        }
        pub const fn from_gray(c: u8) -> Self {
            Self::from_rgb(c, c, c)
        }
        pub fn to_array(self) -> [u8; 4] {
            [self.r, self.g, self.b, self.a]
        }
        pub const TRANSPARENT: Self = Self::from_rgba_unmultiplied(0, 0, 0, 0);
        pub const BLACK: Self = Self::from_rgb(0, 0, 0);
        pub const WHITE: Self = Self::from_rgb(255, 255, 255);
        pub const RED: Self = Self::from_rgb(255, 0, 0);
        pub const GREEN: Self = Self::from_rgb(0, 255, 0);
        pub const BLUE: Self = Self::from_rgb(0, 0, 255);
        pub const LIGHT_BLUE: Self = Self::from_rgb(0, 155, 255);
        pub const YELLOW: Self = Self::from_rgb(255, 255, 0);
        pub const LIGHT_RED: Self = Self::from_rgb(255, 90, 90);
        pub const LIGHT_GREEN: Self = Self::from_rgb(120, 220, 120);
        pub const LIGHT_YELLOW: Self = Self::from_rgb(240, 220, 100);
    }

    // ─────────────────────────── геометрия ───────────────────────────

    #[derive(Clone, Copy, PartialEq, Debug, Default)]
    pub struct Vec2 {
        pub x: f32,
        pub y: f32,
    }

    impl Vec2 {
        pub const ZERO: Self = Self { x: 0.0, y: 0.0 };
        pub fn new(x: f32, y: f32) -> Self {
            Self { x, y }
        }
        pub fn splat(v: f32) -> Self {
            Self { x: v, y: v }
        }
        pub fn length(self) -> f32 {
            (self.x * self.x + self.y * self.y).sqrt()
        }
    }

    impl From<[f32; 2]> for Vec2 {
        fn from(v: [f32; 2]) -> Self {
            Self::new(v[0], v[1])
        }
    }

    impl std::ops::Add for Vec2 {
        type Output = Self;
        fn add(self, o: Self) -> Self {
            Self::new(self.x + o.x, self.y + o.y)
        }
    }
    impl std::ops::Sub for Vec2 {
        type Output = Self;
        fn sub(self, o: Self) -> Self {
            Self::new(self.x - o.x, self.y - o.y)
        }
    }
    impl std::ops::Mul<f32> for Vec2 {
        type Output = Self;
        fn mul(self, k: f32) -> Self {
            Self::new(self.x * k, self.y * k)
        }
    }
    impl std::ops::Mul<Vec2> for Vec2 {
        type Output = Self;
        fn mul(self, o: Self) -> Self {
            Self::new(self.x * o.x, self.y * o.y)
        }
    }
    impl std::ops::Neg for Vec2 {
        type Output = Self;
        fn neg(self) -> Self {
            Self::new(-self.x, -self.y)
        }
    }

    impl std::ops::Add<Vec2> for Pos2 {
        type Output = Pos2;
        fn add(self, v: Vec2) -> Pos2 {
            Pos2::new(self.x + v.x, self.y + v.y)
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug, Default)]
    pub struct Pos2 {
        pub x: f32,
        pub y: f32,
    }

    impl Pos2 {
        pub const ZERO: Self = Self { x: 0.0, y: 0.0 };
        pub fn new(x: f32, y: f32) -> Self {
            Self { x, y }
        }
    }

    pub fn pos2(x: f32, y: f32) -> Pos2 {
        Pos2::new(x, y)
    }

    #[derive(Clone, Copy, PartialEq, Debug, Default)]
    pub struct Rect {
        pub min: Pos2,
        pub max: Pos2,
    }

    impl Rect {
        pub fn from_min_size(min: Pos2, size: Vec2) -> Self {
            Self {
                min,
                max: Pos2::new(min.x + size.x, min.y + size.y),
            }
        }
        pub fn from_min_max(min: Pos2, max: Pos2) -> Self {
            Self { min, max }
        }
        pub fn from_center_size(center: Pos2, size: Vec2) -> Self {
            Self::from_min_size(
                Pos2::new(center.x - size.x / 2.0, center.y - size.y / 2.0),
                size,
            )
        }
        pub fn width(&self) -> f32 {
            self.max.x - self.min.x
        }
        pub fn height(&self) -> f32 {
            self.max.y - self.min.y
        }
        pub fn size(&self) -> Vec2 {
            Vec2::new(self.width(), self.height())
        }
        pub fn center(&self) -> Pos2 {
            Pos2::new(
                (self.min.x + self.max.x) / 2.0,
                (self.min.y + self.max.y) / 2.0,
            )
        }
        pub fn contains(&self, p: Pos2) -> bool {
            p.x >= self.min.x && p.x <= self.max.x && p.y >= self.min.y && p.y <= self.max.y
        }
        pub fn intersect(&self, o: Rect) -> Rect {
            Rect::from_min_max(
                Pos2::new(self.min.x.max(o.min.x), self.min.y.max(o.min.y)),
                Pos2::new(self.max.x.min(o.max.x), self.max.y.min(o.max.y)),
            )
        }
        pub fn expand(&self, d: f32) -> Rect {
            Rect::from_min_max(
                Pos2::new(self.min.x - d, self.min.y - d),
                Pos2::new(self.max.x + d, self.max.y + d),
            )
        }
        pub fn shrink(&self, d: f32) -> Rect {
            self.expand(-d)
        }
        pub fn left(&self) -> f32 {
            self.min.x
        }
        pub fn right(&self) -> f32 {
            self.max.x
        }
        pub fn top(&self) -> f32 {
            self.min.y
        }
        pub fn bottom(&self) -> f32 {
            self.max.y
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub struct Rangef {
        pub min: f32,
        pub max: f32,
    }

    impl Rangef {
        pub fn new(min: f32, max: f32) -> Self {
            Self { min, max }
        }
    }

    impl From<f32> for Margin {
        fn from(x: f32) -> Self {
            Self::same(x as i8)
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug, Default)]
    pub struct Margin {
        pub left: i8,
        pub right: i8,
        pub top: i8,
        pub bottom: i8,
    }

    impl Margin {
        pub fn same(x: i8) -> Self {
            Self {
                left: x,
                right: x,
                top: x,
                bottom: x,
            }
        }
        pub fn symmetric(x: i8, y: i8) -> Self {
            Self {
                left: x,
                right: x,
                top: y,
                bottom: y,
            }
        }
        pub fn i16(x: i16) -> Self {
            Self::same(x as i8)
        }
        pub fn f32(x: f32) -> Self {
            Self::same(x as i8)
        }
        pub fn ui(x: f32) -> Self {
            Self::same(x as i8)
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum Align {
        Min,
        Center,
        Max,
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    #[allow(non_camel_case_types)]
    pub enum Align2 {
        LEFT_TOP,
        LEFT_CENTER,
        LEFT_BOTTOM,
        CENTER_TOP,
        CENTER_CENTER,
        CENTER_BOTTOM,
        RIGHT_TOP,
        RIGHT_CENTER,
        RIGHT_BOTTOM,
    }

    #[derive(Clone, Copy, PartialEq, Debug, Default)]
    pub struct CornerRadius {
        pub top_left: u8,
        pub top_right: u8,
        pub bottom_right: u8,
        pub bottom_left: u8,
    }

    impl CornerRadius {
        pub fn from(x: f32) -> Self {
            let v = x as u8;
            Self {
                top_left: v,
                top_right: v,
                bottom_right: v,
                bottom_left: v,
            }
        }
        pub fn same(x: u8) -> Self {
            Self {
                top_left: x,
                top_right: x,
                bottom_right: x,
                bottom_left: x,
            }
        }
    }

    impl From<f32> for CornerRadius {
        fn from(x: f32) -> Self {
            Self::from(x)
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug, Default)]
    pub struct Stroke {
        pub width: f32,
        pub color: Color32,
    }

    impl Stroke {
        pub fn new(width: f32, color: Color32) -> Self {
            Self { width, color }
        }
        pub fn none() -> Self {
            Self::new(0.0, Color32::TRANSPARENT)
        }
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum StrokeKind {
        Inside,
        Outside,
        Middle,
    }

    // ─────────────────────────── текст ───────────────────────────

    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub enum TextStyle {
        Body,
        Heading,
        Small,
        Monospace,
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    pub struct FontId {
        pub size: f32,
        pub monospace: bool,
    }

    impl FontId {
        pub fn proportional(size: f32) -> Self {
            Self {
                size,
                monospace: false,
            }
        }
        pub fn monospace(size: f32) -> Self {
            Self {
                size,
                monospace: true,
            }
        }
    }

    #[derive(Clone, PartialEq, Debug)]
    pub struct WidgetText {
        pub text: String,
    }

    impl From<&str> for WidgetText {
        fn from(s: &str) -> Self {
            Self {
                text: s.to_string(),
            }
        }
    }
    impl From<String> for WidgetText {
        fn from(s: String) -> Self {
            Self { text: s }
        }
    }
    impl From<&String> for WidgetText {
        fn from(s: &String) -> Self {
            Self {
                text: s.clone(),
            }
        }
    }
    impl From<std::borrow::Cow<'_, str>> for WidgetText {
        fn from(s: std::borrow::Cow<'_, str>) -> Self {
            Self {
                text: s.into_owned(),
            }
        }
    }
    impl From<Box<str>> for WidgetText {
        fn from(s: Box<str>) -> Self {
            Self {
                text: s.into_string(),
            }
        }
    }
    impl From<&Box<str>> for WidgetText {
        fn from(s: &Box<str>) -> Self {
            Self {
                text: s.to_string(),
            }
        }
    }
    impl From<RichText> for WidgetText {
        fn from(r: RichText) -> Self {
            Self { text: r.text }
        }
    }

    #[derive(Clone, PartialEq, Debug)]
    pub struct RichText {
        pub text: String,
        pub size: Option<f32>,
        pub color: Option<Color32>,
        pub strong: bool,
        pub monospace: bool,
        pub small: bool,
    }

    impl RichText {
        pub fn new(text: impl Into<String>) -> Self {
            Self {
                text: text.into(),
                size: None,
                color: None,
                strong: false,
                monospace: false,
                small: false,
            }
        }
        pub fn size(mut self, s: f32) -> Self {
            self.size = Some(s);
            self
        }
        pub fn color(mut self, c: Color32) -> Self {
            self.color = Some(c);
            self
        }
        pub fn strong(mut self) -> Self {
            self.strong = true;
            self
        }
        pub fn monospace(mut self) -> Self {
            self.monospace = true;
            self
        }
        pub fn small(mut self) -> Self {
            self.small = true;
            self
        }
        pub fn heading(mut self) -> Self {
            self.size = Some(20.0);
            self
        }
        pub fn big(mut self) -> Self {
            self.size = Some(24.0);
            self
        }
        pub fn text(&self) -> &str {
            &self.text
        }
    }

    pub mod text {
        #[derive(Clone, Debug)]
        pub struct Galley {
            pub size: super::Vec2,
        }
        impl Galley {
            pub fn size(&self) -> super::Vec2 {
                self.size
            }
        }
    }

    // ─────────────────────────── ввод ───────────────────────────

    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub enum Key {
        Enter,
        Escape,
        Space,
        Tab,
        ArrowDown,
        ArrowUp,
        ArrowLeft,
        ArrowRight,
        Backspace,
        Delete,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub struct Sense {
        pub click: bool,
        pub drag: bool,
        pub hover: bool,
        pub focusable: bool,
    }

    impl Sense {
        pub fn click() -> Self {
            Self {
                click: true,
                drag: false,
                hover: true,
                focusable: true,
            }
        }
        pub fn hover() -> Self {
            Self {
                click: false,
                drag: false,
                hover: true,
                focusable: false,
            }
        }
        pub fn drag() -> Self {
            Self {
                click: true,
                drag: true,
                hover: true,
                focusable: true,
            }
        }
        pub fn click_and_drag() -> Self {
            Self::drag()
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
    pub struct Id(u64);

    impl Id {
        pub fn with(&self, tuple: impl std::hash::Hash) -> Id {
            use std::hash::Hasher;
            let mut h = std::collections::hash_map::DefaultHasher::new();
            tuple.hash(&mut h);
            Id(h.finish())
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct ViewportInfo {
        pub close_requested: bool,
    }

    impl ViewportInfo {
        pub fn close_requested(&self) -> bool {
            self.close_requested
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct InputState {
        pub pointer_delta: Vec2,
        pub raw: RawInput,
    }

    impl InputState {
        pub fn key_pressed(&self, _desired_key: Key) -> bool {
            false
        }
        pub fn viewport(&self) -> &ViewportInfo {
            unimplemented!()
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct RawInput {
        pub events: Vec<()>,
        pub dropped_files: Vec<Arc<dyn DroppedFile + Send + Sync>>,
    }

    pub trait DroppedFile: core::fmt::Debug {
        fn path(&self) -> &std::path::Path;
        fn bytes(&self) -> Result<Vec<u8>, String>;
    }

    #[derive(Clone, Debug, Default)]
    pub struct DroppedFileStub {
        pub path_buf: std::path::PathBuf,
    }

    impl DroppedFile for DroppedFileStub {
        fn path(&self) -> &std::path::Path {
            &self.path_buf
        }
        fn bytes(&self) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
    }

    // ─────────────────────────── рисование ───────────────────────────

    #[derive(Clone, Debug, Default)]
    pub struct Response {
        pub clicked: bool,
        pub double_clicked: bool,
        pub hovered: bool,
        pub changed: bool,
        pub lost_focus: bool,
        pub dragged: bool,
        pub drag_delta: Vec2,
    }

    impl Response {
        pub fn clicked(&self) -> bool {
            self.clicked
        }
        pub fn double_clicked(&self) -> bool {
            self.double_clicked
        }
        pub fn hovered(&self) -> bool {
            self.hovered
        }
        pub fn changed(&self) -> bool {
            self.changed
        }
        pub fn lost_focus(&self) -> bool {
            self.lost_focus
        }
        pub fn dragged(&self) -> bool {
            self.dragged
        }
        pub fn drag_delta(&self) -> Vec2 {
            self.drag_delta
        }
        pub fn on_hover_text(self, _text: impl Into<WidgetText>) -> Self {
            self
        }
        pub fn on_hover_text_at_pointer(self, _text: impl Into<WidgetText>) -> Self {
            self
        }
        pub fn mark_changed(&mut self) {
            self.changed = true;
        }
    }

    #[derive(Clone, Debug)]
    pub struct InnerResponse<R> {
        pub response: Response,
        pub inner: R,
    }

    impl<R> InnerResponse<R> {
        pub fn response(&self) -> &Response {
            &self.response
        }
    }

    #[derive(Clone, Debug)]
    pub struct CollapsingResponse<R> {
        pub response: Response,
        pub inner: R,
    }

    #[derive(Clone, Debug)]
    pub struct ScrollAreaOutput<R> {
        pub inner: R,
    }

    #[derive(Clone, Debug, Default)]
    pub struct Painter {
        _private: (),
    }

    impl Painter {
        pub fn rect_filled(&self, _rect: Rect, _rounding: impl Into<CornerRadius>, _fill: Color32) {}
        pub fn rect_stroke(
            &self,
            _rect: Rect,
            _rounding: impl Into<CornerRadius>,
            _stroke: impl Into<Stroke>,
            _kind: StrokeKind,
        ) {
        }
        pub fn hline(&self, _x: impl Into<Rangef>, _y: f32, _stroke: impl Into<Stroke>) {}
        pub fn vline(&self, _x: f32, _y: impl Into<Rangef>, _stroke: impl Into<Stroke>) {}
        pub fn circle_filled(&self, _center: Pos2, _radius: f32, _fill: Color32) {}
        pub fn circle_stroke(&self, _center: Pos2, _radius: f32, _stroke: impl Into<Stroke>) {}
        pub fn line_segment(&self, _points: [Pos2; 2], _stroke: impl Into<Stroke>) {}
        pub fn galley(&self, _pos: Pos2, _galley: Arc<text::Galley>, _fallback: Color32) {}
        pub fn layout_no_wrap(&self, text: String, font: FontId, _color: Color32) -> Arc<text::Galley> {
            Arc::new(text::Galley {
                size: Vec2::new(text.len() as f32 * font.size * 0.5, font.size),
            })
        }
        pub fn text(
            &self,
            _pos: Pos2,
            _anchor: Align2,
            _text: impl ToString,
            _font: FontId,
            _color: Color32,
        ) -> Rect {
            Rect::default()
        }
    }

    // ─────────────────────────── вид ───────────────────────────

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Theme {
        Dark,
        Light,
    }

    /// Видимость полос прокрутки (egui 0.37).
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum ScrollBarVisibility {
        AlwaysHidden,
        VisibleWhenNeeded,
        AlwaysVisible,
    }

    /// Контейнеры egui (egui 0.37).
    pub mod containers {
        pub mod scroll_area {
            pub use super::super::ScrollBarVisibility;
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum TextWrapMode {
        Wrap,
        Extend,
    }

    #[derive(Clone, Debug, Default)]
    pub struct Selection {
        pub bg_fill: Color32,
        pub stroke: Stroke,
    }

    #[derive(Clone, Debug, Default)]
    pub struct WidgetVisuals {
        pub bg_fill: Color32,
        pub weak_bg_fill: Color32,
        pub bg_stroke: Stroke,
        pub fg_stroke: Stroke,
        pub corner_radius: CornerRadius,
    }

    #[derive(Clone, Debug, Default)]
    pub struct Widgets {
        pub noninteractive: WidgetVisuals,
        pub inactive: WidgetVisuals,
        pub hovered: WidgetVisuals,
        pub active: WidgetVisuals,
        pub open: WidgetVisuals,
    }

    #[derive(Clone, Debug, Default)]
    pub struct Visuals {
        pub panel_fill: Color32,
        pub window_fill: Color32,
        pub extreme_bg_color: Color32,
        pub faint_bg_color: Color32,
        pub hyperlink_color: Color32,
        pub selection: Selection,
        pub widgets: Widgets,
    }

    impl Visuals {
        pub fn dark() -> Self {
            Self::default()
        }
        pub fn light() -> Self {
            Self::default()
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct Spacing {
        pub item_spacing: Vec2,
        pub button_padding: Vec2,
        pub window_margin: Margin,
        pub interact_size: Vec2,
        /// Настройки прокрутки (egui 0.37).
        pub scroll: ScrollStyle,
    }

    /// Настройки полос прокрутки (egui 0.37).
    #[derive(Clone, Debug, Default)]
    pub struct ScrollStyle {
        pub floating: bool,
        pub content_margin: Margin,
        pub bar_width: f32,
        pub handle_min_length: f32,
        pub bar_inner_margin: f32,
        pub bar_outer_margin: f32,
        pub floating_width: f32,
        pub floating_allocated_width: f32,
        pub floating_dormant_handle_opacity: f32,
        pub floating_dormant_background_opacity: f32,
        pub inhibit_scroll_flinging: bool,
        pub inhibit_scroll_modifiers: bool,
        pub scroll_lock_arrows: bool,
        pub scroll_to_exact_focused: bool,
        pub touch_to_mouse_enabled: bool,
        pub touch_idle_timeout: std::time::Duration,
    }

    /// Построитель области `Ui` (egui 0.37).
    #[derive(Clone, Debug, Default)]
    pub struct UiBuilder {
        max_rect: Option<Rect>,
        layout: Option<Layout>,
    }

    impl UiBuilder {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn max_rect(mut self, rect: Rect) -> Self {
            self.max_rect = Some(rect);
            self
        }
        pub fn layout(mut self, layout: Layout) -> Self {
            self.layout = Some(layout);
            self
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct Style {
        pub text_styles: HashMap<TextStyle, FontId>,
        pub spacing: Spacing,
        pub wrap_mode: Option<TextWrapMode>,
        pub visuals: Visuals,
    }

    #[derive(Clone, Debug, Default)]
    pub struct Memory {
        _private: (),
    }

    #[derive(Clone, Debug, Default)]
    pub struct Context {
        _private: (),
    }

    impl Context {
        pub fn content_rect(&self) -> Rect {
            Rect::default()
        }
        pub fn copy_text(&self, _text: String) {}
        pub fn set_zoom_factor(&self, _factor: f32) {}
        pub fn set_visuals(&self, _visuals: Visuals) {}
        pub fn request_repaint(&self) {}
        pub fn request_repaint_after(&self, _after: std::time::Duration) {}
        pub fn input<R>(&self, reader: impl FnOnce(&InputState) -> R) -> R {
            reader(&InputState::default())
        }
        pub fn style_mut_of(&self, _theme: Theme, _f: impl FnOnce(&mut Style)) {}
        pub fn send_viewport_cmd(&self, _cmd: ViewportCommand) {}
        pub fn memory(&self) -> &Memory {
            unimplemented!()
        }
        /// Позиция курсора мыши в окне (egui 0.37).
        pub fn pointer_hover_pos(&self) -> Option<Pos2> {
            None
        }
    }

    // ─────────────────────────── виджеты ───────────────────────────

    pub trait Widget {
        fn ui(self, ui: &mut Ui) -> Response;
    }

    #[derive(Clone, Debug)]
    pub struct Label {
        text: WidgetText,
    }

    impl Label {
        pub fn new(text: impl Into<WidgetText>) -> Self {
            Self { text: text.into() }
        }
        pub fn wrap(mut self) -> Self {
            self
        }
        pub fn truncate(mut self) -> Self {
            self
        }
    }

    impl Widget for Label {
        fn ui(self, _ui: &mut Ui) -> Response {
            Response::default()
        }
    }

    #[derive(Clone, Debug)]
    pub struct Button {
        text: WidgetText,
    }

    impl Button {
        pub fn new(text: impl Into<WidgetText>) -> Self {
            Self { text: text.into() }
        }
        pub fn fill(mut self, _color: Color32) -> Self {
            self
        }
        pub fn stroke(mut self, _stroke: impl Into<Stroke>) -> Self {
            self
        }
        pub fn corner_radius(mut self, _r: impl Into<CornerRadius>) -> Self {
            self
        }
        pub fn min_size(mut self, _size: Vec2) -> Self {
            self
        }
        pub fn text_color(mut self, _c: Color32) -> Self {
            self
        }
        pub fn wrap(mut self) -> Self {
            self
        }
    }

    impl Widget for Button {
        fn ui(self, _ui: &mut Ui) -> Response {
            Response::default()
        }
    }

    #[derive(Clone, Debug)]
    pub struct TextEdit {
        text: String,
    }

    impl TextEdit {
        pub fn singleline(text: &mut String) -> Self {
            Self {
                text: text.clone(),
            }
        }
        pub fn multiline(text: &mut String) -> Self {
            Self {
                text: text.clone(),
            }
        }
        pub fn desired_width(mut self, _w: f32) -> Self {
            self
        }
        pub fn desired_rows(mut self, _rows: usize) -> Self {
            self
        }
        pub fn hint_text(mut self, _hint: impl Into<WidgetText>) -> Self {
            self
        }
        pub fn font(mut self, _font: FontId) -> Self {
            self
        }
        pub fn clip_text(mut self, _b: bool) -> Self {
            self
        }
        pub fn interactive(mut self, _interactive: bool) -> Self {
            self
        }
    }

    impl Widget for TextEdit {
        fn ui(self, _ui: &mut Ui) -> Response {
            Response::default()
        }
    }

    /// Число, с которым работает DragValue (как `emath::Numeric`).
    pub trait Numeric: Copy + PartialOrd + PartialEq {
        fn from_f64(v: f64) -> Self;
        fn to_f64(self) -> f64;
    }
    macro_rules! impl_numeric {
        ($t:ty) => {
            impl Numeric for $t {
                fn from_f64(v: f64) -> Self {
                    v as $t
                }
                fn to_f64(self) -> f64 {
                    self as f64
                }
            }
        };
    }
    impl_numeric!(f32);
    impl_numeric!(f64);
    impl_numeric!(i8);
    impl_numeric!(i16);
    impl_numeric!(i32);
    impl_numeric!(i64);
    impl_numeric!(u8);
    impl_numeric!(u16);
    impl_numeric!(u32);
    impl_numeric!(u64);
    impl_numeric!(usize);
    impl_numeric!(isize);

    #[derive(Clone, Debug)]
    pub struct DragValue {
        value: f64,
    }

    impl DragValue {
        pub fn new<Num: Numeric>(value: &mut Num) -> Self {
            Self {
                value: value.to_f64(),
            }
        }
        pub fn range<Num: Numeric>(mut self, _range: std::ops::RangeInclusive<Num>) -> Self {
            self
        }
        pub fn speed(mut self, _speed: f64) -> Self {
            self
        }
        pub fn suffix(mut self, _suffix: impl Into<WidgetText>) -> Self {
            self
        }
        pub fn prefix(mut self, _prefix: impl Into<WidgetText>) -> Self {
            self
        }
    }

    impl Widget for DragValue {
        fn ui(self, _ui: &mut Ui) -> Response {
            Response::default()
        }
    }

    #[derive(Clone, Debug)]
    pub struct Slider {
        value: f32,
    }

    impl Slider {
        pub fn new<Num: Numeric>(value: &mut Num, _range: impl Into<std::ops::RangeInclusive<Num>>) -> Self {
            Self {
                value: value.to_f64() as f32,
            }
        }
        pub fn range(mut self, _range: std::ops::RangeInclusive<f32>) -> Self {
            self
        }
        pub fn suffix(mut self, _suffix: impl Into<WidgetText>) -> Self {
            self
        }
        pub fn text(mut self, _text: impl Into<WidgetText>) -> Self {
            self
        }
    }

    impl Widget for Slider {
        fn ui(self, _ui: &mut Ui) -> Response {
            Response::default()
        }
    }

    #[derive(Clone, Debug)]
    pub struct ProgressBar {
        value: f32,
    }

    impl ProgressBar {
        pub fn new(value: f32) -> Self {
            Self { value }
        }
        pub fn desired_width(mut self, _w: f32) -> Self {
            self
        }
        pub fn desired_height(mut self, _h: f32) -> Self {
            self
        }
        pub fn show_percentage(mut self) -> Self {
            self
        }
        pub fn animate(mut self, _animate: bool) -> Self {
            self
        }
        pub fn fill(mut self, _color: Color32) -> Self {
            self
        }
        pub fn text(mut self, _text: impl Into<WidgetText>) -> Self {
            self
        }
    }

    impl Widget for ProgressBar {
        fn ui(self, _ui: &mut Ui) -> Response {
            Response::default()
        }
    }

    #[derive(Clone, Debug)]
    pub struct ComboBox {
        id: Id,
        selected_text: String,
    }

    impl ComboBox {
        pub fn from_id_salt(id_salt: impl std::hash::Hash) -> Self {
            Self {
                id: Id::with(&Id(0), id_salt),
                selected_text: String::new(),
            }
        }
        pub fn selected_text(mut self, text: impl Into<String>) -> Self {
            self.selected_text = text.into();
            self
        }
        pub fn width(mut self, _w: f32) -> Self {
            self
        }
        pub fn show_ui<R>(&self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: add_contents(ui),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct Grid {
        num_columns: usize,
    }

    impl Grid {
        pub fn new(_id_salt: impl std::hash::Hash) -> Self {
            Self { num_columns: 1 }
        }
        pub fn num_columns(mut self, num_columns: usize) -> Self {
            self.num_columns = num_columns;
            self
        }
        pub fn striped(mut self, _striped: bool) -> Self {
            self
        }
        pub fn spacing(mut self, _spacing: impl Into<Vec2>) -> Self {
            self
        }
        /// Максимальная ширина колонки (egui 0.37).
        pub fn max_col_width(mut self, _width: f32) -> Self {
            self
        }
        pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: add_contents(ui),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct ScrollArea {
        vertical: bool,
        horizontal: bool,
        max_height: Option<f32>,
        min_scrolled_height: f32,
        auto_shrink: [bool; 2],
        stick_to_bottom: bool,
        id_salt: String,
    }

    impl ScrollArea {
        pub fn vertical() -> Self {
            Self {
                vertical: true,
                horizontal: false,
                max_height: None,
                min_scrolled_height: 0.0,
                auto_shrink: [true; 2],
                stick_to_bottom: false,
                id_salt: String::new(),
            }
        }
        pub fn horizontal() -> Self {
            Self {
                vertical: false,
                horizontal: true,
                max_height: None,
                min_scrolled_height: 0.0,
                auto_shrink: [true; 2],
                stick_to_bottom: false,
                id_salt: String::new(),
            }
        }
        pub fn both() -> Self {
            Self {
                vertical: true,
                horizontal: true,
                max_height: None,
                min_scrolled_height: 0.0,
                auto_shrink: [true; 2],
                stick_to_bottom: false,
                id_salt: String::new(),
            }
        }
        pub fn max_height(mut self, h: f32) -> Self {
            self.max_height = Some(h);
            self
        }
        pub fn min_scrolled_height(mut self, h: f32) -> Self {
            self.min_scrolled_height = h;
            self
        }
        pub fn auto_shrink(mut self, v: [bool; 2]) -> Self {
            self.auto_shrink = v;
            self
        }
        /// Видимость полос прокрутки (egui 0.37).
        pub fn scroll_bar_visibility(mut self, _v: ScrollBarVisibility) -> Self {
            self
        }
        pub fn stick_to_bottom(mut self, stick: bool) -> Self {
            self.stick_to_bottom = stick;
            self
        }
        pub fn id_salt(mut self, id_salt: impl std::hash::Hash) -> Self {
            self.id_salt = String::new();
            self
        }
        pub fn show<R>(
            &self,
            ui: &mut Ui,
            add_contents: impl FnOnce(&mut Ui) -> R,
        ) -> ScrollAreaOutput<R> {
            ScrollAreaOutput {
                inner: add_contents(ui),
            }
        }
        pub fn show_viewport<R>(
            &self,
            ui: &mut Ui,
            add_contents: impl FnOnce(&mut Ui, Rect) -> R,
        ) -> ScrollAreaOutput<R> {
            ScrollAreaOutput {
                inner: add_contents(ui, Rect::default()),
            }
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Direction {
        Up,
        Down,
        Left,
        Right,
    }

    #[derive(Clone, Debug)]
    pub struct Layout {
        direction: Direction,
        align: Align,
    }

    impl Layout {
        pub fn top_down(align: Align) -> Self {
            Self {
                direction: Direction::Down,
                align,
            }
        }
        pub fn right_to_left(align: Align) -> Self {
            Self {
                direction: Direction::Right,
                align,
            }
        }
        pub fn left_to_right(align: Align) -> Self {
            Self {
                direction: Direction::Right,
                align,
            }
        }
        pub fn bottom_up(align: Align) -> Self {
            Self {
                direction: Direction::Up,
                align,
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct Frame {
        fill: Option<Color32>,
        stroke: Option<Stroke>,
        inner_margin: Margin,
        corner_radius: CornerRadius,
    }

    impl Frame {
        pub fn new() -> Self {
            Self {
                fill: None,
                stroke: None,
                inner_margin: Margin::same(0),
                corner_radius: CornerRadius::same(0),
            }
        }
        pub fn fill(mut self, c: Color32) -> Self {
            self.fill = Some(c);
            self
        }
        pub fn stroke(mut self, s: impl Into<Stroke>) -> Self {
            self.stroke = Some(s.into());
            self
        }
        pub fn inner_margin(mut self, m: impl Into<Margin>) -> Self {
            self.inner_margin = m.into();
            self
        }
        pub fn outer_margin(mut self, _m: impl Into<Margin>) -> Self {
            self
        }
        pub fn corner_radius(mut self, r: impl Into<CornerRadius>) -> Self {
            self.corner_radius = r.into();
            self
        }
        pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: add_contents(ui),
            }
        }
    }

    impl Default for Frame {
        fn default() -> Self {
            Self::new()
        }
    }

    #[derive(Clone, Debug)]
    pub struct Panel {
        id: &'static str,
        side: Direction,
        exact_size: Option<f32>,
        frame: Option<Frame>,
    }

    impl Panel {
        pub fn top(id: &'static str) -> Self {
            Self {
                id,
                side: Direction::Down,
                exact_size: None,
                frame: None,
            }
        }
        pub fn bottom(id: &'static str) -> Self {
            Self {
                id,
                side: Direction::Up,
                exact_size: None,
                frame: None,
            }
        }
        pub fn left(id: &'static str) -> Self {
            Self {
                id,
                side: Direction::Right,
                exact_size: None,
                frame: None,
            }
        }
        pub fn right(id: &'static str) -> Self {
            Self {
                id,
                side: Direction::Left,
                exact_size: None,
                frame: None,
            }
        }
        pub fn frame(mut self, frame: Frame) -> Self {
            self.frame = Some(frame);
            self
        }
        pub fn exact_size(mut self, size: f32) -> Self {
            self.exact_size = Some(size);
            self
        }
        pub fn default_size(mut self, size: f32) -> Self {
            self.exact_size = Some(size);
            self
        }
        pub fn resizable(mut self, _r: bool) -> Self {
            self
        }
        pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: add_contents(ui),
            }
        }
    }

    #[derive(Clone, Debug, Default)]
    pub struct CentralPanel {
        frame: Option<Frame>,
    }

    impl CentralPanel {
        pub fn default() -> Self {
            Self { frame: None }
        }
        pub fn frame(mut self, frame: Frame) -> Self {
            self.frame = Some(frame);
            self
        }
        pub fn show<R>(self, ui: &mut Ui, add_contents: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: add_contents(ui),
            }
        }
    }

    #[derive(Clone, Debug)]
    pub struct ViewportBuilder {
        inner_size: Vec2,
        min_inner_size: Vec2,
        title: String,
        icon: Option<IconData>,
    }

    impl Default for ViewportBuilder {
        fn default() -> Self {
            Self {
                inner_size: Vec2::ZERO,
                min_inner_size: Vec2::ZERO,
                title: String::new(),
                icon: None,
            }
        }
    }

    impl ViewportBuilder {
        pub fn with_inner_size(mut self, size: impl Into<Vec2>) -> Self {
            self.inner_size = size.into();
            self
        }
        pub fn with_min_inner_size(mut self, size: impl Into<Vec2>) -> Self {
            self.min_inner_size = size.into();
            self
        }
        pub fn with_title(mut self, title: impl Into<String>) -> Self {
            self.title = title.into();
            self
        }
        pub fn with_icon(mut self, icon: IconData) -> Self {
            self.icon = Some(icon);
            self
        }
    }

    #[derive(Clone, Debug)]
    pub struct IconData {
        pub rgba: Vec<u8>,
        pub width: usize,
        pub height: usize,
    }

    #[derive(Clone, Debug)]
    pub enum ViewportCommand {
        Close,
        CancelClose,
        Visible(bool),
        Minimized(bool),
        RequestPaintWhileHidden,
        Title(String),
        InnerSize(Vec2),
        Position(Pos2),
        Maximized(bool),
        Fullscreen(bool),
        Focus,
        RequestUserAttention,
    }

    #[derive(Clone, Debug)]
    pub struct Ui {
        _private: (),
    }

    impl std::ops::Deref for Ui {
        type Target = Context;

        fn deref(&self) -> &Self::Target {
            self.ctx()
        }
    }

    impl Ui {
        pub fn ctx(&self) -> &Context {
            unimplemented!()
        }
        pub fn painter(&self) -> &Painter {
            unimplemented!()
        }
        pub fn style(&self) -> &Arc<Style> {
            unimplemented!()
        }
        pub fn min_rect(&self) -> Rect {
            Rect::default()
        }
        pub fn available_width(&self) -> f32 {
            0.0
        }
        pub fn available_height(&self) -> f32 {
            0.0
        }
        pub fn set_min_width(&mut self, _width: f32) {}
        pub fn set_min_height(&mut self, _height: f32) {}
        pub fn make_persistent_id(&self, _id_salt: impl std::hash::Hash) -> Id {
            Id(0)
        }
        pub fn scope_id(&self) -> Id {
            Id(0)
        }
        pub fn interact(&self, _rect: Rect, _id: Id, _sense: Sense) -> Response {
            Response::default()
        }
        pub fn allocate_exact_size(&mut self, _size: Vec2, _sense: Sense) -> (Rect, Response) {
            (Rect::default(), Response::default())
        }
        pub fn allocate_ui_with_layout<R>(
            &mut self,
            _desired_size: Vec2,
            _layout: Layout,
            _body: impl FnOnce(&mut Ui) -> R,
        ) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        pub fn with_layout<R>(
            &mut self,
            _layout: Layout,
            _body: impl FnOnce(&mut Ui) -> R,
        ) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        pub fn add(&mut self, _widget: impl Widget) -> Response {
            Response::default()
        }
        pub fn add_sized(&mut self, _size: impl Into<Vec2>, _widget: impl Widget) -> Response {
            Response::default()
        }
        pub fn add_enabled(&mut self, _enabled: bool, _widget: impl Widget) -> Response {
            Response::default()
        }
        pub fn add_space(&mut self, _amount: f32) {}
        pub fn label(&mut self, _text: impl Into<WidgetText>) -> Response {
            Response::default()
        }
        pub fn button(&mut self, _text: impl Into<WidgetText>) -> Response {
            Response::default()
        }
        pub fn small_button(&mut self, _text: impl Into<WidgetText>) -> Response {
            Response::default()
        }
        pub fn checkbox(&mut self, _checked: &mut bool, _text: impl Into<WidgetText>) -> Response {
            Response::default()
        }
        pub fn selectable_label(&mut self, _checked: bool, _text: impl Into<WidgetText>) -> Response {
            Response::default()
        }
        pub fn selectable_value<T: PartialEq>(
            &mut self,
            _value: &mut T,
            _value_to_select: T,
            _text: impl Into<WidgetText>,
        ) -> Response {
            Response::default()
        }
        pub fn separator(&mut self) -> Response {
            Response::default()
        }
        pub fn horizontal<R>(&mut self, _add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        pub fn horizontal_wrapped<R>(&mut self, _add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        /// Горизонтальная строка с выравниванием по верху (egui 0.37).
        pub fn horizontal_top<R>(&mut self, _add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        /// Вложенная область с собственными отступами (egui 0.37).
        pub fn scope_builder<R>(
            &mut self,
            _builder: UiBuilder,
            _add: impl FnOnce(&mut Ui) -> R,
        ) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        /// Подпись заданным цветом (egui 0.37).
        pub fn colored_label(&mut self, _color: Color32, _text: impl Into<WidgetText>) -> Response {
            Response::default()
        }
        /// Отступы области (egui 0.37).
        pub fn spacing_mut(&mut self) -> &mut Spacing {
            unimplemented!()
        }
        pub fn vertical<R>(&mut self, _add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        pub fn vertical_centered<R>(&mut self, _add: impl FnOnce(&mut Ui) -> R) -> InnerResponse<R> {
            InnerResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        pub fn collapsing<R>(
            &mut self,
            _header: impl Into<WidgetText>,
            _add: impl FnOnce(&mut Ui) -> R,
        ) -> CollapsingResponse<R> {
            CollapsingResponse {
                response: Response::default(),
                inner: panic!("заглушка egui"),
            }
        }
        pub fn columns<R>(&mut self, _columns: usize, _add: impl FnOnce(&mut [Ui]) -> R) -> R {
            panic!("заглушка egui")
        }
        pub fn end_row(&mut self) {}
    }
}

// ─────────────────────────── eframe ───────────────────────────

/// Кадр отрисовки. В настоящем eframe здесь куча полей, но интерфейсу
/// PWtool нужно только то, что он использует.
pub struct Frame {
    _private: (),
}

/// Контекст создания приложения.
pub struct CreationContext<'a> {
    pub egui_ctx: egui::Context,
    pub integration_context: std::marker::PhantomData<&'a ()>,
}

/// Ошибка запуска окна.
#[derive(Debug)]
pub struct Error {
    msg: String,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.msg)
    }
}

impl std::error::Error for Error {}

/// Приложение: то, что рисует окно.
pub trait App {
    /// Вызывается перед отрисовкой, в том числе когда окно скрыто.
    fn logic(&mut self, ctx: &egui::Context, frame: &mut Frame) {
        _ = (ctx, frame);
    }

    /// Основная отрисовка.
    fn ui(&mut self, ui: &mut egui::Ui, frame: &mut Frame);

    /// Вызывается при выходе.
    fn on_exit(&mut self) {}
}

/// Параметры окна.
#[derive(Clone, Debug, Default)]
pub struct NativeOptions {
    pub viewport: egui::ViewportBuilder,
    pub follow_system_theme: bool,
    pub persist_window: bool,
}

/// Запустить приложение. В заглушке ничего не запускается.
pub fn run_native(
    _app_name: &str,
    _options: NativeOptions,
    _creator: Box<dyn FnOnce(&CreationContext<'_>) -> Result<Box<dyn App>, String>>,
) -> Result<(), Error> {
    Err(Error {
        msg: "заглушка eframe: собрать настоящее окно нельзя".into(),
    })
}
