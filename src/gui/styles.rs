//! Five distinct CrackOrTrap UI styles (4 dark + 1 light) with unique palettes,
//! card architectures, typography, background patterns, and workspace layouts.

use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Frame, Margin, Pos2, RichText, Shadow, Stroke,
    StrokeKind, Vec2,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UiStyle {
    Signal,
    CyberHud,
    Terminal,
    Obsidian,
    Daylight,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BgPattern {
    FineGrid,
    CyberGrid,
    Scanlines,
    Dots,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CardChrome {
    /// Clean flat dark panel with subtle 1px border (Signal).
    FlatSoft,
    /// Glowing accent border + bright top accent bar (Cyber HUD).
    NeonHud,
    /// Sharp 0px square ASCII-style framed console box (Terminal).
    SquareBox,
    /// Plush rounded warm card with a bold left vertical accent stripe (Obsidian).
    LeftStripe,
    /// Elevated crisp white paper card with subtle shadow (Daylight).
    ElevatedPaper,
}

#[derive(Debug, Clone, Copy)]
pub struct StylePalette {
    pub style: UiStyle,
    pub is_light: bool,
    pub canvas: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub card_alt: Color32,
    pub border: Color32,
    pub grid: Color32,
    pub text: Color32,
    pub text_strong: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub accent_ink: Color32,
    pub good: Color32,
    pub info: Color32,
    pub warn: Color32,
    pub danger: Color32,
    pub purple: Color32,
    pub card_radius: u8,
    pub control_radius: u8,
    pub bg_pattern: BgPattern,
    pub card_chrome: CardChrome,
    pub mono_ui: bool,
}

impl UiStyle {
    pub const ALL: [Self; 5] = [
        Self::Signal,
        Self::CyberHud,
        Self::Terminal,
        Self::Obsidian,
        Self::Daylight,
    ];

    pub fn from_id(id: &str) -> Self {
        match split_theme_id(id).0 {
            "signal" => Self::Signal,
            "terminal" | "matrix_green" | "matrix" | "amber_terminal" | "amber" => Self::Terminal,
            "obsidian" | "synthwave_purple" | "purple" => Self::Obsidian,
            "daylight" | "light" => Self::Daylight,
            _ => Self::CyberHud,
        }
    }

    pub fn id(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::CyberHud => "cyber_cyan",
            Self::Terminal => "terminal",
            Self::Obsidian => "obsidian",
            Self::Daylight => "daylight",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Signal => "Signal",
            Self::CyberHud => "Cyber HUD",
            Self::Terminal => "Terminal",
            Self::Obsidian => "Obsidian",
            Self::Daylight => "Daylight",
        }
    }

    pub fn mode_tag(self) -> &'static str {
        if self == Self::Daylight {
            "LIGHT"
        } else {
            "DARK"
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Signal => "Slate & mint · Soft flat cards · Split scan board",
            Self::CyberHud => "Deep void & neon · Glowing top-bar HUD · Mono tactical",
            Self::Terminal => "CRT black & phosphor · 0px square boxes · Console feed",
            Self::Obsidian => "Warm carbon & gold · Left-stripe plush · KPI strip",
            Self::Daylight => "Crisp paper & cobalt · Shadowed white cards · Light mode",
        }
    }

    pub fn palette(self) -> StylePalette {
        match self {
            Self::Signal => StylePalette {
                style: self,
                is_light: false,
                canvas: Color32::from_rgb(16, 24, 33),
                sidebar: Color32::from_rgb(16, 25, 37),
                card: Color32::from_rgb(21, 31, 44),
                card_alt: Color32::from_rgb(26, 39, 55),
                border: Color32::from_rgb(42, 57, 75),
                grid: Color32::from_rgba_premultiplied(7, 10, 13, 40),
                text: Color32::from_rgb(237, 244, 254),
                text_strong: Color32::from_rgb(248, 251, 255),
                muted: Color32::from_rgb(159, 175, 195),
                accent: Color32::from_rgb(108, 228, 209),
                accent_ink: Color32::from_rgb(7, 43, 41),
                good: Color32::from_rgb(109, 224, 173),
                info: Color32::from_rgb(121, 186, 255),
                warn: Color32::from_rgb(248, 200, 125),
                danger: Color32::from_rgb(255, 165, 170),
                purple: Color32::from_rgb(189, 147, 249),
                card_radius: 10,
                control_radius: 7,
                bg_pattern: BgPattern::FineGrid,
                card_chrome: CardChrome::FlatSoft,
                mono_ui: false,
            },
            Self::CyberHud => {
                let accent = Color32::from_rgb(0, 240, 255);
                StylePalette {
                    style: self,
                    is_light: false,
                    canvas: Color32::from_rgb(5, 8, 15),
                    sidebar: Color32::from_rgb(8, 13, 24),
                    card: Color32::from_rgb(11, 18, 32),
                    card_alt: Color32::from_rgb(15, 25, 44),
                    border: Color32::from_rgb(28, 46, 78),
                    grid: Color32::from_rgb(12, 23, 40),
                    text: Color32::from_rgb(232, 244, 255),
                    text_strong: Color32::WHITE,
                    muted: Color32::from_rgb(124, 150, 184),
                    accent,
                    accent_ink: Color32::from_rgb(5, 8, 15),
                    good: Color32::from_rgb(5, 255, 161),
                    info: Color32::from_rgb(0, 240, 255),
                    warn: Color32::from_rgb(252, 211, 45),
                    danger: Color32::from_rgb(255, 42, 109),
                    purple: Color32::from_rgb(184, 77, 255),
                    card_radius: 4,
                    control_radius: 3,
                    bg_pattern: BgPattern::CyberGrid,
                    card_chrome: CardChrome::NeonHud,
                    mono_ui: true,
                }
            }
            Self::Terminal => {
                let accent = Color32::from_rgb(57, 255, 136);
                StylePalette {
                    style: self,
                    is_light: false,
                    canvas: Color32::from_rgb(7, 10, 8),
                    sidebar: Color32::from_rgb(9, 13, 10),
                    card: Color32::from_rgb(11, 16, 12),
                    card_alt: Color32::from_rgb(16, 24, 18),
                    border: Color32::from_rgb(38, 72, 48),
                    grid: Color32::from_rgb(11, 21, 15),
                    text: Color32::from_rgb(212, 245, 220),
                    text_strong: Color32::from_rgb(236, 255, 240),
                    muted: Color32::from_rgb(114, 156, 124),
                    accent,
                    accent_ink: Color32::from_rgb(7, 10, 8),
                    good: Color32::from_rgb(57, 255, 136),
                    info: Color32::from_rgb(112, 228, 255),
                    warn: Color32::from_rgb(255, 198, 77),
                    danger: Color32::from_rgb(255, 92, 92),
                    purple: Color32::from_rgb(179, 146, 255),
                    card_radius: 0,
                    control_radius: 0,
                    bg_pattern: BgPattern::Scanlines,
                    card_chrome: CardChrome::SquareBox,
                    mono_ui: true,
                }
            }
            Self::Obsidian => StylePalette {
                style: self,
                is_light: false,
                canvas: Color32::from_rgb(17, 15, 14),
                sidebar: Color32::from_rgb(21, 19, 17),
                card: Color32::from_rgb(27, 24, 22),
                card_alt: Color32::from_rgb(37, 33, 29),
                border: Color32::from_rgb(62, 55, 48),
                grid: Color32::from_rgba_unmultiplied(232, 184, 109, 26),
                text: Color32::from_rgb(242, 236, 228),
                text_strong: Color32::from_rgb(255, 250, 242),
                muted: Color32::from_rgb(164, 152, 139),
                accent: Color32::from_rgb(232, 184, 109),
                accent_ink: Color32::from_rgb(24, 18, 10),
                good: Color32::from_rgb(132, 214, 156),
                info: Color32::from_rgb(138, 186, 242),
                warn: Color32::from_rgb(242, 196, 109),
                danger: Color32::from_rgb(240, 113, 120),
                purple: Color32::from_rgb(200, 155, 235),
                card_radius: 14,
                control_radius: 9,
                bg_pattern: BgPattern::Dots,
                card_chrome: CardChrome::LeftStripe,
                mono_ui: false,
            },
            Self::Daylight => StylePalette {
                style: self,
                is_light: true,
                canvas: Color32::from_rgb(242, 245, 250),
                sidebar: Color32::from_rgb(233, 238, 246),
                card: Color32::from_rgb(255, 255, 255),
                card_alt: Color32::from_rgb(239, 243, 249),
                border: Color32::from_rgb(206, 215, 229),
                grid: Color32::from_rgb(212, 220, 233),
                text: Color32::from_rgb(26, 35, 50),
                text_strong: Color32::from_rgb(13, 20, 32),
                muted: Color32::from_rgb(90, 105, 128),
                accent: Color32::from_rgb(29, 99, 237),
                accent_ink: Color32::WHITE,
                good: Color32::from_rgb(14, 138, 87),
                info: Color32::from_rgb(24, 112, 214),
                warn: Color32::from_rgb(180, 104, 10),
                danger: Color32::from_rgb(200, 35, 62),
                purple: Color32::from_rgb(114, 56, 212),
                card_radius: 8,
                control_radius: 6,
                bg_pattern: BgPattern::Dots,
                card_chrome: CardChrome::ElevatedPaper,
                mono_ui: false,
            },
        }
    }
}

/// An accent color that can be combined with any style, stored as `style+accent` in the settings.
pub struct Accent {
    pub id: &'static str,
    pub name: &'static str,
    dark: Color32,
    light: Color32,
}

impl Accent {
    pub const ALL: [Self; 8] = [
        Self::new("cyan", "Cyan", (56, 214, 240), (0, 118, 148)),
        Self::new("blue", "Blue", (102, 163, 255), (29, 99, 237)),
        Self::new("violet", "Violet", (178, 140, 255), (109, 60, 214)),
        Self::new("pink", "Pink", (255, 128, 192), (196, 32, 122)),
        Self::new("crimson", "Crimson", (255, 92, 122), (196, 30, 58)),
        Self::new("orange", "Orange", (255, 156, 92), (190, 82, 12)),
        Self::new("amber", "Amber", (255, 190, 76), (156, 98, 0)),
        Self::new("green", "Green", (98, 222, 146), (16, 130, 74)),
    ];

    const fn new(
        id: &'static str,
        name: &'static str,
        dark: (u8, u8, u8),
        light: (u8, u8, u8),
    ) -> Self {
        Self {
            id,
            name,
            dark: Color32::from_rgb(dark.0, dark.1, dark.2),
            light: Color32::from_rgb(light.0, light.1, light.2),
        }
    }

    pub fn color(&self, is_light: bool) -> Color32 {
        if is_light {
            self.light
        } else {
            self.dark
        }
    }
}

/// Split a stored theme id into style and optional accent, including ids saved by older versions.
pub fn split_theme_id(id: &str) -> (&str, Option<&str>) {
    match id {
        "crimson_redline" | "crimson" => ("cyber_cyan", Some("crimson")),
        "amber_terminal" | "amber" => ("terminal", Some("amber")),
        _ => match id.split_once('+') {
            Some((style, accent)) => (style, Some(accent)),
            None => (id, None),
        },
    }
}

fn mix(a: Color32, b: Color32, amount: f32) -> Color32 {
    let blend = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * amount).round() as u8;
    Color32::from_rgb(blend(a.r(), b.r()), blend(a.g(), b.g()), blend(a.b(), b.b()))
}

thread_local! {
    static ACTIVE: std::cell::Cell<StylePalette> = std::cell::Cell::new(UiStyle::CyberHud.palette());
}

/// Semantic colors of the active style, for code that has no `Ui` at hand.
pub mod tone {
    use super::{Color32, StylePalette, ACTIVE};

    fn active() -> StylePalette {
        ACTIVE.with(|p| p.get())
    }
    pub fn info() -> Color32 {
        active().info
    }
    pub fn good() -> Color32 {
        active().good
    }
    pub fn danger() -> Color32 {
        active().danger
    }
    pub fn warn() -> Color32 {
        active().warn
    }
    pub fn purple() -> Color32 {
        active().purple
    }
    pub fn text() -> Color32 {
        active().text
    }
    pub fn muted() -> Color32 {
        active().muted
    }
    pub fn border() -> Color32 {
        active().border
    }
    pub fn card_alt() -> Color32 {
        active().card_alt
    }
    pub fn canvas() -> Color32 {
        active().canvas
    }
    /// Text on top of a filled good/info/warn/danger/purple button.
    pub fn ink() -> Color32 {
        if active().is_light {
            Color32::WHITE
        } else {
            Color32::from_rgb(5, 8, 15)
        }
    }
    pub fn tint(color: Color32, alpha: u8) -> Color32 {
        Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), alpha)
    }
}

/// `Button::small` drops the vertical padding, which flattens framed buttons. This keeps them usable.
pub const SMALL_BUTTON: Vec2 = Vec2::new(0.0, 21.0);
pub const INPUT_MARGIN: egui::Margin = egui::Margin::symmetric(8, 5);

/// Placeholder text. The style's text color override would make it look like real input.
pub fn hint(text: impl Into<String>) -> RichText {
    RichText::new(text).color(tone::muted())
}

/// A wrapping row of plain text, without the extra height that rows with buttons need.
pub fn text_row<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 14.0;
        ui.horizontal_wrapped(add).inner
    })
    .inner
}

/// Like `Ui::columns`, but with left-aligned instead of stretched (justified) text.
pub fn text_columns<R>(ui: &mut egui::Ui, count: usize, add: impl FnOnce(&mut [egui::Ui]) -> R) -> R {
    ui.columns(count, |cols| {
        let layout = egui::Layout::top_down(egui::Align::Min);
        let mut inner: Vec<egui::Ui> = cols
            .iter_mut()
            .map(|col| col.new_child(egui::UiBuilder::new().layout(layout)))
            .collect();
        let result = add(&mut inner);
        for (col, ui) in cols.iter_mut().zip(&inner) {
            col.allocate_rect(ui.min_rect(), egui::Sense::hover());
        }
        result
    })
}

pub fn small_button(text: impl Into<egui::WidgetText>) -> egui::Button<'static> {
    egui::Button::new(text).small().min_size(SMALL_BUTTON)
}

fn palette_data_id() -> egui::Id {
    egui::Id::new("crackortrap_active_palette")
}

pub fn store_palette(ctx: &egui::Context, pal: StylePalette) {
    ACTIVE.with(|p| p.set(pal));
    ctx.data_mut(|d| d.insert_temp(palette_data_id(), pal));
}

pub fn current(ui: &egui::Ui) -> StylePalette {
    ui.ctx()
        .data(|d| d.get_temp::<StylePalette>(palette_data_id()))
        .unwrap_or_else(|| UiStyle::CyberHud.palette())
}

pub fn palette_for(raw_id: &str) -> StylePalette {
    let mut pal = UiStyle::from_id(raw_id).palette();
    let accent = split_theme_id(raw_id)
        .1
        .and_then(|id| Accent::ALL.iter().find(|a| a.id == id));
    if let Some(accent) = accent {
        pal.accent = accent.color(pal.is_light);
        pal.accent_ink = if pal.is_light {
            Color32::WHITE
        } else {
            mix(Color32::BLACK, pal.accent, 0.10)
        };
        match pal.style {
            // A phosphor screen has one color, so the whole console follows the accent.
            UiStyle::Terminal => {
                pal.border = mix(pal.canvas, pal.accent, 0.28);
                pal.muted = mix(mix(pal.canvas, pal.accent, 0.62), Color32::WHITE, 0.24);
                pal.text = mix(Color32::WHITE, pal.accent, 0.18);
                pal.grid = mix(pal.canvas, pal.accent, 0.045);
            }
            UiStyle::Obsidian => pal.grid = tone::tint(pal.accent, 26),
            _ => {}
        }
    }
    pal
}

pub fn apply_style_visuals(ctx: &egui::Context, pal: StylePalette, ui_cfg: &crate::config::UiSettings) {
    store_palette(ctx, pal);
    ctx.set_zoom_factor(ui_cfg.ui_scale.clamp(0.75, 1.75));

    let mut visuals = if pal.is_light {
        egui::Visuals::light()
    } else {
        egui::Visuals::dark()
    };

    visuals.window_fill = pal.card;
    visuals.window_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.panel_fill = pal.canvas;
    visuals.faint_bg_color = pal.card;
    visuals.extreme_bg_color = if pal.is_light {
        Color32::from_rgb(247, 249, 252)
    } else {
        pal.sidebar
    };
    visuals.override_text_color = Some(pal.text);
    visuals.selection.bg_fill = Color32::from_rgba_unmultiplied(
        pal.accent.r(),
        pal.accent.g(),
        pal.accent.b(),
        if pal.is_light { 42 } else { 52 },
    );
    visuals.selection.stroke = Stroke::new(1.0_f32, pal.accent);

    let hover_bg = if pal.is_light {
        Color32::from_rgb(225, 234, 248)
    } else {
        Color32::from_rgba_unmultiplied(
            pal.card_alt.r().saturating_add(14),
            pal.card_alt.g().saturating_add(18),
            pal.card_alt.b().saturating_add(22),
            255,
        )
    };
    let active_bg = if pal.is_light {
        Color32::from_rgb(211, 224, 244)
    } else {
        pal.border
    };

    let cr = CornerRadius::same(pal.control_radius);

    visuals.widgets.noninteractive.bg_fill = pal.card;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    visuals.widgets.noninteractive.corner_radius = cr;

    visuals.widgets.inactive.bg_fill = pal.card_alt;
    visuals.widgets.inactive.weak_bg_fill = pal.card_alt;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, pal.border);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, pal.text);
    visuals.widgets.inactive.corner_radius = cr;

    visuals.widgets.hovered.bg_fill = hover_bg;
    visuals.widgets.hovered.weak_bg_fill = hover_bg;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.2_f32, pal.accent);
    visuals.widgets.hovered.fg_stroke = Stroke::new(
        1.0_f32,
        if pal.is_light { pal.text_strong } else { pal.accent },
    );
    visuals.widgets.hovered.corner_radius = cr;

    visuals.widgets.active.bg_fill = active_bg;
    visuals.widgets.active.weak_bg_fill = active_bg;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, pal.accent);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, pal.text_strong);
    visuals.widgets.active.corner_radius = cr;

    visuals.widgets.open.bg_fill = pal.card_alt;
    visuals.widgets.open.weak_bg_fill = pal.card_alt;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, pal.accent);
    visuals.widgets.open.fg_stroke = Stroke::new(1.0_f32, pal.text_strong);
    visuals.widgets.open.corner_radius = cr;

    ctx.set_visuals(visuals);

    let base_fs = ui_cfg.font_size.clamp(10.0, 18.0);
    let mut style = (*ctx.style()).clone();
    let ui_font = if pal.mono_ui {
        FontFamily::Monospace
    } else {
        FontFamily::Proportional
    };
    let body_font = if pal.style == UiStyle::Terminal {
        FontFamily::Monospace
    } else {
        FontFamily::Proportional
    };
    style
        .text_styles
        .insert(egui::TextStyle::Body, FontId::new(base_fs, body_font));
    style.text_styles.insert(
        egui::TextStyle::Button,
        FontId::new((base_fs - 1.0).max(9.5), ui_font.clone()),
    );
    style.text_styles.insert(
        egui::TextStyle::Monospace,
        FontId::monospace((base_fs - 1.0).max(9.5)),
    );
    style.text_styles.insert(
        egui::TextStyle::Small,
        FontId::new((base_fs - 2.0).max(9.0), ui_font.clone()),
    );
    style.text_styles.insert(
        egui::TextStyle::Heading,
        FontId::new(base_fs + 4.0, ui_font),
    );
    style.spacing.item_spacing = match (ui_cfg.compact_mode, pal.style) {
        (true, _) | (_, UiStyle::Terminal) => Vec2::new(6.0, 5.0),
        (_, UiStyle::Obsidian) => Vec2::new(10.0, 10.0),
        _ => Vec2::new(8.0, 8.0),
    };
    style.spacing.button_padding = match (ui_cfg.compact_mode, pal.style) {
        (true, _) | (_, UiStyle::Terminal) => Vec2::new(8.0, 4.0),
        (_, UiStyle::Obsidian) => Vec2::new(13.0, 7.0),
        _ => Vec2::new(11.0, 6.0),
    };
    // Rows start at this height, so labels line up with the buttons next to them.
    style.spacing.interact_size.y = if ui_cfg.compact_mode { 20.0 } else { 24.0 };
    ctx.set_style(style);
}

pub fn paint_background(ui: &egui::Ui, pal: StylePalette) {
    let rect = ui.max_rect();
    let p = ui.painter();
    match pal.bg_pattern {
        BgPattern::FineGrid => {
            let step = 23.0;
            let mut x = rect.min.x;
            while x <= rect.max.x {
                p.line_segment(
                    [Pos2::new(x, rect.min.y), Pos2::new(x, rect.max.y)],
                    Stroke::new(0.6_f32, pal.grid),
                );
                x += step;
            }
            let mut y = rect.min.y;
            while y <= rect.max.y {
                p.line_segment(
                    [Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)],
                    Stroke::new(0.6_f32, pal.grid),
                );
                y += step;
            }
        }
        BgPattern::CyberGrid => {
            let step = 40.0;
            let mut x = rect.min.x;
            while x <= rect.max.x {
                p.line_segment(
                    [Pos2::new(x, rect.min.y), Pos2::new(x, rect.max.y)],
                    Stroke::new(0.6_f32, pal.grid),
                );
                x += step;
            }
            let mut y = rect.min.y;
            while y <= rect.max.y {
                p.line_segment(
                    [Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)],
                    Stroke::new(0.6_f32, pal.grid),
                );
                y += step;
            }
        }
        BgPattern::Scanlines => {
            let step = 5.0;
            let mut y = rect.min.y;
            while y <= rect.max.y {
                p.line_segment(
                    [Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)],
                    Stroke::new(1.0_f32, pal.grid),
                );
                y += step;
            }
        }
        BgPattern::Dots => {
            let step = 24.0;
            let mut y = rect.min.y + 12.0;
            while y <= rect.max.y {
                let mut x = rect.min.x + 12.0;
                while x <= rect.max.x {
                    p.circle_filled(Pos2::new(x, y), 1.1, pal.grid);
                    x += step;
                }
                y += step;
            }
        }
    }
}

pub fn sidebar_brand(ui: &mut egui::Ui, pal: StylePalette) {
    match pal.style {
        UiStyle::Signal => {
            ui.horizontal(|ui| {
                Frame::new()
                    .fill(pal.accent)
                    .corner_radius(CornerRadius::same(7))
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        ui.label(RichText::new("◇").color(pal.accent_ink).strong());
                    });
                ui.label(RichText::new("CrackOrTrap").size(17.0).color(pal.text_strong).strong());
            });
        }
        UiStyle::CyberHud => {
            ui.label(
                RichText::new("◈ CrackOrTrap")
                    .font(FontId::new(15.5, FontFamily::Monospace))
                    .color(pal.accent)
                    .strong(),
            );
            ui.label(
                RichText::new(format!("MALWARE vs CRACK HUD v{}", env!("CARGO_PKG_VERSION")))
                    .font(FontId::monospace(10.0))
                    .color(pal.muted),
            );
        }
        UiStyle::Terminal => {
            Frame::new()
                .fill(pal.card)
                .stroke(Stroke::new(1.0_f32, pal.accent))
                .corner_radius(CornerRadius::ZERO)
                .inner_margin(Margin::symmetric(8, 6))
                .show(ui, |ui| {
                    ui.set_width((ui.available_width() - 4.0).max(0.0));
                    ui.label(
                        RichText::new("> CRACKORTRAP_")
                            .font(FontId::monospace(13.5))
                            .color(pal.accent)
                            .strong(),
                    );
                    ui.label(
                        RichText::new(format!("[v{} // CONSOLE]", env!("CARGO_PKG_VERSION")))
                            .font(FontId::monospace(9.5))
                            .color(pal.muted),
                    );
                });
        }
        UiStyle::Obsidian => {
            ui.horizontal(|ui| {
                Frame::new()
                    .fill(Color32::from_rgba_unmultiplied(pal.accent.r(), pal.accent.g(), pal.accent.b(), 32))
                    .stroke(Stroke::new(1.0_f32, pal.accent))
                    .corner_radius(CornerRadius::same(10))
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        ui.label(RichText::new("✦").color(pal.accent).strong());
                    });
                ui.vertical(|ui| {
                    ui.label(RichText::new("CrackOrTrap").size(16.5).color(pal.text_strong).strong());
                    ui.label(RichText::new("Threat Studio").small().color(pal.accent));
                });
            });
        }
        UiStyle::Daylight => {
            ui.horizontal(|ui| {
                Frame::new()
                    .fill(pal.accent)
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(8, 5))
                    .show(ui, |ui| {
                        ui.label(RichText::new("■").color(pal.accent_ink).strong());
                    });
                ui.vertical(|ui| {
                    ui.label(RichText::new("CrackOrTrap").size(16.5).color(pal.text_strong).strong());
                    ui.label(RichText::new("Security Inspector").small().color(pal.muted));
                });
            });
        }
    }
}

pub fn render_card_sized(
    ui: &mut egui::Ui,
    accent: Color32,
    min_height: Option<f32>,
    add_contents: impl FnOnce(&mut egui::Ui),
) -> f32 {
    let pal = current(ui);
    let target_w = (ui.available_width() - 32.0).max(120.0);
    let eff_accent = accent;

    let (stroke, shadow, margin) = match pal.card_chrome {
        CardChrome::FlatSoft => (
            Stroke::new(1.0_f32, pal.border),
            Shadow::NONE,
            Margin::same(14),
        ),
        CardChrome::NeonHud => (
            Stroke::new(
                1.25_f32,
                Color32::from_rgba_unmultiplied(eff_accent.r(), eff_accent.g(), eff_accent.b(), 165),
            ),
            Shadow::NONE,
            Margin::symmetric(12, 10),
        ),
        CardChrome::SquareBox => (
            Stroke::new(1.0_f32, pal.border),
            Shadow::NONE,
            Margin::symmetric(10, 9),
        ),
        CardChrome::LeftStripe => (
            Stroke::new(1.0_f32, pal.border),
            Shadow::NONE,
            Margin {
                left: 18,
                right: 14,
                top: 14,
                bottom: 14,
            },
        ),
        CardChrome::ElevatedPaper => (
            Stroke::new(1.0_f32, pal.border),
            Shadow {
                offset: [0, 2],
                blur: 8,
                spread: 0,
                color: Color32::from_rgba_unmultiplied(15, 25, 45, 18),
            },
            Margin::same(14),
        ),
    };

    let mut natural_h = 0.0_f32;
    let resp = Frame::new()
        .fill(pal.card)
        .stroke(stroke)
        .shadow(shadow)
        .corner_radius(CornerRadius::same(pal.card_radius))
        .inner_margin(margin)
        .show(ui, |ui| {
            ui.set_width(target_w);
            ui.set_max_width(target_w);
            if let Some(h) = min_height {
                ui.set_min_height(h);
            }
            // Cards inside `ui.columns` would inherit its justified layout, which stretches text.
            let scoped = ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(target_w);
                ui.set_max_width(target_w);
                add_contents(ui);
            });
            natural_h = scoped.response.rect.height();
        });

    let rect = resp.response.rect;
    let p = ui.painter();
    match pal.card_chrome {
        CardChrome::NeonHud => {
            // Subtle top neon highlight bar along the card header
            let top_bar = egui::Rect::from_min_max(
                Pos2::new(rect.min.x + 12.0, rect.min.y),
                Pos2::new((rect.min.x + 84.0).min(rect.max.x - 12.0), rect.min.y + 2.0),
            );
            p.rect_filled(top_bar, CornerRadius::ZERO, eff_accent);
        }
        CardChrome::LeftStripe => {
            // Editorial vertical gold/accent stripe inside left edge
            let stripe = egui::Rect::from_min_max(
                Pos2::new(rect.min.x + 1.0, rect.min.y + 10.0),
                Pos2::new(rect.min.x + 4.5, rect.max.y - 10.0),
            );
            p.rect_filled(stripe, CornerRadius::same(2), eff_accent);
        }
        CardChrome::SquareBox => {
            // Corner L-brackets in accent color for crisp terminal framing
            let len = 8.0_f32;
            let st = Stroke::new(1.5_f32, eff_accent);
            p.line_segment([rect.left_top(), Pos2::new(rect.min.x + len, rect.min.y)], st);
            p.line_segment([rect.left_top(), Pos2::new(rect.min.x, rect.min.y + len)], st);
            p.line_segment([rect.right_bottom(), Pos2::new(rect.max.x - len, rect.max.y)], st);
            p.line_segment([rect.right_bottom(), Pos2::new(rect.max.x, rect.max.y - len)], st);
        }
        CardChrome::FlatSoft | CardChrome::ElevatedPaper => {}
    }

    natural_h
}

/// Renders a visual miniature preview card for each of the 5 UI styles inside UI & Settings.
pub fn style_picker_card(
    ui: &mut egui::Ui,
    style: UiStyle,
    selected: bool,
) -> egui::Response {
    let preview = style.palette();
    let active_pal = current(ui);
    let card_w = 210.0_f32;
    let card_h = 104.0_f32;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(card_w, card_h), egui::Sense::click());
    let p = ui.painter();

    let outer_stroke = if selected {
        Stroke::new(2.0_f32, active_pal.accent)
    } else if resp.hovered() {
        Stroke::new(1.3_f32, preview.accent)
    } else {
        Stroke::new(1.0_f32, active_pal.border)
    };

    let cr = CornerRadius::same(preview.card_radius.min(10));
    p.rect_filled(rect, cr, preview.canvas);
    p.rect_stroke(rect, cr, outer_stroke, StrokeKind::Inside);

    // Mini sidebar + mini cards mockup on the top half
    let mock_top = rect.min.y + 8.0;
    let mock_h = 44.0;
    let sb_rect = egui::Rect::from_min_size(Pos2::new(rect.min.x + 8.0, mock_top), Vec2::new(36.0, mock_h));
    let mini_cr = CornerRadius::same(preview.card_radius.min(5));
    p.rect_filled(sb_rect, mini_cr, preview.sidebar);
    p.rect_stroke(sb_rect, mini_cr, Stroke::new(0.8_f32, preview.border), StrokeKind::Inside);
    // Accent brand dot in mini sidebar
    p.rect_filled(
        egui::Rect::from_min_size(Pos2::new(sb_rect.min.x + 6.0, sb_rect.min.y + 6.0), Vec2::new(24.0, 5.0)),
        CornerRadius::same(preview.control_radius.min(3)),
        preview.accent,
    );

    // Mini workspace cards reflecting the style's unique layout
    let content_x = sb_rect.max.x + 6.0;
    let content_w = rect.max.x - content_x - 8.0;
    match style {
        UiStyle::Obsidian => {
            // Top KPI strip + 2 side-by-side left-stripe cards
            let kpi = egui::Rect::from_min_size(Pos2::new(content_x, mock_top), Vec2::new(content_w, 12.0));
            p.rect_filled(kpi, mini_cr, preview.card);
            p.rect_filled(
                egui::Rect::from_min_size(Pos2::new(kpi.min.x + 1.0, kpi.min.y + 2.0), Vec2::new(2.5, 8.0)),
                CornerRadius::same(1),
                preview.accent,
            );
            let half = (content_w - 4.0) * 0.5;
            for i in 0..2 {
                let c = egui::Rect::from_min_size(
                    Pos2::new(content_x + i as f32 * (half + 4.0), mock_top + 16.0),
                    Vec2::new(half, mock_h - 16.0),
                );
                p.rect_filled(c, mini_cr, preview.card);
                p.rect_filled(
                    egui::Rect::from_min_size(Pos2::new(c.min.x + 1.0, c.min.y + 4.0), Vec2::new(2.5, c.height() - 8.0)),
                    CornerRadius::same(1),
                    preview.accent,
                );
            }
        }
        UiStyle::Terminal => {
            // Full-width stacked 0px square terminal boxes
            let top_box = egui::Rect::from_min_size(Pos2::new(content_x, mock_top), Vec2::new(content_w, 18.0));
            let bot_box = egui::Rect::from_min_size(Pos2::new(content_x, mock_top + 22.0), Vec2::new(content_w, 22.0));
            for b in [top_box, bot_box] {
                p.rect_filled(b, CornerRadius::ZERO, preview.card);
                p.rect_stroke(b, CornerRadius::ZERO, Stroke::new(1.0_f32, preview.accent), StrokeKind::Inside);
            }
        }
        _ => {
            // 2-column split cards
            let half = (content_w - 5.0) * 0.5;
            let left_c = egui::Rect::from_min_size(Pos2::new(content_x, mock_top), Vec2::new(half, mock_h));
            let right_c1 = egui::Rect::from_min_size(Pos2::new(content_x + half + 5.0, mock_top), Vec2::new(half, 19.0));
            let right_c2 = egui::Rect::from_min_size(Pos2::new(content_x + half + 5.0, mock_top + 23.0), Vec2::new(half, 21.0));
            for c in [left_c, right_c1, right_c2] {
                p.rect_filled(c, mini_cr, preview.card);
                let st = if style == UiStyle::CyberHud {
                    Stroke::new(1.0_f32, preview.accent)
                } else {
                    Stroke::new(0.8_f32, preview.border)
                };
                p.rect_stroke(c, mini_cr, st, StrokeKind::Inside);
            }
        }
    }

    // Style name + DARK/LIGHT pill + description
    let title_y = mock_top + mock_h + 7.0;
    let title_galley = p.layout_no_wrap(
        style.display_name().to_string(),
        FontId::new(12.5, if preview.mono_ui { FontFamily::Monospace } else { FontFamily::Proportional }),
        preview.text_strong,
    );
    p.galley(Pos2::new(rect.min.x + 10.0, title_y), title_galley, preview.text_strong);

    let tag_text = if selected {
        format!("✔ {}", style.mode_tag())
    } else {
        style.mode_tag().to_string()
    };
    let tag_galley = p.layout_no_wrap(tag_text, FontId::monospace(9.5), preview.accent_ink);
    let tag_size = tag_galley.size() + Vec2::new(10.0, 3.0);
    let tag_rect = egui::Rect::from_min_size(
        Pos2::new(rect.max.x - tag_size.x - 8.0, title_y),
        tag_size,
    );
    p.rect_filled(tag_rect, CornerRadius::same(preview.control_radius.min(4)), preview.accent);
    p.galley(
        Pos2::new(tag_rect.min.x + 5.0, tag_rect.min.y + 1.5),
        tag_galley,
        preview.accent_ink,
    );

    let desc_galley = p.layout(
        style.description().to_string(),
        FontId::proportional(10.0),
        preview.muted,
        card_w - 20.0,
    );
    p.galley(Pos2::new(rect.min.x + 10.0, title_y + 18.0), desc_galley, preview.muted);

    resp
}

/// Round color swatch used by the accent picker.
pub fn accent_swatch(ui: &mut egui::Ui, color: Color32, selected: bool) -> egui::Response {
    let pal = current(ui);
    let (rect, resp) = ui.allocate_exact_size(Vec2::splat(26.0), egui::Sense::click());
    let painter = ui.painter();
    painter.circle_filled(rect.center(), 9.0, color);
    if selected {
        painter.circle_stroke(rect.center(), 12.0, Stroke::new(2.0_f32, pal.text_strong));
    } else if resp.hovered() {
        painter.circle_stroke(rect.center(), 12.0, Stroke::new(1.0_f32, pal.muted));
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn luminance(c: Color32) -> f32 {
        let channel = |v: u8| {
            let v = v as f32 / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(c.r()) + 0.7152 * channel(c.g()) + 0.0722 * channel(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f32 {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    }

    #[test]
    fn every_style_and_accent_stays_readable() {
        for style in UiStyle::ALL {
            let mut ids = vec![style.id().to_string()];
            ids.extend(Accent::ALL.iter().map(|a| format!("{}+{}", style.id(), a.id)));
            for id in ids {
                let pal = palette_for(&id);
                assert_eq!(pal.style, style, "{id}");
                for (name, color, minimum) in [
                    ("text", pal.text, 7.0),
                    ("muted", pal.muted, 4.5),
                    ("accent", pal.accent, 4.0),
                    ("good", pal.good, 4.0),
                    ("info", pal.info, 4.0),
                    ("warn", pal.warn, 4.0),
                    ("danger", pal.danger, 4.0),
                    ("purple", pal.purple, 4.0),
                ] {
                    let ratio = contrast(color, pal.card);
                    assert!(ratio >= minimum, "{id}: {name} contrast {ratio:.2}");
                }
                assert!(contrast(pal.accent, pal.accent_ink) >= 4.5, "{id}: accent ink");
            }
        }
    }

    #[test]
    fn theme_ids_from_older_versions_still_work() {
        assert_eq!(palette_for("crimson_redline").style, UiStyle::CyberHud);
        assert_eq!(palette_for("amber_terminal").style, UiStyle::Terminal);
        assert_ne!(palette_for("amber_terminal").accent, palette_for("terminal").accent);
        assert_eq!(palette_for("daylight+unknown").accent, palette_for("daylight").accent);
    }
}
