//! Deterministic SVG renderer driven exclusively by scene snapshots and theme tokens.

use core::fmt::Write as _;

use auxos_theme::{ComponentRole, Easing, Elevation, MotionRole, Paint, StyleState, TextRole};

use crate::layout::{
    DESIGN_HEIGHT, DESIGN_WIDTH, DesignRect, PALETTE_HEADER_HEIGHT, PROTECTED_BAND,
    TITLE_BAR_HEIGHT, WindowId, control_center_rect, editor_file_row_rect, editor_main_rect,
    editor_sidebar_rect, monitor_live_rect, palette_input_rect, palette_rect,
    protected_cancel_rect, protected_confirm_rect, terminal_input_rect, top_bar_command_rect,
    top_bar_control_center_rect, top_bar_notifications_rect, top_bar_rect, top_bar_workspace_rect,
};
use crate::model::{
    Accent, AssistantNodeScene, CLOCK_DATE, CLOCK_TIME, ControlCenterScene, DesktopScene,
    EditorScene, MonitorScene, PaletteIcon, PaletteScene, ProtectedPromptScene, TerminalScene,
    ToggleIcon, WindowScene,
};
use crate::theme::{Rgb, Theme};

/// Render a complete deterministic SVG document for the desktop scene.
pub fn render_svg(scene: &DesktopScene) -> String {
    Painter {
        out: String::new(),
        scene,
        theme: &scene.theme,
    }
    .paint()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Anchor {
    Start,
    Middle,
    End,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Family {
    Sans,
    Mono,
}

#[derive(Debug, Clone, Copy)]
struct TextSpec<'a> {
    content: &'a str,
    size: i32,
    weight: u16,
    fill: Rgb,
    anchor: Anchor,
    family: Family,
    tracking_tenths: i32,
}

impl<'a> TextSpec<'a> {
    const fn new(content: &'a str, size: i32, weight: u16, fill: Rgb) -> Self {
        Self {
            content,
            size,
            weight,
            fill,
            anchor: Anchor::Start,
            family: Family::Sans,
            tracking_tenths: 0,
        }
    }

    const fn mono(self) -> Self {
        Self {
            family: Family::Mono,
            ..self
        }
    }

    const fn anchor(self, anchor: Anchor) -> Self {
        Self { anchor, ..self }
    }

    const fn tracking(self, tracking_tenths: i32) -> Self {
        Self {
            tracking_tenths,
            ..self
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Icon {
    Search,
    Bell,
    Sliders,
    Wifi,
    Focus,
    NightLight,
    Volume,
    Shield,
    Doc,
    Sparkle,
    Check,
    ChevronDown,
    Battery,
    Workspace,
    Lock,
    Window,
}

struct Painter<'a> {
    out: String,
    scene: &'a DesktopScene,
    theme: &'a Theme,
}

impl<'a> Painter<'a> {
    fn paint(mut self) -> String {
        let rtl = self.scene.rtl;
        let reduced = self.scene.reduced_motion;
        let pulse = self.theme.motion(MotionRole::OverlayOpen);
        let _ = writeln!(
            self.out,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{DESIGN_WIDTH}\" height=\"{DESIGN_HEIGHT}\" viewBox=\"0 0 {DESIGN_WIDTH} {DESIGN_HEIGHT}\" role=\"img\" aria-labelledby=\"auxos-title auxos-desc\" data-theme=\"ink-lumen\" data-appearance=\"{}\" data-direction=\"{}\" data-scale=\"{}\" data-reduced-motion=\"{reduced}\" data-contrast=\"{}\" data-workspace=\"{}\">",
            self.theme.appearance.name(),
            if rtl { "rtl" } else { "ltr" },
            self.scene.scale_percent,
            self.scene.contrast_mode.label(),
            escape_xml(&self.scene.workspace_name),
        );
        let _ = writeln!(
            self.out,
            "<title id=\"auxos-title\">AuxOS Desktop Showcase — {}</title>\n<desc id=\"auxos-desc\">Headless AuxOS desktop in the Ink &amp; Lumen theme with Files &amp; Editor, Terminal, Notes &amp; Assistant, System Monitor, Control Center and the system-owned protected approval prompt.</desc>",
            escape_xml(&self.scene.workspace_name),
        );
        if pulse.animates {
            let cycle_ms = u32::from(pulse.spring_ms) * 2;
            let _ = writeln!(
                self.out,
                "<style>.auxos-live{{animation:auxos-pulse {cycle_ms}ms {} infinite}}@keyframes auxos-pulse{{0%,100%{{opacity:1}}50%{{opacity:.35}}}}@media (prefers-reduced-motion:reduce){{.auxos-live{{animation:none}}}}</style>",
                easing_css(pulse.easing),
            );
        }
        self.draw_defs();
        self.draw_background();
        self.draw_top_bar();
        self.draw_windows();
        if self.scene.control_center.open {
            self.draw_control_center();
        }
        if let Some(palette) = &self.scene.palette {
            self.draw_palette(palette);
        }
        if let Some(prompt) = &self.scene.protected_prompt {
            self.draw_protected(prompt);
        }
        self.out.push_str("</svg>\n");
        self.out
    }

    fn put(&mut self, content: &str) {
        self.out.push_str(content);
    }

    fn rgb(&self, color: Rgb) -> String {
        color.hex()
    }

    fn accent(&self, accent: Accent) -> Rgb {
        match accent {
            Accent::Indigo => self.theme.color.indigo_bright,
            Accent::Teal => self.theme.color.teal,
            Accent::Amber => self.theme.color.amber_bright,
            Accent::Rose => self.theme.color.rose,
            Accent::Green => self.theme.color.green,
        }
    }

    fn strong_accent(&self, accent: Accent) -> Rgb {
        match accent {
            Accent::Indigo => self.theme.color.indigo,
            Accent::Teal => self.theme.color.teal,
            Accent::Amber => self.theme.color.amber_bright,
            Accent::Rose => self.theme.color.rose,
            Accent::Green => self.theme.color.green,
        }
    }

    fn soft_accent(&self, accent: Accent) -> Rgb {
        match accent {
            Accent::Indigo => self.theme.color.accent_soft,
            Accent::Teal => self.theme.color.teal_soft,
            Accent::Amber => self.theme.color.amber_soft,
            Accent::Rose => self.theme.color.accent_soft,
            Accent::Green => self.theme.color.teal_soft,
        }
    }

    fn shadow_attr(&self, elevation: Elevation, id: &str) -> String {
        if self.theme.elevation_shadow(elevation).color.a == 0 {
            String::new()
        } else {
            format!(" filter=\"url(#{id})\"")
        }
    }

    fn rect_fill(&mut self, rect: DesignRect, rx: i32, fill: Rgb) {
        let hex = self.rgb(fill);
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{rx}\" fill=\"{hex}\"/>",
            rect.x, rect.y, rect.width, rect.height
        );
    }

    fn rect_fill_opacity(&mut self, rect: DesignRect, rx: i32, fill: Rgb, opacity: &str) {
        let hex = self.rgb(fill);
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{rx}\" fill=\"{hex}\" fill-opacity=\"{opacity}\"/>",
            rect.x, rect.y, rect.width, rect.height
        );
    }

    fn rect_gradient(&mut self, rect: DesignRect, rx: i32, gradient: &str) {
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{rx}\" fill=\"url(#{gradient})\"/>",
            rect.x, rect.y, rect.width, rect.height
        );
    }

    fn rect_outline(&mut self, rect: DesignRect, rx: i32, stroke: Rgb, width: i32) {
        let hex = self.rgb(stroke);
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{rx}\" fill=\"none\" stroke=\"{hex}\" stroke-width=\"{width}\"/>",
            rect.x, rect.y, rect.width, rect.height
        );
    }

    fn rect_fill_stroke(&mut self, rect: DesignRect, rx: i32, fill: Rgb, stroke: Rgb, width: i32) {
        let fill_hex = self.rgb(fill);
        let stroke_hex = self.rgb(stroke);
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{rx}\" fill=\"{fill_hex}\" stroke=\"{stroke_hex}\" stroke-width=\"{width}\"/>",
            rect.x, rect.y, rect.width, rect.height
        );
    }

    fn line(&mut self, x1: i32, y1: i32, x2: i32, y2: i32, stroke: Rgb, width: i32) {
        let hex = self.rgb(stroke);
        let _ = writeln!(
            self.out,
            "<line x1=\"{x1}\" y1=\"{y1}\" x2=\"{x2}\" y2=\"{y2}\" stroke=\"{hex}\" stroke-width=\"{width}\" stroke-linecap=\"round\"/>"
        );
    }

    fn circle(&mut self, cx: i32, cy: i32, r: i32, fill: Rgb) {
        let hex = self.rgb(fill);
        let _ = writeln!(
            self.out,
            "<circle cx=\"{cx}\" cy=\"{cy}\" r=\"{r}\" fill=\"{hex}\"/>"
        );
    }

    fn text(&mut self, x: i32, y: i32, spec: &TextSpec<'_>) {
        let family = match spec.family {
            Family::Sans => self.theme.font.sans,
            Family::Mono => self.theme.font.mono,
        };
        let fill = self.rgb(spec.fill);
        let anchor = match spec.anchor {
            Anchor::Start => "start",
            Anchor::Middle => "middle",
            Anchor::End => "end",
        };
        let tracking = spec.tracking_tenths;
        let _ = write!(
            self.out,
            "<text x=\"{x}\" y=\"{y}\" font-family=\"{family}\" font-size=\"{}\" font-weight=\"{}\" fill=\"{fill}\"",
            spec.size, spec.weight
        );
        if spec.anchor != Anchor::Start {
            let _ = write!(self.out, " text-anchor=\"{anchor}\"");
        }
        if tracking != 0 {
            let whole = tracking / 10;
            let frac = (tracking % 10).abs();
            let _ = write!(self.out, " letter-spacing=\"{whole}.{frac}\"");
        }
        let _ = writeln!(self.out, ">{}</text>", escape_xml(spec.content));
    }

    fn focus_ring(&mut self, rect: DesignRect, rx: i32) {
        let ring = self.theme.focus_ring();
        self.rect_outline(
            rect,
            rx,
            Rgb::from_theme(ring.color),
            i32::from(ring.width_px),
        );
    }

    fn outer_focus_ring(&mut self, rect: DesignRect, rx: i32) {
        let ring = self.theme.focus_ring();
        let offset = i32::from(ring.offset_px);
        let outer = DesignRect::new(
            rect.x - offset,
            rect.y - offset,
            rect.width + offset * 2,
            rect.height + offset * 2,
        );
        self.rect_outline(
            outer,
            rx + offset,
            Rgb::from_theme(ring.color),
            i32::from(ring.width_px),
        );
    }

    fn icon(&mut self, icon: Icon, x: i32, y: i32, size: i32, color: Rgb) {
        let hex = self.rgb(color);
        let scale = size as f32 / 24.0;
        let _ = write!(
            self.out,
            "<g transform=\"translate({x} {y}) scale({scale:.4})\" fill=\"none\" stroke=\"{hex}\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\">"
        );
        let body = match icon {
            Icon::Search => "<circle cx=\"11\" cy=\"11\" r=\"6.5\"/><path d=\"M16 16 L21 21\"/>",
            Icon::Bell => {
                "<path d=\"M6 17 H18 L19.5 19.5 H4.5 Z\"/><path d=\"M8 17 V11 A4 4 0 0 1 16 11 V17\"/><circle cx=\"12\" cy=\"21\" r=\"1\"/>"
            }
            Icon::Sliders => {
                "<path d=\"M4 7 H20 M4 12 H20 M4 17 H20\"/><circle cx=\"9\" cy=\"7\" r=\"2\"/><circle cx=\"15\" cy=\"12\" r=\"2\"/><circle cx=\"7\" cy=\"17\" r=\"2\"/>"
            }
            Icon::Wifi => {
                "<path d=\"M3 9 C7 5 17 5 21 9\"/><path d=\"M6.5 12.5 C9.5 9.5 14.5 9.5 17.5 12.5\"/><path d=\"M10 16 C11.3 14.7 12.7 14.7 14 16\"/><circle cx=\"12\" cy=\"19\" r=\"0.8\"/>"
            }
            Icon::Focus => {
                "<circle cx=\"12\" cy=\"12\" r=\"8\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/>"
            }
            Icon::NightLight => "<path d=\"M20 14.5 A8 8 0 1 1 9.5 4 A6.5 6.5 0 0 0 20 14.5 Z\"/>",
            Icon::Volume => {
                "<path d=\"M4 9 H8 L13 5 V19 L8 15 H4 Z\"/><path d=\"M16 9 C17.5 10.5 17.5 13.5 16 15\"/><path d=\"M18.5 6.5 C21.5 9.5 21.5 14.5 18.5 17.5\"/>"
            }
            Icon::Shield => {
                "<path d=\"M12 3 L19 6 V11 C19 15.5 16 19 12 21 C8 19 5 15.5 5 11 V6 Z\"/><path d=\"M9 12 L11.2 14.2 L15.2 10\"/>"
            }
            Icon::Doc => {
                "<path d=\"M7 3 H14 L18 7 V21 H7 Z\"/><path d=\"M14 3 V7 H18\"/><path d=\"M10 12 H15 M10 16 H15\"/>"
            }
            Icon::Sparkle => {
                "<path d=\"M12 3 L14 10 L21 12 L14 14 L12 21 L10 14 L3 12 L10 10 Z\"/>"
            }
            Icon::Check => "<path d=\"M5 12.5 L10 17.5 L19 7\"/>",
            Icon::ChevronDown => "<path d=\"M6 9 L12 15 L18 9\"/>",
            Icon::Battery => {
                "<rect x=\"2\" y=\"8\" width=\"17\" height=\"8\" rx=\"2\"/><path d=\"M21 11 V13\"/><path d=\"M5 11 H12\"/>"
            }
            Icon::Workspace => {
                "<rect x=\"3\" y=\"3\" width=\"7\" height=\"7\" rx=\"2\"/><rect x=\"14\" y=\"3\" width=\"7\" height=\"7\" rx=\"2\"/><rect x=\"3\" y=\"14\" width=\"7\" height=\"7\" rx=\"2\"/><rect x=\"14\" y=\"14\" width=\"7\" height=\"7\" rx=\"2\"/>"
            }
            Icon::Lock => {
                "<rect x=\"5\" y=\"11\" width=\"14\" height=\"9\" rx=\"2\"/><path d=\"M8 11 V8 A4 4 0 0 1 16 8 V11\"/>"
            }
            Icon::Window => {
                "<rect x=\"3\" y=\"4\" width=\"18\" height=\"16\" rx=\"3\"/><path d=\"M3 9 H21\"/>"
            }
        };
        self.put(body);
        self.put("</g>\n");
    }

    fn local(&self, window: &WindowScene, dx: i32, dy: i32, width: i32, height: i32) -> DesignRect {
        let rect = window.rect;
        let x = if self.scene.rtl {
            rect.right() - dx - width
        } else {
            rect.x + dx
        };
        DesignRect::new(x, rect.y + dy, width, height)
    }

    fn side_text_x(&self, rect: DesignRect, padding: i32) -> (i32, Anchor) {
        if self.scene.rtl {
            (rect.right() - padding, Anchor::End)
        } else {
            (rect.x + padding, Anchor::Start)
        }
    }

    // ------------------------------------------------------------------ defs

    fn draw_shadow_filter(&mut self, id: &str, elevation: Elevation) {
        let shadow = self.theme.elevation_shadow(elevation);
        if shadow.color.a == 0 {
            return;
        }
        let _ = writeln!(
            self.out,
            "<filter id=\"{id}\" x=\"-20%\" y=\"-20%\" width=\"140%\" height=\"160%\"><feDropShadow dx=\"{}\" dy=\"{}\" stdDeviation=\"{}\" flood-color=\"#{:02X}{:02X}{:02X}\" flood-opacity=\"{}\"/></filter>",
            shadow.offset_x,
            shadow.offset_y,
            half_string(shadow.blur),
            shadow.color.r,
            shadow.color.g,
            shadow.color.b,
            opacity_milli(shadow.color.a),
        );
    }

    fn draw_defs(&mut self) {
        let c = self.theme.color;
        let r = self.theme.radius;
        let rtl = self.scene.rtl;
        let bg_deep = self.rgb(c.bg_deep);
        let bg_base = self.rgb(c.bg_base);
        let indigo = self.rgb(c.indigo);
        let indigo_bright = self.rgb(c.indigo_bright);
        let teal = self.rgb(c.teal);
        let white = self.rgb(c.text_primary);
        self.put("<defs>\n");
        let _ = writeln!(
            self.out,
            "<linearGradient id=\"bg-base\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"{bg_deep}\"/><stop offset=\"0.55\" stop-color=\"{bg_base}\"/><stop offset=\"1\" stop-color=\"{bg_deep}\"/></linearGradient>"
        );
        if !self.theme.appearance.is_high_contrast() {
            let (indigo_outer, indigo_inner, teal_outer, teal_inner) = match self.theme.appearance {
                auxos_theme::Appearance::Dark => ("0.30", "0.08", "0.18", "0.05"),
                auxos_theme::Appearance::Light => ("0.14", "0.04", "0.10", "0.03"),
                auxos_theme::Appearance::HighContrast => ("0", "0", "0", "0"),
            };
            let _ = writeln!(
                self.out,
                "<radialGradient id=\"glow-indigo\" cx=\"0.5\" cy=\"0.5\" r=\"0.5\"><stop offset=\"0\" stop-color=\"{indigo}\" stop-opacity=\"{indigo_outer}\"/><stop offset=\"0.55\" stop-color=\"{indigo}\" stop-opacity=\"{indigo_inner}\"/><stop offset=\"1\" stop-color=\"{indigo}\" stop-opacity=\"0\"/></radialGradient>"
            );
            let _ = writeln!(
                self.out,
                "<radialGradient id=\"glow-teal\" cx=\"0.5\" cy=\"0.5\" r=\"0.5\"><stop offset=\"0\" stop-color=\"{teal}\" stop-opacity=\"{teal_outer}\"/><stop offset=\"0.6\" stop-color=\"{teal}\" stop-opacity=\"{teal_inner}\"/><stop offset=\"1\" stop-color=\"{teal}\" stop-opacity=\"0\"/></radialGradient>"
            );
        }
        let _ = writeln!(
            self.out,
            "<linearGradient id=\"logo-gradient\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\"><stop offset=\"0\" stop-color=\"{indigo_bright}\"/><stop offset=\"0.55\" stop-color=\"{indigo}\"/><stop offset=\"1\" stop-color=\"{teal}\"/></linearGradient>"
        );
        let _ = writeln!(
            self.out,
            "<linearGradient id=\"bar-gradient\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"0\"><stop offset=\"0\" stop-color=\"{teal}\"/><stop offset=\"1\" stop-color=\"{indigo_bright}\"/></linearGradient>"
        );
        let grid_opacity = if self.theme.appearance.is_high_contrast() {
            "0.10"
        } else {
            "0.05"
        };
        let _ = writeln!(
            self.out,
            "<pattern id=\"grid\" width=\"32\" height=\"32\" patternUnits=\"userSpaceOnUse\"><circle cx=\"1\" cy=\"1\" r=\"1\" fill=\"{white}\" fill-opacity=\"{grid_opacity}\"/></pattern>"
        );
        self.draw_shadow_filter("shadow-window", Elevation::High);
        self.draw_shadow_filter("shadow-panel", Elevation::Medium);
        self.draw_shadow_filter("shadow-palette", Elevation::Overlay);
        let topbar = top_bar_rect();
        let _ = writeln!(
            self.out,
            "<clipPath id=\"clip-topbar\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"/></clipPath>",
            topbar.x, topbar.y, topbar.width, topbar.height, r.xl
        );
        for window in &self.scene.windows {
            let rect = window.rect;
            let _ = writeln!(
                self.out,
                "<clipPath id=\"clip-window-{}\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"/></clipPath>",
                window.id.key(),
                rect.x,
                rect.y,
                rect.width,
                rect.height,
                r.xl
            );
        }
        if self.scene.control_center.open {
            let rect = control_center_rect(rtl);
            let _ = writeln!(
                self.out,
                "<clipPath id=\"clip-control-center\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"/></clipPath>",
                rect.x, rect.y, rect.width, rect.height, r.xl
            );
        }
        if let Some(palette) = &self.scene.palette {
            let rect = palette_rect(palette.items.len());
            let _ = writeln!(
                self.out,
                "<clipPath id=\"clip-palette\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\"/></clipPath>",
                rect.x, rect.y, rect.width, rect.height, r.xl
            );
        }
        let card = crate::layout::PROTECTED_CARD;
        let protected_radius = i32::from(self.theme.protected_style().radius);
        let _ = writeln!(
            self.out,
            "<clipPath id=\"clip-protected\"><rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{protected_radius}\"/></clipPath>",
            card.x, card.y, card.width, card.height
        );
        self.put("</defs>\n");
    }

    // ------------------------------------------------------------ background

    fn draw_background(&mut self) {
        let _ = writeln!(
            self.out,
            "<rect x=\"0\" y=\"0\" width=\"{DESIGN_WIDTH}\" height=\"{DESIGN_HEIGHT}\" fill=\"url(#bg-base)\"/>\n<rect x=\"0\" y=\"0\" width=\"{DESIGN_WIDTH}\" height=\"{DESIGN_HEIGHT}\" fill=\"url(#grid)\"/>"
        );
        if !self.theme.appearance.is_high_contrast() {
            let _ = writeln!(
                self.out,
                "<ellipse cx=\"210\" cy=\"40\" rx=\"560\" ry=\"380\" fill=\"url(#glow-indigo)\"/>\n<ellipse cx=\"1280\" cy=\"560\" rx=\"520\" ry=\"380\" fill=\"url(#glow-teal)\"/>"
            );
        }
    }

    // --------------------------------------------------------------- top bar

    fn draw_top_bar(&mut self) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let ring = self.theme.focus_ring();
        let ring_width = i32::from(ring.width_px);
        let rtl = self.scene.rtl;
        let bar = top_bar_rect();
        let focus = self.scene.focus_key.as_deref();
        let panel_shadow = self.shadow_attr(Elevation::Medium, "shadow-panel");
        let glass_opacity = match self.theme.appearance {
            auxos_theme::Appearance::HighContrast => "1",
            auxos_theme::Appearance::Dark | auxos_theme::Appearance::Light => "0.94",
        };
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"{}\" fill-opacity=\"{glass_opacity}\" stroke=\"{}\" stroke-width=\"1\"{panel_shadow}/>",
            bar.x,
            bar.y,
            bar.width,
            bar.height,
            r.xl,
            self.rgb(c.surface_1),
            self.rgb(c.border),
        );
        let _ = writeln!(
            self.out,
            "<line x1=\"{}\" y1=\"{}\" x2=\"{}\" y2=\"{}\" stroke=\"{}\" stroke-width=\"1\" stroke-opacity=\"0.55\"/>",
            bar.x + s.lg,
            bar.y + 1,
            bar.right() - s.lg,
            bar.y + 1,
            self.rgb(c.border_strong),
        );
        self.put("<g clip-path=\"url(#clip-topbar)\">\n");

        // Logo mark and wordmark.
        let logo_x = if rtl {
            DESIGN_WIDTH - s.xl - 16 - 30
        } else {
            s.xl + 16
        };
        let logo = DesignRect::new(logo_x, 27, 30, 30);
        self.rect_gradient(logo, r.md, "logo-gradient");
        let logo_ink = self.rgb(c.on_accent);
        let logo_path = format!(
            "<path d=\"M{} {} L{} {} L{} {}\" fill=\"none\" stroke=\"{logo_ink}\" stroke-width=\"2.6\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>\n",
            logo.x + 9,
            logo.y + 21,
            logo.x + 15,
            logo.y + 8,
            logo.x + 21,
            logo.y + 21
        );
        self.put(&logo_path);
        self.circle(logo.x + 24, logo.y + 7, 2, c.amber);
        if rtl {
            let x = logo.x - 10;
            self.text(
                x,
                48,
                &TextSpec::new("AuxOS", font.display, font.weight_bold, c.text_primary)
                    .anchor(Anchor::End),
            );
        } else {
            let x = logo.right() + 10;
            self.text(
                x,
                48,
                &TextSpec::new("AuxOS", font.display, font.weight_bold, c.text_primary),
            );
        }

        // Workspace switcher pill.
        let workspace_rect = top_bar_workspace_rect(rtl);
        let workspace_focused = focus == Some("topbar-workspace");
        self.rect_fill_stroke(
            workspace_rect,
            r.md,
            c.surface_2,
            if workspace_focused {
                c.border_focus
            } else {
                c.border_soft
            },
            if workspace_focused { ring_width } else { 1 },
        );
        let dot_primary = if rtl {
            workspace_rect.right() - 15
        } else {
            workspace_rect.x + 15
        };
        let dot_secondary = if rtl {
            workspace_rect.right() - 25
        } else {
            workspace_rect.x + 25
        };
        self.circle(dot_primary, workspace_rect.y + 15, 3, c.indigo_bright);
        self.circle(dot_secondary, workspace_rect.y + 15, 3, c.border_strong);
        let workspace_text = format!(
            "{} · {}/{}",
            self.scene.workspace_name,
            self.scene.workspace_index + 1,
            self.scene.workspace_names.len().max(1)
        );
        if rtl {
            self.text(
                workspace_rect.right() - 36,
                workspace_rect.y + 19,
                &TextSpec::new(
                    &workspace_text,
                    font.caption,
                    font.weight_semibold,
                    c.text_primary,
                )
                .anchor(Anchor::End),
            );
            self.icon(
                Icon::ChevronDown,
                workspace_rect.x + 8,
                workspace_rect.y + 9,
                12,
                c.text_muted,
            );
        } else {
            self.text(
                workspace_rect.x + 36,
                workspace_rect.y + 19,
                &TextSpec::new(
                    &workspace_text,
                    font.caption,
                    font.weight_semibold,
                    c.text_primary,
                ),
            );
            self.icon(
                Icon::ChevronDown,
                workspace_rect.right() - 20,
                workspace_rect.y + 9,
                12,
                c.text_muted,
            );
        }

        // Command palette trigger.
        let command = top_bar_command_rect();
        let command_focused = focus == Some("topbar-command");
        self.rect_fill_stroke(
            command,
            r.md,
            c.input_bg,
            if command_focused {
                c.border_focus
            } else {
                c.border
            },
            if command_focused { ring_width } else { 1 },
        );
        if rtl {
            self.icon(
                Icon::Search,
                command.right() - 29,
                command.y + 7,
                18,
                c.text_muted,
            );
            self.text(
                command.right() - 46,
                command.y + 21,
                &TextSpec::new(
                    "Search apps, files, or run a command…",
                    font.caption,
                    font.weight_medium,
                    c.text_muted,
                )
                .anchor(Anchor::End),
            );
            self.draw_keycap(DesignRect::new(command.x + 8, command.y + 6, 20, 20), "K");
            self.draw_keycap(DesignRect::new(command.x + 32, command.y + 6, 20, 20), "⌘");
        } else {
            self.icon(
                Icon::Search,
                command.x + 11,
                command.y + 7,
                18,
                c.text_muted,
            );
            self.text(
                command.x + 36,
                command.y + 21,
                &TextSpec::new(
                    "Search apps, files, or run a command…",
                    font.caption,
                    font.weight_medium,
                    c.text_muted,
                ),
            );
            self.draw_keycap(
                DesignRect::new(command.right() - 52, command.y + 6, 20, 20),
                "⌘",
            );
            self.draw_keycap(
                DesignRect::new(command.right() - 28, command.y + 6, 20, 20),
                "K",
            );
        }

        // Notification and control center buttons.
        let notifications = top_bar_notifications_rect(rtl);
        let control = top_bar_control_center_rect(rtl);
        let notif_focused = focus == Some("topbar-notifications");
        let control_focused = focus == Some("topbar-control-center");
        self.rect_fill_stroke(
            notifications,
            r.md,
            c.surface_2,
            if notif_focused {
                c.border_focus
            } else {
                c.border_soft
            },
            if notif_focused { ring_width } else { 1 },
        );
        self.icon(
            Icon::Bell,
            notifications.x + 8,
            notifications.y + 8,
            18,
            c.text_secondary,
        );
        if self.scene.unread_notifications > 0 {
            let badge_x = notifications.right() - 7;
            let badge_y = notifications.y + 7;
            self.circle(badge_x, badge_y, 7, c.amber);
            let label = if self.scene.unread_notifications > 9 {
                "9+".to_string()
            } else {
                self.scene.unread_notifications.to_string()
            };
            self.text(
                badge_x,
                badge_y + 4,
                &TextSpec::new(&label, font.micro, font.weight_bold, c.amber_ink)
                    .anchor(Anchor::Middle),
            );
        }
        self.rect_fill_stroke(
            control,
            r.md,
            if self.scene.control_center.open {
                c.accent_soft
            } else {
                c.surface_2
            },
            if control_focused {
                c.border_focus
            } else if self.scene.control_center.open {
                c.indigo
            } else {
                c.border_soft
            },
            if control_focused { ring_width } else { 1 },
        );
        self.icon(
            Icon::Sliders,
            control.x + 8,
            control.y + 8,
            18,
            if self.scene.control_center.open {
                c.indigo_bright
            } else {
                c.text_secondary
            },
        );

        // Mesh and battery status pills.
        let mesh = if rtl {
            DesignRect::new(DESIGN_WIDTH - 1046 - 84, 29, 84, 26)
        } else {
            DesignRect::new(1046, 29, 84, 26)
        };
        self.rect_fill_stroke(mesh, r.md, c.surface_2, c.border_soft, 1);
        if rtl {
            self.icon(Icon::Wifi, mesh.right() - 24, mesh.y + 6, 14, c.teal);
            self.text(
                mesh.right() - 30,
                mesh.y + 17,
                &TextSpec::new(
                    "Mesh · 3",
                    font.caption,
                    font.weight_semibold,
                    c.text_secondary,
                )
                .anchor(Anchor::End),
            );
        } else {
            self.icon(Icon::Wifi, mesh.x + 10, mesh.y + 6, 14, c.teal);
            self.text(
                mesh.x + 30,
                mesh.y + 17,
                &TextSpec::new(
                    "Mesh · 3",
                    font.caption,
                    font.weight_semibold,
                    c.text_secondary,
                ),
            );
        }
        let battery = if rtl {
            DesignRect::new(DESIGN_WIDTH - 1136 - 76, 29, 76, 26)
        } else {
            DesignRect::new(1136, 29, 76, 26)
        };
        self.rect_fill_stroke(battery, r.md, c.surface_2, c.border_soft, 1);
        if rtl {
            self.icon(
                Icon::Battery,
                battery.right() - 24,
                battery.y + 5,
                16,
                c.text_secondary,
            );
            self.text(
                battery.right() - 30,
                battery.y + 17,
                &TextSpec::new("86%", font.caption, font.weight_semibold, c.text_secondary)
                    .anchor(Anchor::End),
            );
        } else {
            self.icon(
                Icon::Battery,
                battery.x + 8,
                battery.y + 5,
                16,
                c.text_secondary,
            );
            self.text(
                battery.x + 30,
                battery.y + 17,
                &TextSpec::new("86%", font.caption, font.weight_semibold, c.text_secondary),
            );
        }

        // Clock.
        let clock_x = if rtl { 126 } else { 1314 };
        let anchor = if rtl { Anchor::Start } else { Anchor::End };
        self.text(
            clock_x,
            37,
            &TextSpec::new(CLOCK_TIME, font.body, font.weight_semibold, c.text_primary)
                .anchor(anchor),
        );
        self.text(
            clock_x,
            51,
            &TextSpec::new(CLOCK_DATE, font.caption, font.weight_medium, c.text_muted)
                .anchor(anchor),
        );
        self.put("</g>\n");
    }

    fn draw_keycap(&mut self, rect: DesignRect, label: &str) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        self.rect_fill_stroke(rect, r.sm, c.surface_3, c.border_soft, 1);
        self.text(
            rect.center_x(),
            rect.y + 14,
            &TextSpec::new(label, font.micro, font.weight_semibold, c.text_muted)
                .anchor(Anchor::Middle),
        );
    }

    // --------------------------------------------------------------- windows

    fn draw_windows(&mut self) {
        for window in &self.scene.windows {
            match window.id {
                WindowId::FilesEditor => self.draw_editor_window(window),
                WindowId::Terminal => self.draw_terminal_window(window),
                WindowId::Notes => self.draw_notes_window(window),
                WindowId::Monitor => self.draw_monitor_window(window),
            }
        }
    }

    fn begin_window(&mut self, window: &WindowScene, chip: Option<&str>) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let rect = window.rect;
        let shadow_attr = self.shadow_attr(Elevation::High, "shadow-window");
        let _ = writeln!(
            self.out,
            "<g id=\"window-{}\" data-window=\"{}\" aria-label=\"{}\">\n<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"{}\"{shadow_attr}/>\n<g clip-path=\"url(#clip-window-{})\">",
            window.id.key(),
            window.id.key(),
            escape_xml(&window.title),
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            r.xl,
            self.rgb(c.surface_1),
            window.id.key(),
        );
        self.rect_fill(
            DesignRect::new(rect.x, rect.y, rect.width, TITLE_BAR_HEIGHT),
            0,
            c.surface_2,
        );
        self.line(
            rect.x,
            rect.y + TITLE_BAR_HEIGHT,
            rect.right(),
            rect.y + TITLE_BAR_HEIGHT,
            c.border_soft,
            1,
        );
        let dot_colors = [c.rose, c.amber, c.teal];
        for (index, color) in dot_colors.iter().enumerate() {
            let dot = self.local(window, 16 + index as i32 * 14, 16, 8, 8);
            self.circle(dot.center_x(), dot.center_y(), 4, *color);
        }
        let title_x = if self.scene.rtl {
            rect.right() - 68
        } else {
            rect.x + 68
        };
        let anchor_attr = if self.scene.rtl { "end" } else { "start" };
        let _ = writeln!(
            self.out,
            "<text x=\"{title_x}\" y=\"{}\" font-family=\"{}\" font-size=\"{}\" font-weight=\"{}\" fill=\"{}\" text-anchor=\"{anchor_attr}\">{}<tspan dx=\"8\" font-size=\"{}\" font-weight=\"{}\" fill=\"{}\">· {}</tspan></text>",
            rect.y + 25,
            font.sans,
            font.title,
            font.weight_semibold,
            self.rgb(c.text_primary),
            escape_xml(&window.title),
            font.caption,
            font.weight_medium,
            self.rgb(c.text_muted),
            escape_xml(&window.subtitle),
        );
        if let Some(chip) = chip {
            self.draw_window_chip(window, chip);
        }
    }

    fn draw_window_chip(&mut self, window: &WindowScene, chip: &str) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let width = estimate_text_width(chip, font.micro, false) + 22;
        let rect = self.local(window, window.rect.width - 14 - width, 8, width, 24);
        self.rect_fill_opacity(rect, r.md, c.surface_3, "0.85");
        self.text(
            rect.center_x(),
            rect.y + 16,
            &TextSpec::new(chip, font.micro, font.weight_medium, c.text_muted)
                .anchor(Anchor::Middle),
        );
    }

    fn end_window(&mut self, window: &WindowScene) {
        let c = self.theme.color;
        let r = self.theme.radius;
        let ring = self.theme.focus_ring();
        let rect = window.rect;
        self.put("</g>\n");
        if window.focused {
            self.rect_outline(
                rect,
                r.xl,
                Rgb::from_theme(ring.color),
                i32::from(ring.width_px),
            );
        } else {
            self.rect_outline(rect, r.xl, c.border, 1);
        }
        self.put("</g>\n");
    }

    fn draw_editor_window(&mut self, window: &WindowScene) {
        let c = self.theme.color;
        let rtl = self.scene.rtl;
        let editor = &self.scene.editor;
        let rect = window.rect;
        self.begin_window(window, Some(&editor.file_name));
        let sidebar = editor_sidebar_rect(rect, rtl);
        let main = editor_main_rect(rect, rtl);
        self.rect_fill(sidebar, 0, c.sidebar_bg);
        self.rect_fill(main, 0, c.editor_bg);
        let divider_x = if rtl { sidebar.x } else { sidebar.right() };
        self.line(
            divider_x,
            sidebar.y,
            divider_x,
            sidebar.bottom(),
            c.border_soft,
            1,
        );
        self.draw_editor_sidebar(window, sidebar);
        self.draw_editor_main(window, main, editor);
        self.end_window(window);
    }

    fn draw_editor_sidebar(&mut self, window: &WindowScene, sidebar: DesignRect) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let editor = &self.scene.editor;
        let focus = self.scene.focus_key.as_deref();
        let overline_tracking = self.theme.tracking_tenths(TextRole::Overline);
        let (label_x, label_anchor) = self.side_text_x(sidebar, s.lg);
        self.text(
            label_x,
            sidebar.y + 26,
            &TextSpec::new("WORKSPACE", font.micro, font.weight_bold, c.text_muted)
                .anchor(label_anchor)
                .tracking(overline_tracking),
        );
        for (index, file) in editor.files.iter().enumerate() {
            let row = editor_file_row_rect(window.rect, index, rtl);
            if file.active {
                self.rect_fill(row, r.sm, c.selection);
                let bar_x = if rtl { row.right() - 5 } else { row.x + 2 };
                self.rect_fill(
                    DesignRect::new(bar_x, row.y + 8, 3, 16),
                    pill_radius(r.pill, 3),
                    c.indigo_bright,
                );
            } else if file.selected {
                self.rect_fill_opacity(row, r.sm, c.surface_2, "0.75");
            }
            let icon_color = if file.active {
                c.indigo_bright
            } else {
                c.text_muted
            };
            let text_color = if file.active {
                c.text_primary
            } else {
                c.text_secondary
            };
            let weight = if file.active {
                font.weight_semibold
            } else {
                font.weight_medium
            };
            if rtl {
                self.icon(Icon::Doc, row.right() - 28, row.y + 8, 16, icon_color);
                self.text(
                    row.right() - 36,
                    row.y + 20,
                    &TextSpec::new(&file.name, font.small, weight, text_color).anchor(Anchor::End),
                );
            } else {
                self.icon(Icon::Doc, row.x + 10, row.y + 8, 16, icon_color);
                self.text(
                    row.x + 32,
                    row.y + 20,
                    &TextSpec::new(&file.name, font.small, weight, text_color),
                );
            }
            if file.active && editor.dirty {
                let dot_x = if rtl { row.x + 14 } else { row.right() - 14 };
                self.circle(dot_x, row.y + 16, 3, c.amber);
            }
            if focus == Some(file.key.as_str()) {
                self.focus_ring(row, r.sm);
            }
        }
        let files_height = editor.files.len() as i32 * 36;
        let files_bottom = sidebar.y + 44 + files_height;
        self.line(
            sidebar.x + s.lg,
            files_bottom + 8,
            sidebar.right() - s.lg,
            files_bottom + 8,
            c.border_soft,
            1,
        );

        // Storage card.
        let card_dy = TITLE_BAR_HEIGHT + 44 + files_height + s.xl;
        let card = self.local(window, s.md, card_dy, sidebar.width - 24, 82);
        self.rect_fill_stroke(card, r.lg, c.surface_2, c.border_soft, 1);
        let (card_x, card_anchor) = self.side_text_x(card, s.md);
        self.text(
            card_x,
            card.y + 22,
            &TextSpec::new("AUXFS STORAGE", font.micro, font.weight_bold, c.text_muted)
                .anchor(card_anchor)
                .tracking(overline_tracking),
        );
        self.text(
            card_x,
            card.y + 42,
            &TextSpec::new(
                "42.1 GB free",
                font.body,
                font.weight_semibold,
                c.text_primary,
            )
            .anchor(card_anchor),
        );
        let track = DesignRect::new(card.x + s.md, card.y + 52, card.width - 24, 5);
        self.rect_fill(track, pill_radius(r.pill, track.height), c.surface_3);
        let fill_width = (track.width * 62 / 100).max(4);
        let fill_x = if rtl {
            track.right() - fill_width
        } else {
            track.x
        };
        self.rect_gradient(
            DesignRect::new(fill_x, track.y, fill_width, track.height),
            pill_radius(r.pill, track.height),
            "bar-gradient",
        );
        self.text(
            card_x,
            card.y + 72,
            &TextSpec::new(
                "Encrypted · 128 GB",
                font.micro,
                font.weight_medium,
                c.text_muted,
            )
            .anchor(card_anchor),
        );

        // Shortcuts card.
        let shortcuts_dy = card_dy + 82 + s.md;
        let shortcuts = self.local(window, s.md, shortcuts_dy, sidebar.width - 24, 78);
        self.rect_fill_opacity(shortcuts, r.lg, c.surface_2, "0.65");
        let (short_x, short_anchor) = self.side_text_x(shortcuts, s.md);
        self.text(
            short_x,
            shortcuts.y + 18,
            &TextSpec::new("SHORTCUTS", font.micro, font.weight_bold, c.text_muted)
                .anchor(short_anchor)
                .tracking(overline_tracking),
        );
        let key_one = self.local(window, s.xl, shortcuts_dy + 26, 32, 20);
        let key_two = self.local(window, s.xl, shortcuts_dy + 50, 32, 20);
        self.rect_fill_stroke(key_one, r.sm, c.surface_3, c.border_soft, 1);
        self.text(
            key_one.center_x(),
            key_one.y + 14,
            &TextSpec::new("⌘K", font.micro, font.weight_semibold, c.text_secondary)
                .anchor(Anchor::Middle),
        );
        self.rect_fill_stroke(key_two, r.sm, c.surface_3, c.border_soft, 1);
        self.text(
            key_two.center_x(),
            key_two.y + 14,
            &TextSpec::new("⌘S", font.micro, font.weight_semibold, c.text_secondary)
                .anchor(Anchor::Middle),
        );
        if rtl {
            self.text(
                key_one.x - s.sm,
                key_one.y + 14,
                &TextSpec::new(
                    "Command palette",
                    font.micro,
                    font.weight_medium,
                    c.text_secondary,
                )
                .anchor(Anchor::End),
            );
            self.text(
                key_two.x - s.sm,
                key_two.y + 14,
                &TextSpec::new(
                    "Save file",
                    font.micro,
                    font.weight_medium,
                    c.text_secondary,
                )
                .anchor(Anchor::End),
            );
        } else {
            self.text(
                key_one.right() + s.sm,
                key_one.y + 14,
                &TextSpec::new(
                    "Command palette",
                    font.micro,
                    font.weight_medium,
                    c.text_secondary,
                ),
            );
            self.text(
                key_two.right() + s.sm,
                key_two.y + 14,
                &TextSpec::new(
                    "Save file",
                    font.micro,
                    font.weight_medium,
                    c.text_secondary,
                ),
            );
        }
    }

    fn draw_editor_main(&mut self, _window: &WindowScene, main: DesignRect, editor: &EditorScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let focus = self.scene.focus_key.as_deref();
        let focused = focus == Some("editor-buffer");
        let breadcrumb = format!("{} / {}", self.scene.workspace_name, editor.file_name);
        if rtl {
            self.text(
                main.right() - s.lg,
                main.y + 21,
                &TextSpec::new(&breadcrumb, font.caption, font.weight_medium, c.text_muted)
                    .anchor(Anchor::End),
            );
        } else {
            self.text(
                main.x + s.lg,
                main.y + 21,
                &TextSpec::new(&breadcrumb, font.caption, font.weight_medium, c.text_muted),
            );
        }
        let chip_x = if rtl {
            main.x + s.lg
        } else {
            main.right() - s.lg - 64
        };
        let chip_rect = DesignRect::new(chip_x, main.y + 6, 64, 20);
        if editor.dirty {
            self.rect_fill(chip_rect, r.md, c.amber_soft);
            self.circle(chip_rect.x + 12, chip_rect.y + 10, 3, c.amber);
            self.text(
                chip_rect.x + 20,
                chip_rect.y + 14,
                &TextSpec::new("Edited", font.micro, font.weight_semibold, c.amber_bright),
            );
        } else {
            self.rect_fill(chip_rect, r.md, c.teal_soft);
            self.circle(chip_rect.x + 12, chip_rect.y + 10, 3, c.green);
            self.text(
                chip_rect.x + 20,
                chip_rect.y + 14,
                &TextSpec::new("Saved", font.micro, font.weight_semibold, c.teal),
            );
        }
        self.line(
            main.x,
            main.y + 32,
            main.right(),
            main.y + 32,
            c.border_soft,
            1,
        );
        let status_height = 26;
        let status = DesignRect::new(
            main.x,
            main.bottom() - status_height,
            main.width,
            status_height,
        );
        self.rect_fill(status, 0, c.surface_2);
        self.line(main.x, status.y, main.right(), status.y, c.border_soft, 1);
        let cursor_label = format!(
            "Ln {}, Col {}",
            editor.cursor_line + 1,
            editor.cursor_column + 1
        );
        if rtl {
            self.text(
                status.right() - s.lg,
                status.y + 17,
                &TextSpec::new("Markdown", font.micro, font.weight_medium, c.text_muted)
                    .anchor(Anchor::End),
            );
            self.text(
                status.right() - 80,
                status.y + 17,
                &TextSpec::new("UTF-8", font.micro, font.weight_medium, c.text_muted)
                    .anchor(Anchor::End),
            );
            self.text(
                status.x + s.lg,
                status.y + 17,
                &TextSpec::new(&cursor_label, font.micro, font.weight_medium, c.text_muted),
            );
        } else {
            self.text(
                status.x + s.lg,
                status.y + 17,
                &TextSpec::new("Markdown", font.micro, font.weight_medium, c.text_muted),
            );
            self.text(
                status.x + 80,
                status.y + 17,
                &TextSpec::new("UTF-8", font.micro, font.weight_medium, c.text_muted),
            );
            self.text(
                status.right() - s.lg,
                status.y + 17,
                &TextSpec::new(&cursor_label, font.micro, font.weight_medium, c.text_muted)
                    .anchor(Anchor::End),
            );
        }

        let code_top = main.y + 32 + s.md;
        let line_height = 24;
        let max_lines = ((status.y - 8 - code_top) / line_height).max(1) as usize;
        let lines: Vec<&str> = editor.content.lines().collect();
        let skip = lines.len().saturating_sub(max_lines);
        let code_x = main.x + 52;
        let mono_size = font.mono_size;
        let mono_advance = mono_char_width(mono_size);
        let caret_x_limit = main.right() - s.lg;
        for (visible_index, line) in lines.iter().skip(skip).enumerate() {
            let line_index = skip + visible_index;
            let row_y = code_top + visible_index as i32 * line_height;
            let on_cursor_line = line_index == editor.cursor_line;
            if on_cursor_line {
                self.rect_fill(
                    DesignRect::new(main.x + 10, row_y, main.width - 20, 22),
                    r.sm,
                    c.selection,
                );
            }
            let line_number_color = if on_cursor_line {
                c.text_secondary
            } else {
                c.text_muted
            };
            self.text(
                main.x + 36,
                row_y + 15,
                &TextSpec::new(
                    &(line_index + 1).to_string(),
                    font.mono_small,
                    font.weight_medium,
                    line_number_color,
                )
                .mono()
                .anchor(Anchor::End),
            );
            let (marker, rest, marker_color, rest_color, rest_weight) =
                if let Some(rest) = line.strip_prefix("## ") {
                    (
                        "## ",
                        rest,
                        c.syntax_keyword,
                        c.editor_foreground,
                        font.weight_semibold,
                    )
                } else if let Some(rest) = line.strip_prefix("# ") {
                    (
                        "# ",
                        rest,
                        c.syntax_keyword,
                        c.editor_foreground,
                        font.weight_semibold,
                    )
                } else if let Some(rest) = line.strip_prefix("- ") {
                    (
                        "- ",
                        rest,
                        c.syntax_string,
                        c.text_secondary,
                        font.weight_regular,
                    )
                } else {
                    (
                        "",
                        *line,
                        c.syntax_number,
                        c.editor_foreground,
                        font.weight_regular,
                    )
                };
            let mut text_x = code_x;
            if !marker.is_empty() {
                self.text(
                    text_x,
                    row_y + 15,
                    &TextSpec::new(marker, mono_size, font.weight_bold, marker_color).mono(),
                );
                text_x += estimate_text_width(marker, mono_size, true);
            }
            if !rest.is_empty() {
                self.text(
                    text_x,
                    row_y + 15,
                    &TextSpec::new(rest, mono_size, rest_weight, rest_color).mono(),
                );
            }
            if on_cursor_line && focused {
                let caret_x =
                    (code_x + editor.cursor_column as i32 * mono_advance).min(caret_x_limit);
                let _ = writeln!(
                    self.out,
                    "<rect x=\"{caret_x}\" y=\"{}\" width=\"2\" height=\"15\" rx=\"1\" fill=\"{}\"/>",
                    row_y + 4,
                    self.rgb(c.teal)
                );
            }
        }
    }

    fn draw_terminal_window(&mut self, window: &WindowScene) {
        let c = self.theme.color;
        let rect = window.rect;
        let terminal = &self.scene.terminal;
        self.begin_window(window, Some("shell"));
        let body = DesignRect::new(
            rect.x,
            rect.y + TITLE_BAR_HEIGHT,
            rect.width,
            rect.height - TITLE_BAR_HEIGHT,
        );
        self.rect_fill(body, 0, c.terminal_bg);
        self.draw_terminal_body(window, body, terminal);
        self.end_window(window);
    }

    fn draw_terminal_body(
        &mut self,
        window: &WindowScene,
        body: DesignRect,
        terminal: &TerminalScene,
    ) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let focus = self.scene.focus_key.as_deref();
        let line_height = font.mono_size + 7;
        let input_rect = terminal_input_rect(window.rect);
        let available = ((input_rect.y - 10 - (body.y + 14)) / line_height).max(1) as usize;
        let start = terminal.lines.len().saturating_sub(available);
        let mono_size = font.mono_size;
        let prompt_color = self.theme.readable_on_terminal(c.teal);
        for (visible_index, line) in terminal.lines.iter().skip(start).enumerate() {
            let y = body.y + 24 + visible_index as i32 * line_height;
            if let Some(command) = line.strip_prefix("$ ") {
                self.text(
                    body.x + s.lg,
                    y,
                    &TextSpec::new("$", mono_size, font.weight_bold, prompt_color).mono(),
                );
                self.text(
                    body.x + 30,
                    y,
                    &TextSpec::new(
                        command,
                        mono_size,
                        font.weight_medium,
                        c.terminal_foreground,
                    )
                    .mono(),
                );
            } else {
                let color = if line.starts_with("error:") {
                    self.theme.readable_on_terminal(c.amber_bright)
                } else if line.starts_with("commands:") {
                    self.theme.readable_on_terminal(c.indigo_bright)
                } else if line.starts_with("task inspector") || line.starts_with("notification") {
                    self.theme.readable_on_terminal(c.teal)
                } else {
                    c.terminal_foreground
                };
                self.text(
                    body.x + 30,
                    y,
                    &TextSpec::new(line, mono_size, font.weight_regular, color).mono(),
                );
            }
        }
        let input_focused = focus == Some("terminal-input");
        let ring_width = i32::from(self.theme.focus_ring().width_px);
        self.rect_fill_stroke(
            input_rect,
            r.md,
            c.input_bg,
            if input_focused {
                c.border_focus
            } else {
                c.border_soft
            },
            if input_focused { ring_width } else { 1 },
        );
        self.text(
            input_rect.x + s.md,
            input_rect.y + 16,
            &TextSpec::new("$", mono_size, font.weight_bold, c.teal).mono(),
        );
        if terminal.input.is_empty() {
            self.text(
                input_rect.x + 26,
                input_rect.y + 16,
                &TextSpec::new(
                    "Type a command…",
                    mono_size,
                    font.weight_regular,
                    c.text_muted,
                )
                .mono(),
            );
        } else {
            self.text(
                input_rect.x + 26,
                input_rect.y + 16,
                &TextSpec::new(
                    &terminal.input,
                    mono_size,
                    font.weight_medium,
                    c.text_primary,
                )
                .mono(),
            );
        }
        if input_focused {
            let caret_x =
                (input_rect.x + 26 + estimate_text_width(&terminal.input, mono_size, true))
                    .min(input_rect.right() - s.md);
            let _ = writeln!(
                self.out,
                "<rect x=\"{caret_x}\" y=\"{}\" width=\"2\" height=\"14\" rx=\"1\" fill=\"{}\"/>",
                input_rect.y + 5,
                self.rgb(c.teal)
            );
        }
    }

    fn draw_notes_window(&mut self, window: &WindowScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let rect = window.rect;
        let assistant = &self.scene.assistant;
        self.begin_window(window, Some("assistant"));
        let body = DesignRect::new(
            rect.x,
            rect.y + TITLE_BAR_HEIGHT,
            rect.width,
            rect.height - TITLE_BAR_HEIGHT,
        );
        self.rect_fill(body, 0, c.surface_1);
        let header = self.local(window, 14, 44, 18, 18);
        self.icon(Icon::Sparkle, header.x, header.y, 18, c.teal);
        let (header_x, header_anchor) = self.side_text_x(rect, 40);
        self.text(
            header_x,
            rect.y + 58,
            &TextSpec::new(
                "AuxOS Assist",
                font.body,
                font.weight_semibold,
                c.text_primary,
            )
            .anchor(header_anchor),
        );
        let chip = self.local(window, rect.width - 14 - 72, 42, 72, 22);
        self.rect_fill(chip, r.md, c.teal_soft);
        self.text(
            chip.center_x(),
            chip.y + 15,
            &TextSpec::new("On-device", font.micro, font.weight_semibold, c.teal)
                .anchor(Anchor::Middle),
        );
        let focus = self.scene.focus_key.as_deref();
        for node in &assistant.nodes {
            self.draw_assistant_node(node, focus);
        }
        self.end_window(window);
    }

    fn draw_assistant_node(&mut self, node: &AssistantNodeScene, focus: Option<&str>) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let rtl = self.scene.rtl;
        let focused = node.focused || focus == Some(node.key.as_str());
        match node.role.as_str() {
            "text" => {
                if node.key == "assistant-status" {
                    self.circle(node.rect.x + 4, node.rect.y + 11, 3, c.teal);
                    self.text(
                        node.rect.x + 14,
                        node.rect.y + 15,
                        &TextSpec::new(&node.text, font.micro, font.weight_medium, c.text_muted),
                    );
                } else {
                    let max_chars = ((node.rect.width / 6).max(12)) as usize;
                    for (index, line) in wrap_text(&node.text, max_chars).iter().enumerate() {
                        self.text(
                            node.rect.x,
                            node.rect.y + 13 + index as i32 * 15,
                            &TextSpec::new(line, font.micro, font.weight_medium, c.text_secondary),
                        );
                    }
                }
            }
            "input" => {
                let ring_width = i32::from(self.theme.focus_ring().width_px);
                self.rect_fill_stroke(
                    node.rect,
                    r.md,
                    c.input_bg,
                    if focused { c.border_focus } else { c.border },
                    if focused { ring_width } else { 1 },
                );
                let value = if node.value.is_empty() {
                    "Write a release note…"
                } else {
                    node.value.as_str()
                };
                let color = if node.value.is_empty() {
                    c.text_muted
                } else {
                    c.text_primary
                };
                self.text(
                    node.rect.x + 12,
                    node.rect.y + node.rect.height / 2 + 4,
                    &TextSpec::new(value, font.caption, font.weight_medium, color),
                );
                if focused {
                    self.outer_focus_ring(node.rect, r.md);
                }
            }
            "button" => {
                let primary = node.action.as_deref() == Some("insert");
                let role = if primary {
                    ComponentRole::ButtonPrimary
                } else {
                    ComponentRole::ButtonSecondary
                };
                let state = if focused {
                    StyleState::Focused
                } else {
                    StyleState::Rest
                };
                let style = self.theme.resolve(role, state);
                let radius = i32::from(style.radius);
                let fill = solid_paint(style.background, c.surface_2);
                let text_color = Rgb::from_theme(style.foreground);
                if primary {
                    self.rect_fill(node.rect, radius, fill);
                } else {
                    let border = if focused {
                        c.border_focus
                    } else {
                        Rgb::from_theme(style.border_color)
                    };
                    self.rect_fill_stroke(
                        node.rect,
                        radius,
                        fill,
                        border,
                        i32::from(style.border_width),
                    );
                }
                self.text(
                    node.rect.center_x(),
                    node.rect.y + node.rect.height / 2 + 4,
                    &TextSpec::new(
                        &node.name,
                        i32::from(style.text.size_px),
                        style.text.weight,
                        text_color,
                    )
                    .anchor(Anchor::Middle),
                );
                if focused {
                    self.outer_focus_ring(node.rect, radius);
                }
            }
            "checkbox" => {
                let box_rect = if rtl {
                    DesignRect::new(
                        node.rect.right() - 20,
                        node.rect.y + node.rect.height / 2 - 8,
                        16,
                        16,
                    )
                } else {
                    DesignRect::new(
                        node.rect.x + 2,
                        node.rect.y + node.rect.height / 2 - 8,
                        16,
                        16,
                    )
                };
                let checked = node.checked.unwrap_or(false);
                if checked {
                    self.rect_fill(box_rect, r.xs, c.teal);
                    self.icon(Icon::Check, box_rect.x + 2, box_rect.y + 2, 12, c.bg_deep);
                } else {
                    self.rect_fill_stroke(box_rect, r.xs, c.input_bg, c.border_strong, 1);
                }
                if rtl {
                    self.text(
                        node.rect.right() - 28,
                        node.rect.y + node.rect.height / 2 + 4,
                        &TextSpec::new(
                            &node.name,
                            font.caption,
                            font.weight_medium,
                            c.text_secondary,
                        )
                        .anchor(Anchor::End),
                    );
                } else {
                    self.text(
                        node.rect.x + 26,
                        node.rect.y + node.rect.height / 2 + 4,
                        &TextSpec::new(
                            &node.name,
                            font.caption,
                            font.weight_medium,
                            c.text_secondary,
                        ),
                    );
                }
                if focused {
                    self.focus_ring(node.rect, r.md);
                }
            }
            _ => {}
        }
    }

    fn draw_monitor_window(&mut self, window: &WindowScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let rect = window.rect;
        let monitor = &self.scene.monitor;
        let focus = self.scene.focus_key.as_deref();
        self.begin_window(window, None);
        let live_rect = monitor_live_rect(window.rect, self.scene.rtl);
        let live_focused = focus == Some("monitor-live");
        let ring = self.theme.focus_ring();
        self.rect_fill(
            live_rect,
            r.md,
            if monitor.live {
                c.teal_soft
            } else {
                c.amber_soft
            },
        );
        self.rect_outline(
            live_rect,
            r.md,
            if live_focused {
                Rgb::from_theme(ring.color)
            } else if monitor.live {
                c.teal
            } else {
                c.amber
            },
            if live_focused {
                i32::from(ring.width_px)
            } else {
                1
            },
        );
        let dot_x = if self.scene.rtl {
            live_rect.right() - 13
        } else {
            live_rect.x + 13
        };
        if monitor.live {
            let _ = writeln!(
                self.out,
                "<circle class=\"auxos-live\" cx=\"{dot_x}\" cy=\"{}\" r=\"3\" fill=\"{}\"/>",
                live_rect.center_y(),
                self.rgb(c.teal)
            );
        } else {
            self.circle(dot_x, live_rect.center_y(), 3, c.amber);
        }
        let live_color = if monitor.live { c.teal } else { c.amber_bright };
        if self.scene.rtl {
            self.text(
                live_rect.right() - 22,
                live_rect.y + 16,
                &TextSpec::new(
                    if monitor.live { "Live" } else { "Paused" },
                    font.micro,
                    font.weight_semibold,
                    live_color,
                )
                .anchor(Anchor::End),
            );
        } else {
            self.text(
                live_rect.x + 22,
                live_rect.y + 16,
                &TextSpec::new(
                    if monitor.live { "Live" } else { "Paused" },
                    font.micro,
                    font.weight_semibold,
                    live_color,
                ),
            );
        }
        let body = DesignRect::new(
            rect.x,
            rect.y + TITLE_BAR_HEIGHT,
            rect.width,
            rect.height - TITLE_BAR_HEIGHT,
        );
        self.rect_fill(body, 0, c.surface_1);
        self.draw_monitor_body(window, monitor);
        self.end_window(window);
    }

    fn draw_monitor_body(&mut self, window: &WindowScene, monitor: &MonitorScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let overline_tracking = self.theme.tracking_tenths(TextRole::Overline);
        let tile_width = 112;
        let tile_height = 76;
        for (index, metric) in monitor.metrics.iter().enumerate() {
            let tile = self.local(window, 14 + index as i32 * 120, 54, tile_width, tile_height);
            self.rect_fill_stroke(tile, r.lg, c.surface_2, c.border_soft, 1);
            let accent = self.accent(metric.accent);
            let (label_x, anchor) = self.side_text_x(tile, 10);
            self.text(
                label_x,
                tile.y + 17,
                &TextSpec::new(metric.label, font.micro, font.weight_bold, c.text_muted)
                    .anchor(anchor)
                    .tracking(overline_tracking),
            );
            self.text(
                label_x,
                tile.y + 39,
                &TextSpec::new(metric.value, font.heading, font.weight_bold, c.text_primary)
                    .anchor(anchor),
            );
            self.text(
                label_x,
                tile.y + 52,
                &TextSpec::new(metric.detail, font.micro, font.weight_medium, c.text_muted)
                    .anchor(anchor),
            );
            for bar in 0..12 {
                let height = 3 + ((bar * 7 + i32::from(metric.percent) * 3 + index as i32 * 5) % 9);
                let offset = bar * 6;
                let x = if rtl {
                    tile.right() - 10 - 70 + offset
                } else {
                    tile.x + 10 + offset
                };
                let bar_rect = DesignRect::new(x, tile.y + 68 - height, 4, height);
                self.rect_fill(bar_rect, pill_radius(r.xs, height.min(4)), accent);
            }
        }
        let (header_x, header_anchor) = self.side_text_x(window.rect, s.md);
        self.text(
            header_x,
            window.rect.y + 148,
            &TextSpec::new(
                "Processes",
                font.small,
                font.weight_semibold,
                c.text_primary,
            )
            .anchor(header_anchor),
        );
        let cpu_x = if rtl {
            window.rect.x + s.md
        } else {
            window.rect.right() - s.md
        };
        let cpu_anchor = if rtl { Anchor::Start } else { Anchor::End };
        self.text(
            cpu_x,
            window.rect.y + 148,
            &TextSpec::new("CPU", font.micro, font.weight_bold, c.text_muted)
                .anchor(cpu_anchor)
                .tracking(overline_tracking),
        );
        for (index, process) in monitor.processes.iter().enumerate() {
            let row_y = window.rect.y + 160 + index as i32 * 27;
            let accent = self.accent(process.accent);
            let dot_x = if rtl {
                window.rect.right() - 17
            } else {
                window.rect.x + 17
            };
            self.circle(dot_x, row_y + 11, 3, accent);
            let name_x = if rtl {
                window.rect.right() - 28
            } else {
                window.rect.x + 30
            };
            let name_anchor = if rtl { Anchor::End } else { Anchor::Start };
            self.text(
                name_x,
                row_y + 15,
                &TextSpec::new(
                    process.name,
                    font.caption,
                    font.weight_medium,
                    c.text_secondary,
                )
                .anchor(name_anchor),
            );
            let track = if rtl {
                DesignRect::new(window.rect.x + 64, row_y + 8, 72, 6)
            } else {
                DesignRect::new(window.rect.right() - 64 - 72, row_y + 8, 72, 6)
            };
            self.rect_fill(track, pill_radius(r.pill, track.height), c.surface_3);
            let fill_width = (track.width * i32::from(process.cpu_percent) / 10).max(4);
            let fill_x = if rtl {
                track.right() - fill_width
            } else {
                track.x
            };
            self.rect_fill(
                DesignRect::new(fill_x, track.y, fill_width, track.height),
                pill_radius(r.pill, track.height),
                accent,
            );
            let cpu_label_x = if rtl {
                window.rect.x + s.md
            } else {
                window.rect.right() - s.md
            };
            self.text(
                cpu_label_x,
                row_y + 15,
                &TextSpec::new(
                    process.cpu_label,
                    font.mono_small,
                    font.weight_medium,
                    c.text_muted,
                )
                .mono()
                .anchor(cpu_anchor),
            );
        }
        let (footer_x, footer_anchor) = self.side_text_x(window.rect, s.md);
        self.text(
            footer_x,
            window.rect.bottom() - 12,
            &TextSpec::new(
                if monitor.live {
                    "Uptime 4h 12m · 8 cores · 3 peers"
                } else {
                    "Paused · uptime 4h 12m"
                },
                font.micro,
                font.weight_medium,
                c.text_muted,
            )
            .anchor(footer_anchor),
        );
    }

    // ------------------------------------------------------- control center

    fn draw_control_center(&mut self) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let rect = control_center_rect(rtl);
        let control = &self.scene.control_center;
        let focus = self.scene.focus_key.as_deref();
        let shadow_attr = self.shadow_attr(Elevation::High, "shadow-window");
        let _ = writeln!(
            self.out,
            "<g id=\"control-center\" aria-label=\"Control center\">\n<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{}\" fill=\"{}\"{shadow_attr}/>\n<g clip-path=\"url(#clip-control-center)\">",
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            r.xl,
            self.rgb(c.surface_1),
        );
        self.rect_fill(
            DesignRect::new(rect.x, rect.y, rect.width, 42),
            0,
            c.surface_2,
        );
        self.line(
            rect.x,
            rect.y + 42,
            rect.right(),
            rect.y + 42,
            c.border_soft,
            1,
        );
        let icon_box = self.panel_local(rect, s.md, 9, 24, 24);
        self.rect_fill(icon_box, r.sm, c.accent_soft);
        self.icon(
            Icon::Sliders,
            icon_box.x + 5,
            icon_box.y + 5,
            14,
            c.indigo_bright,
        );
        let title_x = if rtl { rect.right() - 46 } else { rect.x + 46 };
        let title_anchor = if rtl { Anchor::End } else { Anchor::Start };
        self.text(
            title_x,
            rect.y + 26,
            &TextSpec::new(
                "Control Center",
                font.small,
                font.weight_semibold,
                c.text_primary,
            )
            .anchor(title_anchor),
        );
        let system = self.panel_local(rect, rect.width - 14 - 64, 10, 64, 22);
        self.rect_fill(system, r.md, c.surface_3);
        let system_dot = if rtl {
            system.right() - 11
        } else {
            system.x + 11
        };
        self.circle(system_dot, system.center_y(), 3, c.green);
        if rtl {
            self.text(
                system.right() - 18,
                system.y + 15,
                &TextSpec::new("System", font.micro, font.weight_medium, c.text_secondary)
                    .anchor(Anchor::End),
            );
        } else {
            self.text(
                system.x + 19,
                system.y + 15,
                &TextSpec::new("System", font.micro, font.weight_medium, c.text_secondary),
            );
        }
        self.draw_control_toggles(rect, control, focus);
        self.draw_sliders(rect, control);
        self.draw_notifications(rect, control);
        self.put("</g>\n");
        self.rect_outline(rect, r.xl, c.border, 1);
        self.put("</g>\n");
    }

    fn panel_local(
        &self,
        panel: DesignRect,
        dx: i32,
        dy: i32,
        width: i32,
        height: i32,
    ) -> DesignRect {
        let x = if self.scene.rtl {
            panel.right() - dx - width
        } else {
            panel.x + dx
        };
        DesignRect::new(x, panel.y + dy, width, height)
    }

    fn draw_control_toggles(
        &mut self,
        panel: DesignRect,
        control: &ControlCenterScene,
        focus: Option<&str>,
    ) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let rtl = self.scene.rtl;
        let ring_width = i32::from(self.theme.focus_ring().width_px);
        for (index, toggle) in control.toggles.iter().enumerate() {
            let col = index % 2;
            let row = index / 2;
            let tile =
                self.panel_local(panel, 14 + col as i32 * 180, 52 + row as i32 * 46, 172, 40);
            let accent = match toggle.icon {
                ToggleIcon::Wifi => Accent::Teal,
                ToggleIcon::Focus => Accent::Indigo,
                ToggleIcon::NightLight => Accent::Amber,
                ToggleIcon::Sound => Accent::Teal,
            };
            let strong = self.strong_accent(accent);
            let focused = focus == Some(toggle.key.as_str());
            let fill = if toggle.on {
                self.soft_accent(accent)
            } else {
                c.surface_2
            };
            let stroke = if focused {
                c.border_focus
            } else if toggle.on {
                strong
            } else {
                c.border_soft
            };
            self.rect_fill_stroke(
                tile,
                r.lg,
                fill,
                stroke,
                if focused { ring_width } else { 1 },
            );
            let circle_x = if rtl { tile.right() - 22 } else { tile.x + 22 };
            let circle_y = tile.center_y();
            self.circle(
                circle_x,
                circle_y,
                11,
                if toggle.on { strong } else { c.surface_3 },
            );
            let icon_color = if toggle.on {
                if accent == Accent::Indigo {
                    c.on_accent
                } else {
                    c.bg_deep
                }
            } else {
                c.text_secondary
            };
            let icon = match toggle.icon {
                ToggleIcon::Wifi => Icon::Wifi,
                ToggleIcon::Focus => Icon::Focus,
                ToggleIcon::NightLight => Icon::NightLight,
                ToggleIcon::Sound => Icon::Volume,
            };
            self.icon(icon, circle_x - 7, circle_y - 7, 14, icon_color);
            if rtl {
                self.text(
                    tile.right() - 42,
                    tile.y + 17,
                    &TextSpec::new(
                        &toggle.label,
                        font.small,
                        font.weight_semibold,
                        c.text_primary,
                    )
                    .anchor(Anchor::End),
                );
                self.text(
                    tile.right() - 42,
                    tile.y + 32,
                    &TextSpec::new(&toggle.detail, font.micro, font.weight_medium, c.text_muted)
                        .anchor(Anchor::End),
                );
            } else {
                self.text(
                    tile.x + 42,
                    tile.y + 17,
                    &TextSpec::new(
                        &toggle.label,
                        font.small,
                        font.weight_semibold,
                        c.text_primary,
                    ),
                );
                self.text(
                    tile.x + 42,
                    tile.y + 32,
                    &TextSpec::new(&toggle.detail, font.micro, font.weight_medium, c.text_muted),
                );
            }
            let track = if rtl {
                DesignRect::new(tile.x + 10, tile.y + 13, 26, 14)
            } else {
                DesignRect::new(tile.right() - 10 - 26, tile.y + 13, 26, 14)
            };
            let track_fill = if toggle.on { strong } else { c.surface_3 };
            let track_radius = pill_radius(r.md, track.height);
            self.rect_fill(track, track_radius, track_fill);
            if !toggle.on {
                self.rect_outline(track, track_radius, c.border_soft, 1);
            }
            let knob_x = if rtl {
                if toggle.on {
                    track.x + 7
                } else {
                    track.right() - 7
                }
            } else if toggle.on {
                track.right() - 7
            } else {
                track.x + 7
            };
            self.circle(
                knob_x,
                track.center_y(),
                4,
                if toggle.on { c.bg_deep } else { c.text_muted },
            );
            if focused {
                self.focus_ring(tile, r.lg);
            }
        }
    }

    fn draw_sliders(&mut self, panel: DesignRect, control: &ControlCenterScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let rtl = self.scene.rtl;
        let rows = [
            ("Brightness", control.brightness),
            ("Volume", control.volume),
        ];
        for (index, (label, percent)) in rows.iter().enumerate() {
            let left = self.panel_local(panel, 16, 148 + index as i32 * 22, panel.width - 32, 16);
            let label_x = if rtl { left.right() } else { left.x };
            let anchor = if rtl { Anchor::End } else { Anchor::Start };
            self.text(
                label_x,
                left.y + 9,
                &TextSpec::new(label, font.micro, font.weight_medium, c.text_secondary)
                    .anchor(anchor),
            );
            let percent_label = format!("{percent}%");
            let value_x = if rtl { left.x } else { left.right() };
            let value_anchor = if rtl { Anchor::Start } else { Anchor::End };
            self.text(
                value_x,
                left.y + 9,
                &TextSpec::new(&percent_label, font.micro, font.weight_medium, c.text_muted)
                    .anchor(value_anchor),
            );
            let track = DesignRect::new(left.x, left.y + 13, left.width, 5);
            self.rect_fill(track, pill_radius(r.pill, track.height), c.surface_3);
            let fill_width = (track.width * i32::from(*percent) / 100).max(6);
            let fill_x = if rtl {
                track.right() - fill_width
            } else {
                track.x
            };
            self.rect_gradient(
                DesignRect::new(fill_x, track.y, fill_width, track.height),
                pill_radius(r.pill, track.height),
                "bar-gradient",
            );
            let knob_x = if rtl {
                (track.right() - fill_width).clamp(track.x + 5, track.right() - 5)
            } else {
                (track.x + fill_width).clamp(track.x + 5, track.right() - 5)
            };
            let _ = writeln!(
                self.out,
                "<circle cx=\"{knob_x}\" cy=\"{}\" r=\"5\" fill=\"{}\" stroke=\"{}\" stroke-width=\"2\"/>",
                track.center_y(),
                self.rgb(c.text_primary),
                self.rgb(c.border),
            );
        }
    }

    fn draw_notifications(&mut self, panel: DesignRect, control: &ControlCenterScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let (head_x, head_anchor) = if rtl {
            (panel.right() - s.lg, Anchor::End)
        } else {
            (panel.x + s.lg, Anchor::Start)
        };
        self.text(
            head_x,
            panel.y + 204,
            &TextSpec::new(
                "Notifications",
                font.caption,
                font.weight_semibold,
                c.text_primary,
            )
            .anchor(head_anchor),
        );
        let unread = control
            .notifications
            .iter()
            .filter(|item| item.unread)
            .count();
        let unread_label = format!("{unread} unread");
        let (count_x, count_anchor) = if rtl {
            (panel.x + s.lg, Anchor::Start)
        } else {
            (panel.right() - s.lg, Anchor::End)
        };
        self.text(
            count_x,
            panel.y + 204,
            &TextSpec::new(
                &unread_label,
                font.micro,
                font.weight_medium,
                if unread > 0 {
                    c.amber_bright
                } else {
                    c.text_muted
                },
            )
            .anchor(count_anchor),
        );
        if control.notifications.is_empty() {
            self.text(
                panel.center_x(),
                panel.y + 244,
                &TextSpec::new(
                    "You're all caught up.",
                    font.micro,
                    font.weight_medium,
                    c.text_muted,
                )
                .anchor(Anchor::Middle),
            );
            return;
        }
        for (index, notification) in control.notifications.iter().take(2).enumerate() {
            let card = self.panel_local(panel, 14, 212 + index as i32 * 40, panel.width - 28, 34);
            self.rect_fill_stroke(card, r.md, c.surface_2, c.border_soft, 1);
            let dot_x = if rtl { card.right() - 12 } else { card.x + 12 };
            self.circle(dot_x, card.y + 12, 3, self.accent(notification.accent));
            if rtl {
                self.text(
                    card.right() - 22,
                    card.y + 14,
                    &TextSpec::new(
                        &notification.title,
                        font.caption,
                        font.weight_semibold,
                        c.text_primary,
                    )
                    .anchor(Anchor::End),
                );
                self.text(
                    card.x + 10,
                    card.y + 14,
                    &TextSpec::new(
                        &notification.time,
                        font.micro,
                        font.weight_medium,
                        c.text_muted,
                    )
                    .anchor(Anchor::Start),
                );
                if !notification.detail.is_empty() {
                    self.text(
                        card.right() - 22,
                        card.y + 28,
                        &TextSpec::new(
                            &notification.detail,
                            font.micro,
                            font.weight_medium,
                            c.text_muted,
                        )
                        .anchor(Anchor::End),
                    );
                }
            } else {
                self.text(
                    card.x + 22,
                    card.y + 14,
                    &TextSpec::new(
                        &notification.title,
                        font.caption,
                        font.weight_semibold,
                        c.text_primary,
                    ),
                );
                self.text(
                    card.right() - 10,
                    card.y + 14,
                    &TextSpec::new(
                        &notification.time,
                        font.micro,
                        font.weight_medium,
                        c.text_muted,
                    )
                    .anchor(Anchor::End),
                );
                if !notification.detail.is_empty() {
                    self.text(
                        card.x + 22,
                        card.y + 28,
                        &TextSpec::new(
                            &notification.detail,
                            font.micro,
                            font.weight_medium,
                            c.text_muted,
                        ),
                    );
                }
            }
        }
    }

    // ------------------------------------------------------------ palette

    fn draw_palette(&mut self, palette: &PaletteScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let rect = palette_rect(palette.items.len());
        let scrim = self.theme.scrim();
        let _ = writeln!(
            self.out,
            "<rect x=\"0\" y=\"0\" width=\"{DESIGN_WIDTH}\" height=\"{DESIGN_HEIGHT}\" fill=\"#{:02X}{:02X}{:02X}\" fill-opacity=\"{}\"/>",
            scrim.r,
            scrim.g,
            scrim.b,
            opacity_milli(scrim.a),
        );
        let panel_style = self
            .theme
            .resolve(ComponentRole::CommandPalette, StyleState::Rest);
        let panel_fill = solid_paint(panel_style.background, c.surface_1);
        let panel_border = Rgb::from_theme(panel_style.border_color);
        let panel_radius = i32::from(panel_style.radius);
        let shadow_attr = self.shadow_attr(panel_style.elevation, "shadow-palette");
        let _ = writeln!(
            self.out,
            "<g id=\"command-palette\" aria-label=\"Command palette\">\n<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{panel_radius}\" fill=\"{}\"{shadow_attr}/>\n<g clip-path=\"url(#clip-palette)\">",
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            self.rgb(panel_fill),
        );
        let input_state = if palette.input_focused {
            StyleState::Focused
        } else {
            StyleState::Rest
        };
        let input_style = self
            .theme
            .resolve(ComponentRole::CommandPaletteInput, input_state);
        let input_rect = palette_input_rect();
        let input_fill = solid_paint(input_style.background, c.input_bg);
        let input_border = Rgb::from_theme(input_style.border_color);
        let input_radius = i32::from(input_style.radius);
        self.rect_fill_stroke(
            input_rect,
            input_radius,
            input_fill,
            input_border,
            i32::from(input_style.border_width),
        );
        let search_icon_x = if rtl {
            input_rect.right() - 28
        } else {
            input_rect.x + 12
        };
        self.icon(
            Icon::Search,
            search_icon_x,
            input_rect.y + 6,
            18,
            c.text_muted,
        );
        let (query_x, query_anchor) = if rtl {
            (input_rect.right() - 38, Anchor::End)
        } else {
            (input_rect.x + 38, Anchor::Start)
        };
        let query_size = i32::from(input_style.text.size_px);
        let query_weight = input_style.text.weight;
        if palette.query.is_empty() {
            self.text(
                query_x,
                input_rect.y + 20,
                &TextSpec::new(
                    "Search apps, files, or run a command…",
                    query_size,
                    query_weight,
                    c.text_muted,
                )
                .anchor(query_anchor),
            );
        } else {
            self.text(
                query_x,
                input_rect.y + 20,
                &TextSpec::new(&palette.query, query_size, query_weight, c.text_primary)
                    .anchor(query_anchor),
            );
        }
        if palette.input_focused {
            let offset = estimate_text_width(&palette.query, query_size, false);
            let caret_x = if rtl {
                (input_rect.right() - 38 - offset).max(input_rect.x + 40)
            } else {
                (input_rect.x + 38 + offset).min(input_rect.right() - 42)
            };
            let _ = writeln!(
                self.out,
                "<rect x=\"{caret_x}\" y=\"{}\" width=\"2\" height=\"16\" rx=\"1\" fill=\"{}\"/>",
                input_rect.y + 7,
                self.rgb(c.border_focus)
            );
        }
        let esc = if rtl {
            DesignRect::new(input_rect.x + 8, input_rect.y + 4, 38, 22)
        } else {
            DesignRect::new(input_rect.right() - 8 - 38, input_rect.y + 4, 38, 22)
        };
        self.rect_fill_stroke(esc, r.sm, c.surface_3, c.border_soft, 1);
        self.text(
            esc.center_x(),
            esc.y + 15,
            &TextSpec::new("esc", font.micro, font.weight_semibold, c.text_muted)
                .anchor(Anchor::Middle),
        );
        self.line(
            rect.x,
            rect.y + PALETTE_HEADER_HEIGHT,
            rect.right(),
            rect.y + PALETTE_HEADER_HEIGHT,
            c.border_soft,
            1,
        );
        let body_height = if palette.items.is_empty() {
            56
        } else {
            palette.items.len() as i32 * 40
        };
        let list_top = rect.y + PALETTE_HEADER_HEIGHT + 1;
        if palette.items.is_empty() {
            self.text(
                rect.center_x(),
                list_top + 34,
                &TextSpec::new(
                    "No matching commands",
                    font.small,
                    font.weight_medium,
                    c.text_muted,
                )
                .anchor(Anchor::Middle),
            );
        }
        for (index, item) in palette.items.iter().enumerate() {
            let row = self.panel_local(
                rect,
                s.sm + 2,
                PALETTE_HEADER_HEIGHT + 1 + index as i32 * 40 + 4,
                580,
                32,
            );
            let selected = index == palette.selected;
            let focused = self.scene.focus_key.as_deref() == Some(item.key.as_str());
            let item_state = if selected {
                StyleState::Selected
            } else {
                StyleState::Rest
            };
            let item_style = self
                .theme
                .resolve(ComponentRole::CommandPaletteItem, item_state);
            let row_radius = i32::from(item_style.radius);
            if let Paint::Solid(background) = item_style.background {
                self.rect_fill(row, row_radius, Rgb::from_theme(background));
            }
            if selected {
                let bar_x = if rtl { row.right() - 5 } else { row.x + 2 };
                self.rect_fill(
                    DesignRect::new(bar_x, row.y + 8, 3, 16),
                    pill_radius(r.pill, 3),
                    c.indigo_bright,
                );
            }
            let icon_box = if rtl {
                DesignRect::new(row.right() - 8 - 24, row.y + 4, 24, 24)
            } else {
                DesignRect::new(row.x + 8, row.y + 4, 24, 24)
            };
            self.rect_fill(
                icon_box,
                r.sm,
                if selected { c.accent_soft } else { c.surface_3 },
            );
            self.draw_palette_icon(
                item.icon,
                icon_box.x + 5,
                icon_box.y + 5,
                14,
                if selected {
                    c.indigo_bright
                } else {
                    c.text_secondary
                },
            );
            let label_color = Rgb::from_theme(item_style.foreground);
            let label_weight = item_style.text.weight;
            if rtl {
                self.text(
                    row.right() - 42,
                    row.y + 21,
                    &TextSpec::new(&item.label, font.small, label_weight, label_color)
                        .anchor(Anchor::End),
                );
            } else {
                self.text(
                    row.x + 42,
                    row.y + 21,
                    &TextSpec::new(&item.label, font.small, label_weight, label_color),
                );
            }
            let hint_width = estimate_text_width(&item.hint, font.micro, false) + 16;
            let hint = if rtl {
                DesignRect::new(row.x + 10, row.y + 7, hint_width, 18)
            } else {
                DesignRect::new(row.right() - 10 - hint_width, row.y + 7, hint_width, 18)
            };
            self.rect_fill(hint, r.sm, c.surface_3);
            self.text(
                hint.center_x(),
                hint.y + 13,
                &TextSpec::new(&item.hint, font.micro, font.weight_medium, c.text_muted)
                    .anchor(Anchor::Middle),
            );
            if focused {
                self.focus_ring(row, row_radius);
            }
        }
        let footer_y = list_top + body_height;
        self.line(rect.x, footer_y, rect.right(), footer_y, c.border_soft, 1);
        let (footer_x, footer_anchor) = if rtl {
            (rect.right() - s.lg, Anchor::End)
        } else {
            (rect.x + s.lg, Anchor::Start)
        };
        self.text(
            footer_x,
            footer_y + 22,
            &TextSpec::new(
                "↑↓ Navigate   ↵ Run   esc Close",
                font.micro,
                font.weight_medium,
                c.text_muted,
            )
            .anchor(footer_anchor),
        );
        self.put("</g>\n");
        self.rect_outline(
            rect,
            panel_radius,
            panel_border,
            i32::from(panel_style.border_width),
        );
        self.put("</g>\n");
    }

    fn draw_palette_icon(&mut self, icon: PaletteIcon, x: i32, y: i32, size: i32, color: Rgb) {
        let mapped = match icon {
            PaletteIcon::Window => Icon::Window,
            PaletteIcon::System => Icon::Sliders,
            PaletteIcon::Workspace => Icon::Workspace,
            PaletteIcon::Accessibility => Icon::Focus,
            PaletteIcon::Security => Icon::Shield,
        };
        self.icon(mapped, x, y, size, color);
    }

    // ---------------------------------------------------------- protected

    fn draw_protected(&mut self, prompt: &ProtectedPromptScene) {
        let c = self.theme.color;
        let font = self.theme.font;
        let r = self.theme.radius;
        let s = self.theme.space;
        let rtl = self.scene.rtl;
        let band = PROTECTED_BAND;
        let card = crate::layout::PROTECTED_CARD;
        let style = self.theme.protected_style();
        let background = solid_paint(style.background, c.protected_background);
        let foreground = Rgb::from_theme(style.foreground);
        let border = Rgb::from_theme(style.border_color);
        let card_radius = i32::from(style.radius);
        let border_width = i32::from(style.border_width);
        let shadow_attr = self.shadow_attr(style.elevation, "shadow-palette");
        let title_size = i32::from(style.text.size_px);
        let title_weight = style.text.weight;
        let overline_tracking = self.theme.tracking_tenths(TextRole::Overline);
        self.put("<g id=\"protected-approval-region\" data-protected-region=\"true\" data-surface=\"system-owned\" aria-label=\"System protected approval prompt\">\n");
        self.rect_fill(band, 0, c.bg_deep);
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"2\" fill=\"{}\" fill-opacity=\"0.9\"/>",
            band.x,
            band.y,
            band.width,
            self.rgb(border)
        );
        let _ = writeln!(
            self.out,
            "<rect x=\"{}\" y=\"{}\" width=\"{}\" height=\"{}\" rx=\"{card_radius}\" fill=\"{}\" stroke=\"{}\" stroke-width=\"{border_width}\"{shadow_attr}/>",
            card.x,
            card.y,
            card.width,
            card.height,
            self.rgb(background),
            self.rgb(border),
        );
        self.put("<g clip-path=\"url(#clip-protected)\">\n");
        self.rect_fill(DesignRect::new(card.x, card.y, card.width, 3), 0, border);
        let badge = if rtl {
            DesignRect::new(card.right() - s.xl - 56, card.y + 44, 56, 56)
        } else {
            DesignRect::new(card.x + s.xl, card.y + 44, 56, 56)
        };
        self.rect_fill_stroke(badge, r.xl, c.amber_soft, border, 1);
        self.icon(Icon::Shield, badge.x + 14, badge.y + 14, 28, foreground);
        let text_x = if rtl {
            card.right() - 100
        } else {
            card.x + 100
        };
        let anchor = if rtl { Anchor::End } else { Anchor::Start };
        self.text(
            text_x,
            card.y + 33,
            &TextSpec::new(
                &prompt.overline,
                font.micro,
                font.weight_bold,
                c.amber_bright,
            )
            .anchor(anchor)
            .tracking(overline_tracking),
        );
        self.text(
            text_x,
            card.y + 59,
            &TextSpec::new(&prompt.title, title_size, title_weight, foreground).anchor(anchor),
        );
        self.text(
            text_x,
            card.y + 84,
            &TextSpec::new(&prompt.detail, font.caption, font.weight_medium, foreground)
                .anchor(anchor),
        );
        self.text(
            text_x,
            card.y + 107,
            &TextSpec::new(&prompt.request, font.micro, font.weight_medium, foreground)
                .anchor(anchor),
        );
        let confirm = protected_confirm_rect(rtl);
        let cancel = protected_cancel_rect(rtl);
        let cancel_focused = prompt.focused_key.as_deref() == Some(prompt.cancel_key.as_str());
        let confirm_focused = prompt.focused_key.as_deref() == Some(prompt.confirm_key.as_str());
        let cancel_state = if cancel_focused {
            StyleState::Focused
        } else {
            StyleState::Rest
        };
        let cancel_style = self
            .theme
            .resolve(ComponentRole::ButtonSecondary, cancel_state);
        let cancel_radius = i32::from(cancel_style.radius);
        let cancel_fill = solid_paint(cancel_style.background, c.surface_2);
        let cancel_border = Rgb::from_theme(cancel_style.border_color);
        self.rect_fill_stroke(
            cancel,
            cancel_radius,
            cancel_fill,
            cancel_border,
            i32::from(cancel_style.border_width),
        );
        self.text(
            cancel.center_x(),
            cancel.center_y() + 5,
            &TextSpec::new(
                "Cancel",
                i32::from(cancel_style.text.size_px),
                cancel_style.text.weight,
                Rgb::from_theme(cancel_style.foreground),
            )
            .anchor(Anchor::Middle),
        );
        let confirm_focus_state = if confirm_focused {
            StyleState::Focused
        } else {
            StyleState::Rest
        };
        let confirm_style = self
            .theme
            .resolve(ComponentRole::ButtonPrimary, confirm_focus_state);
        let confirm_radius = i32::from(confirm_style.radius);
        self.rect_fill(confirm, confirm_radius, c.amber);
        let label = "Approve with hardware key";
        let label_size = i32::from(confirm_style.text.size_px);
        let label_width = estimate_text_width(label, label_size, false);
        let content_width = 14 + 6 + label_width;
        let start_x = confirm.center_x() - content_width / 2;
        self.icon(Icon::Lock, start_x, confirm.center_y() - 7, 14, c.amber_ink);
        self.text(
            start_x + 20,
            confirm.center_y() + 5,
            &TextSpec::new(label, label_size, confirm_style.text.weight, c.amber_ink),
        );
        if cancel_focused {
            self.outer_focus_ring(cancel, cancel_radius);
        }
        if confirm_focused {
            self.outer_focus_ring(confirm, confirm_radius);
        }
        let group_left = cancel.x.min(confirm.x);
        let group_right = cancel.right().max(confirm.right());
        self.text(
            (group_left + group_right) / 2,
            card.y + 124,
            &TextSpec::new(
                "Hardware key required · Enter approves · Esc cancels",
                font.micro,
                font.weight_medium,
                c.text_muted,
            )
            .anchor(Anchor::Middle),
        );
        self.put("</g>\n");
        self.rect_outline(card, card_radius, border, border_width);
        self.put("</g>\n");
    }
}

fn pill_radius(radius: i32, thickness: i32) -> i32 {
    radius.min((thickness / 2).max(1))
}

fn solid_paint(paint: Paint, fallback: Rgb) -> Rgb {
    match paint {
        Paint::Solid(color) => Rgb::from_theme(color),
        Paint::Transparent => fallback,
    }
}

fn mono_char_width(size: i32) -> i32 {
    (size * 6 + 5) / 10
}

fn half_string(value: u16) -> String {
    if value.is_multiple_of(2) {
        (value / 2).to_string()
    } else {
        format!("{}.5", value / 2)
    }
}

fn opacity_milli(alpha: u8) -> String {
    let milli = (u32::from(alpha) * 1000 + 127) / 255;
    if milli >= 1000 {
        "1".to_string()
    } else {
        format!("0.{milli:03}")
    }
}

fn milli_string(value: u16) -> String {
    format!("{}.{:03}", value / 1000, value % 1000)
}

fn easing_css(easing: Easing) -> String {
    let [x1, y1, x2, y2] = easing.control_points();
    format!(
        "cubic-bezier({},{},{},{})",
        milli_string(x1),
        milli_string(y1),
        milli_string(x2),
        milli_string(y2)
    )
}

fn estimate_text_width(text: &str, size: i32, mono: bool) -> i32 {
    let factor = if mono { 0.6 } else { 0.55 };
    (text.chars().count() as f32 * size as f32 * factor).ceil() as i32
}

fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_whitespace() {
        if current.is_empty() {
            current.push_str(word);
        } else if current.chars().count() + 1 + word.chars().count() <= max_chars {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(current);
            current = word.to_string();
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
}

fn escape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            other => out.push(other),
        }
    }
    out
}
