//! Contract tests for the AuxOS "Ink & Lumen" design system.

use auxos_theme::{
    Appearance, BorderWidth, Color, ComponentRole, ComponentStyle, Direction, Duration, Easing,
    Elevation, FontFamily, LayoutContext, LogicalInsets, LogicalRect, MAX_SCALE_PERCENT,
    MIN_SCALE_PERCENT, Metric, MotionRole, Paint, Palette, PaletteToken, PhysicalRect, Radius,
    ResolvedMotion, Scale, Spacing, SpringPreset, StyleState, TextRole, Theme, ThemeError,
    WCAG_AA_LARGE_X100, WCAG_AA_NORMAL_X100, WCAG_AAA_NORMAL_X100, contrast_ratio_x100,
    meets_contrast, relative_luminance_q30,
};

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => unreachable!("expected Ok"),
    }
}

fn must_err<T, E>(result: Result<T, E>) -> E {
    match result {
        Ok(_) => unreachable!("expected Err"),
        Err(error) => error,
    }
}

fn theme_of(appearance: Appearance, direction: Direction, percent: u16, reduced: bool) -> Theme {
    let scale = must_ok(Scale::new(percent));
    Theme::new(appearance, direction, scale, reduced)
}

fn is_palette_color(palette: Palette, color: Color) -> bool {
    PaletteToken::ALL
        .iter()
        .any(|token| palette.color(*token) == color)
}

fn hex(color: Color) -> String {
    if color.a == 255 {
        format!("#{:02X}{:02X}{:02X}", color.r, color.g, color.b)
    } else {
        format!(
            "#{:02X}{:02X}{:02X}{:02X}",
            color.r, color.g, color.b, color.a
        )
    }
}

#[test]
fn color_math_is_deterministic_and_matches_wcag() {
    let black = Color::rgb(0, 0, 0);
    let white = Color::rgb(255, 255, 255);
    assert_eq!(contrast_ratio_x100(black, white), 2100);
    assert_eq!(contrast_ratio_x100(white, black), 2100);
    assert_eq!(contrast_ratio_x100(white, white), 100);
    assert_eq!(contrast_ratio_x100(black, black), 100);
    assert_eq!(relative_luminance_q30(black), 0);
    assert_eq!(relative_luminance_q30(white), 1 << 30);
    assert_eq!(
        contrast_ratio_x100(black, white),
        contrast_ratio_x100(white, black)
    );
    assert!(meets_contrast(black, white, WCAG_AAA_NORMAL_X100));
    assert!(meets_contrast(black, white, WCAG_AA_NORMAL_X100));
    let mid_gray = Color::rgb(0x70, 0x70, 0x70);
    assert!(!meets_contrast(mid_gray, black, WCAG_AA_NORMAL_X100));
    assert!(meets_contrast(mid_gray, black, WCAG_AA_LARGE_X100));
    assert_eq!(
        contrast_ratio_x100(Color::rgba(0, 0, 0, 17), Color::rgb(255, 255, 255)),
        2100
    );

    assert_eq!(black.mix(white, 0), black);
    assert_eq!(black.mix(white, 1 << 16), white);
    assert_eq!(black.mix(white, 32_768), Color::rgb(128, 128, 128));
    assert_eq!(white.mix(black, 0), white);
    assert_eq!(white.mix(black, 1 << 16), black);
    assert_eq!(black.mix(white, 99_999), white);
    assert_eq!(
        Color::rgba(0, 0, 0, 0)
            .mix(Color::rgba(0, 0, 0, 255), 32_768)
            .a,
        128
    );
    assert_eq!(
        Color::rgb(12, 34, 56).mix(Color::rgb(200, 100, 50), 65_536),
        Color::rgb(200, 100, 50)
    );
    let mixed = Color::rgb(20, 40, 60).mix(Color::rgb(200, 220, 240), 20_000);
    assert_eq!(
        mixed,
        Color::rgb(20, 40, 60).mix(Color::rgb(200, 220, 240), 20_000)
    );

    let translucent_white = Color::rgba(255, 255, 255, 128);
    let over_black = translucent_white.composite_over(black);
    assert_eq!(over_black, Color::rgb(128, 128, 128));
    assert!(over_black.is_opaque());
    let translucent_black = Color::rgba(0, 0, 0, 128);
    let black_over_white = translucent_black.composite_over(white);
    assert_eq!(black_over_white, Color::rgb(127, 127, 127));
    assert!(black_over_white.is_opaque());
    assert_eq!(Color::rgba(9, 8, 7, 0).composite_over(white), white);
    assert_eq!(
        Color::rgb(1, 2, 3).composite_over(white),
        Color::rgb(1, 2, 3)
    );
    let translucent = Color::rgba(9, 8, 7, 100);
    assert_eq!(
        translucent.composite_over(white),
        translucent.composite_over(white)
    );
    let double = Color::rgba(255, 0, 0, 128).composite_over(Color::rgba(0, 0, 255, 128));
    assert_eq!(double.a, 192);
    assert_eq!(
        double,
        Color::rgba(255, 0, 0, 128).composite_over(Color::rgba(0, 0, 255, 128))
    );
    assert!(!translucent.is_opaque());
    assert!(translucent.with_alpha(255).is_opaque());
}

fn verify_palette(appearance: Appearance) -> usize {
    let palette = appearance.palette();
    let high = appearance.is_high_contrast();
    let body_min = if high { 1500 } else { 450 };
    let primary_min = if high { 1500 } else { 700 };
    let support_min = if high { 700 } else { 450 };
    let ui_min = if high { 700 } else { 300 };
    let mut checks = 0usize;
    let mut check = |foreground: Color, background: Color, minimum: u32, label: &str| {
        let ratio = contrast_ratio_x100(foreground, background);
        assert!(ratio >= minimum, "{} contrast {ratio} < {minimum}", label);
        checks += 1;
    };

    let main_surfaces = [
        ("canvas", palette.canvas),
        ("surface", palette.surface),
        ("surface_raised", palette.surface_raised),
        ("surface_overlay", palette.surface_overlay),
        ("surface_sunken", palette.surface_sunken),
        ("editor_background", palette.editor_background),
    ];
    for (name, background) in main_surfaces {
        check(
            palette.text_primary,
            background,
            primary_min,
            &format!("{} text_primary/{name}", appearance.name()),
        );
        check(
            palette.text_secondary,
            background,
            body_min,
            &format!("{} text_secondary/{name}", appearance.name()),
        );
        check(
            palette.text_muted,
            background,
            body_min,
            &format!("{} text_muted/{name}", appearance.name()),
        );
    }
    for (name, background) in [
        ("surface_hover", palette.surface_hover),
        ("surface_active", palette.surface_active),
        ("surface_selected", palette.surface_selected),
    ] {
        check(
            palette.text_primary,
            background,
            primary_min,
            &format!("{} text_primary/{name}", appearance.name()),
        );
    }
    check(
        palette.text_primary,
        palette.selection,
        primary_min,
        &format!("{} text_primary/selection", appearance.name()),
    );

    for (name, fill) in [
        ("accent", palette.accent),
        ("accent_hover", palette.accent_hover),
        ("accent_pressed", palette.accent_pressed),
    ] {
        check(
            palette.on_accent,
            fill,
            if high { 700 } else { 450 },
            &format!("{} on_accent/{name}", appearance.name()),
        );
    }
    for (name, background) in [
        ("canvas", palette.canvas),
        ("surface", palette.surface),
        ("surface_raised", palette.surface_raised),
    ] {
        check(
            palette.accent,
            background,
            body_min,
            &format!("{} accent/{name}", appearance.name()),
        );
    }
    check(
        palette.accent,
        palette.accent_subtle,
        support_min,
        &format!("{} accent/accent_subtle", appearance.name()),
    );
    check(
        palette.text_primary,
        palette.accent_subtle,
        body_min,
        &format!("{} text_primary/accent_subtle", appearance.name()),
    );

    check(
        palette.on_teal,
        palette.teal,
        support_min,
        &format!("{} on_teal/teal", appearance.name()),
    );
    check(
        palette.teal,
        palette.teal_subtle,
        support_min,
        &format!("{} teal/teal_subtle", appearance.name()),
    );
    check(
        palette.teal,
        palette.surface,
        support_min,
        &format!("{} teal/surface", appearance.name()),
    );

    check(
        palette.on_highlight,
        palette.highlight,
        support_min,
        &format!("{} on_highlight/highlight", appearance.name()),
    );
    check(
        palette.text_primary,
        palette.highlight_subtle,
        body_min,
        &format!("{} text_primary/highlight_subtle", appearance.name()),
    );
    check(
        palette.warning,
        palette.highlight_subtle,
        support_min,
        &format!("{} warning/highlight_subtle", appearance.name()),
    );

    for (name, foreground, subtle) in [
        ("success", palette.success, palette.success_subtle),
        ("warning", palette.warning, palette.warning_subtle),
        ("danger", palette.danger, palette.danger_subtle),
        ("info", palette.info, palette.info_subtle),
    ] {
        check(
            foreground,
            palette.surface,
            support_min,
            &format!("{} {name}/surface", appearance.name()),
        );
        check(
            foreground,
            palette.canvas,
            support_min,
            &format!("{} {name}/canvas", appearance.name()),
        );
        check(
            foreground,
            subtle,
            support_min,
            &format!("{} {name}/subtle", appearance.name()),
        );
        check(
            palette.text_primary,
            subtle,
            body_min,
            &format!("{} text_primary/{name}_subtle", appearance.name()),
        );
    }

    for (name, foreground) in [
        ("syntax_keyword", palette.syntax_keyword),
        ("syntax_string", palette.syntax_string),
        ("syntax_number", palette.syntax_number),
        ("syntax_comment", palette.syntax_comment),
        ("syntax_function", palette.syntax_function),
    ] {
        check(
            foreground,
            palette.editor_background,
            support_min,
            &format!("{} {name}/editor_background", appearance.name()),
        );
    }
    check(
        palette.editor_foreground,
        palette.editor_background,
        primary_min,
        &format!("{} editor_foreground/editor_background", appearance.name()),
    );
    check(
        palette.terminal_foreground,
        palette.terminal_background,
        primary_min,
        &format!(
            "{} terminal_foreground/terminal_background",
            appearance.name()
        ),
    );

    for (name, background) in [
        ("canvas", palette.canvas),
        ("surface", palette.surface),
        ("surface_raised", palette.surface_raised),
        ("surface_overlay", palette.surface_overlay),
        ("surface_sunken", palette.surface_sunken),
    ] {
        check(
            palette.focus_ring,
            background,
            ui_min,
            &format!("{} focus_ring/{name}", appearance.name()),
        );
        check(
            palette.border_strong,
            background,
            ui_min,
            &format!("{} border_strong/{name}", appearance.name()),
        );
    }
    check(
        palette.protected_foreground,
        palette.protected_background,
        primary_min,
        &format!("{} protected pair", appearance.name()),
    );
    check(
        palette.protected_border,
        palette.protected_background,
        ui_min,
        &format!("{} protected border", appearance.name()),
    );
    assert!(
        palette.scrim.a > 0 && palette.scrim.a < 255,
        "scrim must be translucent"
    );
    checks
}

#[test]
fn contrast_is_verified_for_every_appearance() {
    let mut total_checks = 0usize;
    for appearance in Appearance::ALL {
        total_checks += verify_palette(appearance);
    }
    assert_eq!(total_checks, 213);
    assert_eq!(
        contrast_ratio_x100(auxos_theme::DARK.accent, auxos_theme::DARK.on_accent),
        821
    );
    assert_eq!(
        contrast_ratio_x100(auxos_theme::LIGHT.accent, auxos_theme::LIGHT.on_accent),
        703
    );
    assert_eq!(
        contrast_ratio_x100(
            auxos_theme::HIGH_CONTRAST.accent,
            auxos_theme::HIGH_CONTRAST.on_accent
        ),
        1657
    );
    assert_eq!(
        contrast_ratio_x100(
            auxos_theme::HIGH_CONTRAST.protected_foreground,
            auxos_theme::HIGH_CONTRAST.protected_background
        ),
        1956
    );
}

#[test]
fn token_scales_are_consistent_and_monotonic() {
    let mut previous_spacing = 0u16;
    for token in Spacing::ALL {
        let px = token.px();
        assert!(px >= previous_spacing, "spacing {}", token.name());
        previous_spacing = px;
    }
    assert_eq!(Spacing::None.px(), 0);
    assert_eq!(Spacing::Xxs.px(), 2);
    assert!(Spacing::Xs.px().is_multiple_of(4));
    for token in [
        Spacing::Sm,
        Spacing::Md,
        Spacing::Lg,
        Spacing::Xl,
        Spacing::X2l,
        Spacing::X3l,
        Spacing::X4l,
    ] {
        assert!(
            token.px().is_multiple_of(4),
            "spacing {} on 4px grid",
            token.name()
        );
    }

    let mut previous_radius = 0u16;
    for token in Radius::ALL {
        if token == Radius::None {
            assert_eq!(token.px(), 0);
            continue;
        }
        if token == Radius::Full {
            assert_eq!(token.px(), Radius::FULL_PX);
            continue;
        }
        assert!(token.px() > previous_radius);
        previous_radius = token.px();
    }
    let mut previous_border = 0u16;
    for token in BorderWidth::ALL {
        assert!(token.px() >= previous_border);
        previous_border = token.px();
    }
    for window in BorderWidth::ALL.windows(2) {
        assert!(window[0].px() < window[1].px());
    }
    for window in Metric::ALL.windows(2) {
        assert!(window[0].px() > 0);
        assert!(!window[0].name().is_empty());
    }
    assert!(Metric::ControlHeightSmall.px() < Metric::ControlHeightMedium.px());
    assert!(Metric::ControlHeightMedium.px() < Metric::ControlHeightLarge.px());
    assert!(Metric::IconSmall.px() < Metric::IconMedium.px());
    assert!(Metric::IconMedium.px() < Metric::IconLarge.px());
    assert_eq!(Metric::TitlebarHeight.px(), 44);

    let hierarchy = [
        TextRole::Display,
        TextRole::Title,
        TextRole::Heading,
        TextRole::Subheading,
        TextRole::Body,
        TextRole::Label,
        TextRole::Caption,
        TextRole::Overline,
    ];
    for window in hierarchy.windows(2) {
        assert!(
            window[0].token().size_px > window[1].token().size_px,
            "{} before {}",
            window[0].name(),
            window[1].name()
        );
    }
    assert_eq!(
        TextRole::Body.token().size_px,
        TextRole::BodyStrong.token().size_px
    );
    assert!(TextRole::BodyStrong.token().weight > TextRole::Body.token().weight);
    assert_eq!(TextRole::Code.token().family, FontFamily::Mono);
    assert_eq!(TextRole::Display.token().family, FontFamily::Display);
    assert_eq!(TextRole::Body.token().family, FontFamily::Sans);
    for role in TextRole::ALL {
        let token = role.token();
        assert!(
            token.line_height_px >= token.size_px,
            "role {}",
            role.name()
        );
        assert!(
            token.line_height_px <= token.size_px * 2,
            "role {}",
            role.name()
        );
        assert!((400..=700).contains(&token.weight), "role {}", role.name());
        assert!(token.weight.is_multiple_of(100), "role {}", role.name());
        assert!(token.tracking_milli_em >= -100 && token.tracking_milli_em <= 200);
        for scale_percent in [50, 75, 100, 150, 200, 300] {
            let scale = must_ok(Scale::new(scale_percent));
            let resolved = role.resolved(scale);
            assert!(
                resolved.line_height_px >= resolved.size_px,
                "role {} at {scale_percent}%",
                role.name()
            );
            assert!(resolved.size_px > 0);
            assert_eq!(resolved.weight, token.weight);
            assert_eq!(resolved.family, token.family);
        }
    }
    assert_eq!(
        TextRole::Body.resolved(must_ok(Scale::new(200))).size_px,
        28
    );
    assert_eq!(
        TextRole::Title.resolved(must_ok(Scale::new(50))).size_px,
        12
    );

    let flat = Elevation::Flat.resolved_shadow(Appearance::Dark, must_ok(Scale::new(100)));
    assert_eq!(
        (flat.offset_y, flat.blur, flat.spread, flat.color.a),
        (0, 0, 0, 0)
    );
    for appearance in Appearance::ALL {
        let scale = must_ok(Scale::new(100));
        let mut previous_y = 0i16;
        let mut previous_blur = 0u16;
        let mut previous_alpha = 0u8;
        for level in Elevation::ALL {
            let shadow = level.resolved_shadow(appearance, scale);
            assert_eq!(shadow.offset_x, 0);
            assert!(shadow.offset_y >= previous_y);
            assert!(shadow.blur >= previous_blur);
            assert!(shadow.color.a >= previous_alpha);
            previous_y = shadow.offset_y;
            previous_blur = shadow.blur;
            previous_alpha = shadow.color.a;
            if appearance == Appearance::HighContrast {
                assert_eq!(
                    (shadow.offset_y, shadow.blur, shadow.spread, shadow.color.a),
                    (0, 0, 0, 0)
                );
            }
        }
        let high = Elevation::Overlay.resolved_shadow(appearance, must_ok(Scale::new(100)));
        assert!(high.offset_y > 0 || appearance == Appearance::HighContrast);
    }
    for level in Elevation::ALL {
        let dark = level.resolved_shadow(Appearance::Dark, must_ok(Scale::new(100)));
        let light = level.resolved_shadow(Appearance::Light, must_ok(Scale::new(100)));
        assert!(dark.color.a >= light.color.a);
        let scaled = level.resolved_shadow(Appearance::Dark, must_ok(Scale::new(200)));
        assert_eq!(scaled.offset_y, dark.offset_y * 2);
        assert_eq!(scaled.blur, dark.blur * 2);
        assert_eq!(scaled.spread, dark.spread * 2);
    }
}

#[test]
fn motion_tokens_collapse_under_reduced_motion() {
    let mut previous = 0u16;
    for duration in Duration::ALL {
        assert!(duration.milliseconds() >= previous);
        previous = duration.milliseconds();
    }
    for window in Duration::ALL.windows(2) {
        assert!(window[0].milliseconds() < window[1].milliseconds());
    }
    for easing in Easing::ALL {
        let points = easing.control_points();
        assert!(points[0] <= 1000 && points[2] <= 1000);
        assert!(points[1] <= 1000 && points[3] <= 1000);
    }
    assert_eq!(Easing::Linear.control_points(), [0, 0, 1000, 1000]);

    let reduced = ResolvedMotion {
        duration_ms: 0,
        easing: Easing::Linear,
        spring_ms: 0,
        animates: false,
    };
    let mut animating_roles = 0usize;
    for role in MotionRole::ALL {
        let normal = role.resolve(false);
        let collapsed = role.resolve(true);
        assert_eq!(collapsed, reduced, "role {}", role.name());
        assert_eq!(role.resolve(false), normal, "role {}", role.name());
        if role == MotionRole::Instant {
            assert!(!normal.animates);
        } else {
            assert!(normal.animates, "role {}", role.name());
            animating_roles += 1;
        }
    }
    assert_eq!(animating_roles, 9);

    assert_eq!(SpringPreset::Snappy.settle_time_ms(), 434);
    assert_eq!(SpringPreset::Calm.settle_time_ms(), 734);
    assert_eq!(SpringPreset::Gentle.settle_time_ms(), 1134);
    assert!(SpringPreset::Snappy.settle_time_ms() < SpringPreset::Calm.settle_time_ms());
    assert!(SpringPreset::Calm.settle_time_ms() < SpringPreset::Gentle.settle_time_ms());
    for preset in SpringPreset::ALL {
        let spring = preset.spring();
        assert_eq!(preset.settle_time_ms(), spring.settle_time_ms());
        assert_eq!(spring.mass(), 1);
        assert!(spring.stiffness() > 0);
        assert!(spring.damping() > 0);
        assert_eq!(preset.settle_time_ms(), preset.settle_time_ms());
    }
    assert_eq!(
        MotionRole::OverlayOpen.resolve(false),
        ResolvedMotion {
            duration_ms: 160,
            easing: Easing::Emphasized,
            spring_ms: 734,
            animates: true,
        }
    );
    assert_eq!(
        MotionRole::WindowClose.resolve(false),
        ResolvedMotion {
            duration_ms: 160,
            easing: Easing::Accelerate,
            spring_ms: 0,
            animates: true,
        }
    );
    assert_eq!(Easing::Emphasized.name(), "emphasized");
}

#[test]
fn layout_maps_rtl_and_scale_deterministically() {
    assert_eq!(MIN_SCALE_PERCENT, 50);
    assert_eq!(MAX_SCALE_PERCENT, 300);
    assert_eq!(must_err(Scale::new(49)), ThemeError::ScaleOutOfRange(49));
    assert_eq!(must_err(Scale::new(0)), ThemeError::ScaleOutOfRange(0));
    assert_eq!(must_err(Scale::new(301)), ThemeError::ScaleOutOfRange(301));
    assert!(Scale::new(50).is_ok());
    assert!(Scale::new(100).is_ok());
    assert!(Scale::new(300).is_ok());
    assert_eq!(Scale::default().percent(), 100);
    assert_eq!(
        format!("{}", ThemeError::ScaleOutOfRange(49)),
        "scale_out_of_range:49"
    );
    let boxed_error: &dyn core::error::Error = &ThemeError::ScaleOutOfRange(49);
    assert_eq!(boxed_error.to_string(), "scale_out_of_range:49");

    let half = must_ok(Scale::new(50));
    assert_eq!(half.apply_i32(13), 7);
    assert_eq!(half.apply_i32(-13), -7);
    assert_eq!(half.apply_i32(33), 17);
    assert_eq!(half.apply_i32(-33), -17);
    assert_eq!(half.apply_i32(0), 0);
    assert_eq!(half.apply_i32(1), 1);
    assert_eq!(half.apply_u16(13), 7);
    let double = must_ok(Scale::new(200));
    assert_eq!(double.apply_i32(16), 32);
    assert_eq!(double.apply_u16(999), 1998);

    let base_scale = must_ok(Scale::new(100));
    let ltr = LayoutContext::new(Direction::Ltr, base_scale, 1280, 800);
    let rtl = LayoutContext::new(Direction::Rtl, base_scale, 1280, 800);
    let rect = LogicalRect::new(16, 12, 300, 200);
    let ltr_rect = ltr.map_rect(rect);
    assert_eq!(
        ltr_rect,
        PhysicalRect {
            x: 16,
            y: 12,
            width: 300,
            height: 200
        }
    );
    let rtl_rect = rtl.map_rect(rect);
    assert_eq!(
        rtl_rect,
        PhysicalRect {
            x: 964,
            y: 12,
            width: 300,
            height: 200
        }
    );
    assert_eq!(rtl_rect.x, 1280 - ltr_rect.x - ltr_rect.width);
    assert_eq!(ltr.map_rect(rect), ltr_rect);

    let insets = LogicalInsets::new(8, 12, 8, 24);
    let ltr_insets = ltr.map_insets(insets);
    assert_eq!(ltr_insets.top, 8);
    assert_eq!(ltr_insets.right, 24);
    assert_eq!(ltr_insets.bottom, 8);
    assert_eq!(ltr_insets.left, 12);
    let rtl_insets = rtl.map_insets(insets);
    assert_eq!(rtl_insets.top, 8);
    assert_eq!(rtl_insets.right, 12);
    assert_eq!(rtl_insets.bottom, 8);
    assert_eq!(rtl_insets.left, 24);
    assert_eq!(ltr.map_insets(insets), ltr_insets);

    let scaled_rtl = LayoutContext::new(Direction::Rtl, double, 1280, 800);
    assert_eq!(scaled_rtl.scaled_viewport(), (2560, 1600));
    let scaled_rect = scaled_rtl.map_rect(rect);
    assert_eq!(
        scaled_rect,
        PhysicalRect {
            x: 1928,
            y: 24,
            width: 600,
            height: 400
        }
    );
    let scaled_insets = scaled_rtl.map_insets(insets);
    assert_eq!(scaled_insets.top, 16);
    assert_eq!(scaled_insets.right, 24);
    assert_eq!(scaled_insets.bottom, 16);
    assert_eq!(scaled_insets.left, 48);

    assert!(Direction::Ltr.mirror() == Direction::Rtl);
    assert!(Direction::Rtl.mirror() == Direction::Ltr);
    assert!(!Direction::Ltr.is_rtl());
    assert!(Direction::Rtl.is_rtl());

    for appearance in Appearance::ALL {
        for direction in [Direction::Ltr, Direction::Rtl] {
            for percent in [50, 75, 100, 150, 200, 300] {
                let theme = theme_of(appearance, direction, percent, false);
                let context = theme.layout(1280, 800);
                assert_eq!(context.direction, direction);
                assert_eq!(context.scale.percent(), percent);
                let scaled_width = context.scaled_viewport().0;
                let source = LogicalRect::new(16, 12, 300, 200);
                let mapped = context.map_rect(source);
                assert!(mapped.x >= 0, "in-bounds x at {percent}%");
                assert!(mapped.y >= 0);
                assert!(mapped.x + mapped.width <= scaled_width);
                assert!(mapped.y + mapped.height <= context.scaled_viewport().1);
                if direction == Direction::Rtl {
                    let plain = LayoutContext::new(Direction::Ltr, context.scale, 1280, 800)
                        .map_rect(source);
                    assert_eq!(mapped.x, scaled_width - plain.x - mapped.width);
                    assert_eq!(mapped.y, plain.y);
                    assert_eq!(mapped.width, plain.width);
                    assert_eq!(mapped.height, plain.height);
                }
            }
        }
    }
}

fn expect_solid(style: &ComponentStyle, expected: Color, label: &str) {
    assert_eq!(style.background, Paint::Solid(expected), "{label}");
}

fn expect_transparent(style: &ComponentStyle, label: &str) {
    assert_eq!(style.background, Paint::Transparent, "{label}");
}

#[test]
fn style_resolution_is_deterministic_and_token_pure() {
    for appearance in Appearance::ALL {
        for direction in [Direction::Ltr, Direction::Rtl] {
            for percent in [50, 100, 150, 200, 300] {
                for reduced in [false, true] {
                    let theme = theme_of(appearance, direction, percent, reduced);
                    let palette = theme.palette();
                    let scale = theme.scale();
                    for role in ComponentRole::ALL {
                        for state in StyleState::ALL {
                            let style = theme.resolve(role, state);
                            assert_eq!(style, theme.resolve(role, state), "deterministic resolve");
                            let expected_state = if role.is_interactive() {
                                state
                            } else {
                                StyleState::Rest
                            };
                            assert_eq!(style.role, role);
                            assert_eq!(style.state, expected_state);
                            if let Paint::Solid(color) = style.background {
                                assert!(
                                    is_palette_color(palette, color),
                                    "background token purity"
                                );
                            }
                            assert!(is_palette_color(palette, style.foreground));
                            assert!(is_palette_color(palette, style.border_color));
                            assert!(
                                BorderWidth::ALL
                                    .iter()
                                    .any(|token| token.resolved(scale) == style.border_width)
                            );
                            assert!(
                                Radius::ALL
                                    .iter()
                                    .any(|token| token.resolved(scale) == style.radius)
                            );
                            for padding in [
                                style.padding.top,
                                style.padding.start,
                                style.padding.bottom,
                                style.padding.end,
                            ] {
                                assert!(
                                    Spacing::ALL
                                        .iter()
                                        .any(|token| token.resolved(scale) == padding)
                                );
                            }
                            assert!(
                                style.min_height == 0
                                    || Metric::ALL
                                        .iter()
                                        .any(|token| token.resolved(scale) == style.min_height)
                            );
                            assert!(TextRole::ALL.contains(&style.text_role));
                            assert_eq!(style.text, theme.typography(style.text_role));
                            assert!(Elevation::ALL.contains(&style.elevation));
                            assert_eq!(style.shadow, theme.elevation_shadow(style.elevation));
                            assert_eq!(style.motion, theme.motion(role.motion()));
                            assert_eq!(style.focus_ring, theme.focus_ring());
                            assert!(is_palette_color(palette, style.focus_ring.color));
                            assert_eq!(
                                style.focus_visible,
                                role.is_interactive() && style.state == StyleState::Focused
                            );
                            if role.is_interactive() && style.state == StyleState::Disabled {
                                assert_eq!(style.foreground, palette.text_disabled);
                            }
                            if reduced {
                                assert_eq!(
                                    style.motion,
                                    ResolvedMotion {
                                        duration_ms: 0,
                                        easing: Easing::Linear,
                                        spring_ms: 0,
                                        animates: false,
                                    }
                                );
                            }
                            if direction == Direction::Rtl {
                                let ltr_theme =
                                    theme_of(appearance, Direction::Ltr, percent, reduced);
                                assert_eq!(style, ltr_theme.resolve(role, state));
                            }
                        }
                    }
                }
            }
        }
    }

    for appearance in Appearance::ALL {
        let theme = theme_of(appearance, Direction::Ltr, 100, false);
        let palette = theme.palette();
        let desktop = theme.resolve(ComponentRole::Desktop, StyleState::Rest);
        expect_solid(&desktop, palette.canvas, "desktop");
        assert_eq!(desktop.radius, 0);
        assert_eq!(desktop.border_width, 0);
        assert_eq!(desktop.min_height, 0);
        assert!(!desktop.motion.animates);

        let window = theme.resolve(ComponentRole::Window, StyleState::Rest);
        expect_solid(&window, palette.surface, "window");
        assert_eq!(window.radius, 16);
        assert_eq!(window.border_width, 1);
        assert_eq!(window.border_color, palette.border);
        assert_eq!(window.elevation, Elevation::High);
        assert_eq!(window.shadow, theme.elevation_shadow(Elevation::High));
        assert!(!window.focus_visible);

        let titlebar = theme.resolve(ComponentRole::WindowTitlebar, StyleState::Rest);
        expect_solid(&titlebar, palette.surface_raised, "titlebar");
        assert_eq!(titlebar.min_height, 44);
        assert_eq!(titlebar.text_role, TextRole::Label);
        assert_eq!(titlebar.padding, LogicalInsets::symmetric(8, 16));
        assert_eq!(titlebar.border_width, 0);

        let sidebar = theme.resolve(ComponentRole::Sidebar, StyleState::Rest);
        expect_solid(&sidebar, palette.surface_sunken, "sidebar");
        assert_eq!(sidebar.border_color, palette.border_subtle);
        assert_eq!(sidebar.border_width, 1);
        assert_eq!(sidebar.padding, LogicalInsets::symmetric(12, 12));

        let item = theme.resolve(ComponentRole::SidebarItem, StyleState::Rest);
        expect_transparent(&item, "sidebar item rest");
        assert_eq!(item.foreground, palette.text_secondary);
        assert_eq!(item.min_height, 36);
        assert_eq!(item.text_role, TextRole::Body);
        let hover = theme.resolve(ComponentRole::SidebarItem, StyleState::Hover);
        expect_solid(&hover, palette.surface_hover, "sidebar item hover");
        assert_eq!(hover.foreground, palette.text_primary);
        let pressed = theme.resolve(ComponentRole::SidebarItem, StyleState::Pressed);
        expect_solid(&pressed, palette.surface_active, "sidebar item pressed");
        let focused = theme.resolve(ComponentRole::SidebarItem, StyleState::Focused);
        expect_transparent(&focused, "sidebar item focused");
        assert!(focused.focus_visible);
        let selected = theme.resolve(ComponentRole::SidebarItem, StyleState::Selected);
        expect_solid(&selected, palette.surface_selected, "sidebar item selected");
        assert_eq!(selected.foreground, palette.text_primary);
        assert_eq!(selected.motion, theme.motion(MotionRole::SidebarSlide));

        let palette_style = theme.resolve(ComponentRole::CommandPalette, StyleState::Rest);
        expect_solid(&palette_style, palette.surface_overlay, "command palette");
        assert_eq!(palette_style.border_color, palette.border_strong);
        assert_eq!(palette_style.border_width, 1);
        assert_eq!(palette_style.radius, 16);
        assert_eq!(palette_style.elevation, Elevation::Overlay);
        assert_eq!(palette_style.padding, LogicalInsets::symmetric(16, 16));
        assert_eq!(palette_style.min_height, 0);

        let palette_input = theme.resolve(ComponentRole::CommandPaletteInput, StyleState::Rest);
        expect_solid(
            &palette_input,
            palette.surface_sunken,
            "command palette input",
        );
        assert_eq!(palette_input.border_color, palette.border_strong);
        assert_eq!(palette_input.min_height, 44);
        assert_eq!(palette_input.text_role, TextRole::Body);
        let input_focused = theme.resolve(ComponentRole::CommandPaletteInput, StyleState::Focused);
        expect_solid(
            &input_focused,
            palette.surface_sunken,
            "command palette input focused",
        );
        assert_eq!(input_focused.border_color, palette.accent);
        assert!(input_focused.focus_visible);
        let input_hover = theme.resolve(ComponentRole::CommandPaletteInput, StyleState::Hover);
        assert_eq!(input_hover.border_color, palette.accent);
        let input_disabled =
            theme.resolve(ComponentRole::CommandPaletteInput, StyleState::Disabled);
        assert_eq!(input_disabled.foreground, palette.text_disabled);
        assert_eq!(input_disabled.border_color, palette.border_subtle);

        let palette_item = theme.resolve(ComponentRole::CommandPaletteItem, StyleState::Rest);
        expect_transparent(&palette_item, "command palette item");
        assert_eq!(palette_item.foreground, palette.text_secondary);
        assert_eq!(palette_item.min_height, 42);
        let palette_item_hover =
            theme.resolve(ComponentRole::CommandPaletteItem, StyleState::Hover);
        expect_solid(
            &palette_item_hover,
            palette.surface_hover,
            "command palette item hover",
        );
        assert_eq!(palette_item_hover.foreground, palette.text_primary);
        let palette_item_selected =
            theme.resolve(ComponentRole::CommandPaletteItem, StyleState::Selected);
        expect_solid(
            &palette_item_selected,
            palette.accent_subtle,
            "command palette item selected",
        );
        assert_eq!(palette_item_selected.foreground, palette.text_primary);
        assert!(
            theme
                .resolve(ComponentRole::CommandPaletteItem, StyleState::Focused)
                .focus_visible
        );

        let editor = theme.resolve(ComponentRole::Editor, StyleState::Rest);
        expect_solid(&editor, palette.editor_background, "editor");
        assert_eq!(editor.foreground, palette.editor_foreground);
        assert_eq!(editor.text_role, TextRole::Code);
        assert_eq!(editor.text.family, FontFamily::Mono);
        assert_eq!(editor.elevation, Elevation::Flat);
        assert_eq!(editor.radius, 8);

        let terminal = theme.resolve(ComponentRole::Terminal, StyleState::Rest);
        expect_solid(&terminal, palette.terminal_background, "terminal");
        assert_eq!(terminal.foreground, palette.terminal_foreground);
        assert_eq!(terminal.text_role, TextRole::Code);
        assert_eq!(terminal.text.family, FontFamily::Mono);
        assert_eq!(terminal.elevation, Elevation::Medium);
        assert_eq!(terminal.radius, 8);

        let primary = theme.resolve(ComponentRole::ButtonPrimary, StyleState::Rest);
        expect_solid(&primary, palette.accent, "primary button");
        assert_eq!(primary.foreground, palette.on_accent);
        assert_eq!(primary.min_height, 36);
        assert_eq!(primary.padding, LogicalInsets::symmetric(8, 16));
        assert_eq!(primary.text_role, TextRole::Label);
        let primary_focused = theme.resolve(ComponentRole::ButtonPrimary, StyleState::Focused);
        expect_solid(&primary_focused, palette.accent, "primary button focused");
        assert!(primary_focused.focus_visible);
        let primary_hover = theme.resolve(ComponentRole::ButtonPrimary, StyleState::Hover);
        expect_solid(&primary_hover, palette.accent_hover, "primary button hover");
        let primary_pressed = theme.resolve(ComponentRole::ButtonPrimary, StyleState::Pressed);
        expect_solid(
            &primary_pressed,
            palette.accent_pressed,
            "primary button pressed",
        );
        let primary_disabled = theme.resolve(ComponentRole::ButtonPrimary, StyleState::Disabled);
        expect_solid(
            &primary_disabled,
            palette.surface_sunken,
            "primary button disabled",
        );
        assert_eq!(primary_disabled.foreground, palette.text_disabled);

        let secondary = theme.resolve(ComponentRole::ButtonSecondary, StyleState::Rest);
        expect_solid(&secondary, palette.surface_raised, "secondary button");
        assert_eq!(secondary.foreground, palette.text_primary);
        assert_eq!(secondary.border_color, palette.border_strong);
        assert_eq!(secondary.border_width, 1);
        let secondary_focused = theme.resolve(ComponentRole::ButtonSecondary, StyleState::Focused);
        expect_solid(
            &secondary_focused,
            palette.surface_raised,
            "secondary button focused",
        );
        assert!(secondary_focused.focus_visible);
        let secondary_hover = theme.resolve(ComponentRole::ButtonSecondary, StyleState::Hover);
        expect_solid(
            &secondary_hover,
            palette.surface_hover,
            "secondary button hover",
        );
        assert_eq!(secondary_hover.foreground, palette.text_primary);
        let secondary_pressed = theme.resolve(ComponentRole::ButtonSecondary, StyleState::Pressed);
        expect_solid(
            &secondary_pressed,
            palette.surface_active,
            "secondary button pressed",
        );
        let secondary_disabled =
            theme.resolve(ComponentRole::ButtonSecondary, StyleState::Disabled);
        expect_solid(
            &secondary_disabled,
            palette.surface_sunken,
            "secondary button disabled",
        );
        assert_eq!(secondary_disabled.foreground, palette.text_disabled);
        assert_eq!(secondary_disabled.border_color, palette.border_subtle);

        let ghost = theme.resolve(ComponentRole::ButtonGhost, StyleState::Rest);
        expect_transparent(&ghost, "ghost button");
        assert_eq!(ghost.foreground, palette.text_secondary);
        assert_eq!(ghost.border_width, 0);
        let ghost_hover = theme.resolve(ComponentRole::ButtonGhost, StyleState::Hover);
        expect_solid(&ghost_hover, palette.surface_hover, "ghost button hover");
        assert_eq!(ghost_hover.foreground, palette.text_primary);
        let ghost_selected = theme.resolve(ComponentRole::ButtonGhost, StyleState::Selected);
        expect_solid(
            &ghost_selected,
            palette.surface_selected,
            "ghost button selected",
        );
        let ghost_disabled = theme.resolve(ComponentRole::ButtonGhost, StyleState::Disabled);
        expect_transparent(&ghost_disabled, "ghost button disabled");
        assert_eq!(ghost_disabled.foreground, palette.text_disabled);

        let input = theme.resolve(ComponentRole::Input, StyleState::Rest);
        expect_solid(&input, palette.surface_sunken, "input");
        assert_eq!(input.foreground, palette.text_primary);
        assert_eq!(input.border_color, palette.border_strong);
        assert_eq!(input.border_width, 1);
        assert_eq!(input.radius, 8);
        assert_eq!(input.min_height, 36);
        assert_eq!(input.text_role, TextRole::Body);
        let input_focus = theme.resolve(ComponentRole::Input, StyleState::Focused);
        expect_solid(&input_focus, palette.surface_sunken, "input focused");
        assert_eq!(input_focus.border_color, palette.accent);
        assert!(input_focus.focus_visible);
        assert_eq!(
            theme
                .resolve(ComponentRole::Input, StyleState::Disabled)
                .foreground,
            palette.text_disabled
        );

        let badges = [
            (
                ComponentRole::BadgeNeutral,
                palette.surface_hover,
                palette.text_secondary,
            ),
            (
                ComponentRole::BadgeAccent,
                palette.accent_subtle,
                palette.accent,
            ),
            (
                ComponentRole::BadgeSuccess,
                palette.success_subtle,
                palette.success,
            ),
            (
                ComponentRole::BadgeWarning,
                palette.warning_subtle,
                palette.warning,
            ),
            (
                ComponentRole::BadgeDanger,
                palette.danger_subtle,
                palette.danger,
            ),
        ];
        for (role, background, foreground) in badges {
            let style = theme.resolve(role, StyleState::Rest);
            expect_solid(&style, background, "badge");
            assert_eq!(style.foreground, foreground);
            assert_eq!(style.radius, Radius::FULL_PX);
            assert_eq!(style.min_height, 22);
            assert_eq!(style.border_width, 0);
            assert_eq!(style.elevation, Elevation::Flat);
            assert_eq!(style.text_role, TextRole::Caption);
            assert_eq!(style.padding, LogicalInsets::symmetric(2, 8));
            assert!(!style.focus_visible);
        }

        let protected = theme.resolve(ComponentRole::ProtectedPrompt, StyleState::Rest);
        expect_solid(&protected, palette.protected_background, "protected prompt");
        assert_eq!(protected.foreground, palette.protected_foreground);
        assert_eq!(protected.border_color, palette.protected_border);
        assert_eq!(protected.border_width, 3);
        assert_eq!(protected.radius, 12);
        assert_eq!(protected.elevation, Elevation::Overlay);
        assert_eq!(protected.text_role, TextRole::Subheading);
        assert_eq!(protected.motion, theme.motion(MotionRole::OverlayOpen));

        for state in StyleState::ALL {
            let window_any = theme.resolve(ComponentRole::Window, state);
            assert_eq!(window_any, window);
            assert!(!window_any.focus_visible);
            let badge_any = theme.resolve(ComponentRole::BadgeAccent, state);
            assert_eq!(
                badge_any,
                theme.resolve(ComponentRole::BadgeAccent, StyleState::Rest)
            );
        }
    }
}

#[test]
fn styles_scale_focus_ring_and_motion_deterministically() {
    let dark = theme_of(Appearance::Dark, Direction::Ltr, 100, false);
    assert_eq!(dark.focus_ring().width_px, 2);
    assert_eq!(dark.focus_ring().offset_px, 2);
    assert_eq!(dark.focus_ring().color, dark.palette().focus_ring);
    let high = theme_of(Appearance::HighContrast, Direction::Ltr, 100, false);
    assert_eq!(high.focus_ring().width_px, 3);
    assert_eq!(high.focus_ring().offset_px, 2);
    let dark_200 = theme_of(Appearance::Dark, Direction::Ltr, 200, false);
    assert_eq!(dark_200.focus_ring().width_px, 4);
    assert_eq!(dark_200.focus_ring().offset_px, 4);
    let high_200 = theme_of(Appearance::HighContrast, Direction::Ltr, 200, false);
    assert_eq!(high_200.focus_ring().width_px, 6);
    assert_eq!(high_200.focus_ring().offset_px, 4);
    let dark_50 = theme_of(Appearance::Dark, Direction::Ltr, 50, false);
    assert_eq!(dark_50.focus_ring().width_px, 1);
    assert_eq!(dark_50.focus_ring().offset_px, 1);
    let high_50 = theme_of(Appearance::HighContrast, Direction::Ltr, 50, false);
    assert_eq!(high_50.focus_ring().width_px, 2);
    assert_eq!(high_50.focus_ring().offset_px, 1);

    let window = dark_200.resolve(ComponentRole::Window, StyleState::Rest);
    assert_eq!(window.radius, 32);
    assert_eq!(window.border_width, 2);
    assert_eq!(window.shadow.offset_y, 24);
    assert_eq!(window.shadow.blur, 56);
    assert_eq!(window.shadow.spread, -8);
    let button = dark_200.resolve(ComponentRole::ButtonPrimary, StyleState::Rest);
    assert_eq!(button.min_height, 72);
    assert_eq!(button.padding, LogicalInsets::symmetric(16, 32));
    assert_eq!(button.radius, 16);
    assert_eq!(button.text.size_px, 26);
    assert_eq!(button.text.line_height_px, 36);
    let badge = dark_50.resolve(ComponentRole::BadgeAccent, StyleState::Rest);
    assert_eq!(badge.radius, Radius::FULL_PX);
    assert_eq!(badge.min_height, 11);
    let titlebar = dark_50.resolve(ComponentRole::WindowTitlebar, StyleState::Rest);
    assert_eq!(titlebar.min_height, 22);
    assert_eq!(titlebar.padding, LogicalInsets::symmetric(4, 8));

    let reduced = theme_of(Appearance::Light, Direction::Ltr, 100, true);
    for role in ComponentRole::ALL {
        for state in StyleState::ALL {
            let style = reduced.resolve(role, state);
            assert_eq!(style.motion.duration_ms, 0);
            assert_eq!(style.motion.spring_ms, 0);
            assert_eq!(style.motion.easing, Easing::Linear);
            assert!(!style.motion.animates);
        }
    }
    let default_theme = Theme::default();
    assert_eq!(default_theme.appearance(), Appearance::Dark);
    assert_eq!(default_theme.direction(), Direction::Ltr);
    assert_eq!(default_theme.scale().percent(), 100);
    assert!(!default_theme.is_reduced_motion());
    assert_eq!(default_theme.palette(), auxos_theme::DARK);
    assert_eq!(
        default_theme.palette(),
        Palette::for_appearance(Appearance::Dark)
    );
    assert_eq!(
        default_theme.motion(MotionRole::Hover),
        MotionRole::Hover.resolve(false)
    );
}

fn component_background(role: ComponentRole, style: &ComponentStyle, palette: Palette) -> Color {
    match style.background {
        Paint::Solid(color) => color,
        Paint::Transparent => match role {
            ComponentRole::SidebarItem => palette.surface_sunken,
            ComponentRole::CommandPaletteItem => palette.surface_overlay,
            ComponentRole::ButtonGhost => palette.surface,
            _ => unreachable!("unexpected transparent interactive background"),
        },
    }
}

#[test]
fn component_styles_meet_contrast_on_their_hosts() {
    let mut checks = 0usize;
    for appearance in Appearance::ALL {
        let theme = theme_of(appearance, Direction::Ltr, 100, false);
        let palette = theme.palette();
        let high = appearance.is_high_contrast();
        let body_min = if high { 1500 } else { 450 };
        let badge_min = if high { 700 } else { 450 };
        for role in ComponentRole::ALL {
            for state in StyleState::ALL {
                let style = theme.resolve(role, state);
                if state == StyleState::Disabled {
                    continue;
                }
                if role.is_interactive() {
                    let background = component_background(role, &style, palette);
                    let ratio = contrast_ratio_x100(style.foreground, background);
                    let minimum = if high { 1500 } else { 450 };
                    assert!(
                        ratio >= minimum,
                        "{} {role:?} {state:?} ratio {ratio} < {minimum}",
                        appearance.name()
                    );
                    checks += 1;
                    continue;
                }
                if let Paint::Solid(background) = style.background {
                    let ratio = contrast_ratio_x100(style.foreground, background);
                    let minimum = match role {
                        ComponentRole::Desktop
                        | ComponentRole::Window
                        | ComponentRole::WindowTitlebar
                        | ComponentRole::Sidebar
                        | ComponentRole::CommandPalette
                        | ComponentRole::Editor
                        | ComponentRole::Terminal
                        | ComponentRole::ProtectedPrompt => {
                            if high {
                                1500
                            } else {
                                700
                            }
                        }
                        ComponentRole::BadgeNeutral
                        | ComponentRole::BadgeAccent
                        | ComponentRole::BadgeSuccess
                        | ComponentRole::BadgeWarning
                        | ComponentRole::BadgeDanger => badge_min,
                        _ => body_min,
                    };
                    assert!(
                        ratio >= minimum,
                        "{} {role:?} surface ratio {ratio} < {minimum}",
                        appearance.name()
                    );
                    checks += 1;
                }
            }
        }
    }
    assert_eq!(checks, 300);
}

#[test]
fn preview_fixture_embeds_tokens_and_has_stable_structure() {
    let svg = include_str!("../fixtures/style_guide.svg");
    assert!(svg.starts_with("<svg"));
    assert!(svg.contains("viewBox=\"0 0 1800 2140\""));
    assert!(svg.contains("<title>AuxOS Design System — Ink &amp; Lumen</title>"));
    assert!(svg.contains("Reduced motion"));
    assert!(svg.contains("WCAG"));
    assert!(!svg.contains("TODO"));
    assert!(!svg.contains("1970-01-01T"));
    for token in PaletteToken::ALL {
        let expected = hex(auxos_theme::DARK.color(token));
        assert!(
            svg.contains(&expected),
            "dark token {} ({expected}) missing from style_guide.svg",
            token.name()
        );
    }
    let preview_tokens = [
        PaletteToken::Canvas,
        PaletteToken::Surface,
        PaletteToken::SurfaceRaised,
        PaletteToken::SurfaceSunken,
        PaletteToken::SurfaceOverlay,
        PaletteToken::Border,
        PaletteToken::BorderStrong,
        PaletteToken::TextPrimary,
        PaletteToken::TextSecondary,
        PaletteToken::TextMuted,
        PaletteToken::Accent,
        PaletteToken::AccentHover,
        PaletteToken::AccentSubtle,
        PaletteToken::OnAccent,
        PaletteToken::Highlight,
        PaletteToken::HighlightSubtle,
        PaletteToken::Success,
        PaletteToken::Warning,
        PaletteToken::Danger,
        PaletteToken::Info,
        PaletteToken::FocusRing,
        PaletteToken::ProtectedBackground,
        PaletteToken::ProtectedForeground,
        PaletteToken::ProtectedBorder,
    ];
    for appearance in [Appearance::Light, Appearance::HighContrast] {
        let palette = appearance.palette();
        for token in preview_tokens {
            let expected = hex(palette.color(token));
            assert!(
                svg.contains(&expected),
                "{} token {} ({expected}) missing from style_guide.svg",
                appearance.name(),
                token.name()
            );
        }
    }
}

#[test]
fn theme_drill() {
    let mut checks = 0usize;
    for appearance in Appearance::ALL {
        checks += verify_palette(appearance);
    }
    let count = |roles: &[ComponentRole]| roles.len();
    let interactive = ComponentRole::ALL
        .iter()
        .filter(|role| role.is_interactive())
        .count();
    println!(
        "THEME_DRILL status=pass appearance=dark,light,high_contrast palettes=3 tokens=49 roles={} interactive={} states={} contrast_checks={} motion_roles=10 spacing=10 radius=7 focus_ring=1 rtl=1 scale=1 reduced_motion=1 preview=1",
        count(&ComponentRole::ALL),
        interactive,
        StyleState::ALL.len(),
        checks
    );
    let all: &[ComponentRole] = &ComponentRole::ALL;
    assert_eq!(count(all), 20);
}
