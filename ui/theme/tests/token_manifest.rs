//! Regression lock between Rust tokens and `fixtures/tokens.json`.

use auxos_theme::{
    Appearance, BorderWidth, Color, Duration, Easing, Elevation, FontFamily, Metric, MotionRole,
    PaletteToken, Radius, Scale, Spacing, SpringPreset, TextRole,
};

#[derive(Debug, Clone, PartialEq)]
enum Json {
    Null,
    Number(i64),
    String(String),
    Array(Vec<Json>),
    Object(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Self::Object(entries) => entries
                .iter()
                .find(|(entry_key, _)| entry_key == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    fn at(&self, path: &[&str]) -> Option<&Json> {
        let mut current = self;
        for key in path {
            current = current.get(key)?;
        }
        Some(current)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Number(value) => Some(*value),
            _ => None,
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        match self {
            Self::Array(values) => Some(values),
            _ => None,
        }
    }

    fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Self::Object(entries) => Some(entries),
            _ => None,
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Parser<'a> {
    fn parse(input: &'a str) -> Result<Json, String> {
        let mut parser = Self {
            bytes: input.as_bytes(),
            position: 0,
        };
        parser.skip_whitespace();
        let value = parser.parse_value()?;
        parser.skip_whitespace();
        if parser.position != parser.bytes.len() {
            return Err(format!("trailing data at byte {}", parser.position));
        }
        Ok(value)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.position).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.position += 1;
        Some(byte)
    }

    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\n' | b'\r' | b'\t')) {
            self.position += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_whitespace();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(Json::String),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(b'n') => {
                self.expect_literal("null")?;
                Ok(Json::Null)
            }
            Some(other) => Err(format!("unexpected byte {other} at {}", self.position)),
            None => Err("unexpected end of input".to_string()),
        }
    }

    fn expect_literal(&mut self, literal: &str) -> Result<(), String> {
        for expected in literal.bytes() {
            if self.bump() != Some(expected) {
                return Err(format!("expected {literal} at byte {}", self.position));
            }
        }
        Ok(())
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.position;
        if self.peek() == Some(b'-') {
            self.position += 1;
        }
        let digits_start = self.position;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.position += 1;
        }
        if self.position == digits_start {
            return Err(format!("invalid number at byte {}", self.position));
        }
        let slice = self
            .bytes
            .get(start..self.position)
            .ok_or_else(|| "number slice out of bounds".to_string())?;
        let text = core::str::from_utf8(slice).map_err(|_| "non-utf8 number".to_string())?;
        text.parse::<i64>()
            .map(Json::Number)
            .map_err(|_| format!("invalid number {text}"))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected string at byte {}", self.position));
        }
        let mut value = String::new();
        loop {
            let byte = self
                .bump()
                .ok_or_else(|| "unterminated string".to_string())?;
            match byte {
                b'"' => return Ok(value),
                b'\\' => return Err("manifest escapes are not supported".to_string()),
                b'\n' | b'\r' => return Err("newline inside string".to_string()),
                other => value.push(char::from(other)),
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        if self.bump() != Some(b'[') {
            return Err(format!("expected array at byte {}", self.position));
        }
        let mut values = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            self.position += 1;
            return Ok(Json::Array(values));
        }
        loop {
            values.push(self.parse_value()?);
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => self.skip_whitespace(),
                Some(b']') => return Ok(Json::Array(values)),
                _ => return Err(format!("expected comma or ] at byte {}", self.position)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        if self.bump() != Some(b'{') {
            return Err(format!("expected object at byte {}", self.position));
        }
        let mut entries = Vec::new();
        self.skip_whitespace();
        if self.peek() == Some(b'}') {
            self.position += 1;
            return Ok(Json::Object(entries));
        }
        loop {
            self.skip_whitespace();
            let key = self.parse_string()?;
            self.skip_whitespace();
            if self.bump() != Some(b':') {
                return Err(format!("expected colon at byte {}", self.position));
            }
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_whitespace();
            match self.bump() {
                Some(b',') => self.skip_whitespace(),
                Some(b'}') => return Ok(Json::Object(entries)),
                _ => return Err(format!("expected comma or }} at byte {}", self.position)),
            }
        }
    }
}

fn must<T>(value: Option<T>) -> T {
    match value {
        Some(inner) => inner,
        None => unreachable!("fixture is missing an expected value"),
    }
}

fn must_ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
    match result {
        Ok(inner) => inner,
        Err(_) => unreachable!("fixture parse failed"),
    }
}

fn parse_hex_color(text: &str) -> Result<Color, String> {
    let digits = text
        .strip_prefix('#')
        .ok_or_else(|| format!("missing # in {text}"))?;
    let (red, green, blue, alpha) = match digits.len() {
        6 => (
            digits.get(0..2),
            digits.get(2..4),
            digits.get(4..6),
            Some("FF"),
        ),
        8 => (
            digits.get(0..2),
            digits.get(2..4),
            digits.get(4..6),
            digits.get(6..8),
        ),
        _ => return Err(format!("bad hex length in {text}")),
    };
    let channel = |part: Option<&str>| -> Result<u8, String> {
        let value = part.ok_or_else(|| format!("missing hex channel in {text}"))?;
        u8::from_str_radix(value, 16).map_err(|_| format!("bad hex digit in {text}"))
    };
    Ok(Color::rgba(
        channel(red)?,
        channel(green)?,
        channel(blue)?,
        channel(alpha)?,
    ))
}

fn check_palette(manifest: &Json, appearance: Appearance) {
    let palette = appearance.palette();
    let section = must(manifest.at(&["palettes", appearance.name()]));
    assert_eq!(
        must(section.as_object()).len(),
        PaletteToken::ALL.len(),
        "palette {} entry count",
        appearance.name()
    );
    for token in PaletteToken::ALL {
        let expected = palette.color(token);
        let text = must(section.get(token.name()).and_then(Json::as_str));
        let parsed = must_ok(parse_hex_color(text));
        assert_eq!(
            parsed,
            expected,
            "palette {} token {}",
            appearance.name(),
            token.name()
        );
    }
}

fn number_at(manifest: &Json, path: &[&str]) -> i64 {
    must(must(manifest.at(path)).as_i64())
}

#[test]
fn token_manifest_matches_rust_constants() {
    let manifest = must_ok(Parser::parse(include_str!("../fixtures/tokens.json")));
    assert_eq!(number_at(&manifest, &["schema"]), 1);
    assert_eq!(
        must(manifest.get("name").and_then(Json::as_str)),
        "Ink & Lumen"
    );
    for appearance in Appearance::ALL {
        check_palette(&manifest, appearance);
    }

    let typography = must(manifest.get("typography"));
    let families = must(typography.get("families"));
    assert_eq!(
        must(families.as_object()).len(),
        FontFamily::ALL.len(),
        "font family count"
    );
    for family in FontFamily::ALL {
        assert_eq!(
            must(families.get(family.name()).and_then(Json::as_str)),
            family.stack(),
            "family {}",
            family.name()
        );
    }
    let roles = must(typography.get("roles"));
    assert_eq!(
        must(roles.as_object()).len(),
        TextRole::ALL.len(),
        "text role count"
    );
    for role in TextRole::ALL {
        let entry = must(roles.get(role.name()));
        let token = role.token();
        assert_eq!(
            must(entry.get("size").and_then(Json::as_i64)),
            i64::from(token.size_px),
            "role {} size",
            role.name()
        );
        assert_eq!(
            must(entry.get("line_height").and_then(Json::as_i64)),
            i64::from(token.line_height_px),
            "role {} line height",
            role.name()
        );
        assert_eq!(
            must(entry.get("weight").and_then(Json::as_i64)),
            i64::from(token.weight),
            "role {} weight",
            role.name()
        );
        assert_eq!(
            must(entry.get("tracking").and_then(Json::as_i64)),
            i64::from(token.tracking_milli_em),
            "role {} tracking",
            role.name()
        );
        assert_eq!(
            must(entry.get("family").and_then(Json::as_str)),
            token.family.name(),
            "role {} family",
            role.name()
        );
    }

    let spacing = must(manifest.get("spacing"));
    assert_eq!(must(spacing.as_object()).len(), Spacing::ALL.len());
    for token in Spacing::ALL {
        assert_eq!(
            must(spacing.get(token.name()).and_then(Json::as_i64)),
            i64::from(token.px()),
            "spacing {}",
            token.name()
        );
    }

    let radius = must(manifest.get("radius"));
    assert_eq!(must(radius.as_object()).len(), Radius::ALL.len());
    for token in Radius::ALL {
        assert_eq!(
            must(radius.get(token.name()).and_then(Json::as_i64)),
            i64::from(token.px()),
            "radius {}",
            token.name()
        );
    }

    let border_width = must(manifest.get("border_width"));
    assert_eq!(must(border_width.as_object()).len(), BorderWidth::ALL.len());
    for token in BorderWidth::ALL {
        assert_eq!(
            must(border_width.get(token.name()).and_then(Json::as_i64)),
            i64::from(token.px()),
            "border width {}",
            token.name()
        );
    }

    let metrics = must(manifest.get("metrics"));
    assert_eq!(must(metrics.as_object()).len(), Metric::ALL.len());
    for token in Metric::ALL {
        assert_eq!(
            must(metrics.get(token.name()).and_then(Json::as_i64)),
            i64::from(token.px()),
            "metric {}",
            token.name()
        );
    }

    let scale = must_ok(Scale::new(100));
    let elevation = must(manifest.get("elevation"));
    let geometry = must(elevation.get("geometry"));
    let alpha = must(elevation.get("alpha"));
    assert_eq!(must(geometry.as_object()).len(), Elevation::ALL.len());
    assert_eq!(must(alpha.as_object()).len(), Appearance::ALL.len());
    for appearance in Appearance::ALL {
        let alpha_table = must(alpha.get(appearance.name()));
        assert_eq!(
            must(alpha_table.as_object()).len(),
            Elevation::ALL.len(),
            "elevation alpha {}",
            appearance.name()
        );
        for level in Elevation::ALL {
            let geometry_entry = must(geometry.get(level.name()));
            let shadow = level.resolved_shadow(appearance, scale);
            if appearance.is_high_contrast() {
                assert_eq!(
                    (
                        shadow.offset_x,
                        shadow.offset_y,
                        shadow.blur,
                        shadow.spread,
                        shadow.color.a
                    ),
                    (0, 0, 0, 0, 0),
                    "high contrast elevation {} is flat",
                    level.name()
                );
            } else {
                assert_eq!(
                    must(geometry_entry.get("y").and_then(Json::as_i64)),
                    i64::from(shadow.offset_y),
                    "elevation {} y",
                    level.name()
                );
                assert_eq!(
                    must(geometry_entry.get("blur").and_then(Json::as_i64)),
                    i64::from(shadow.blur),
                    "elevation {} blur",
                    level.name()
                );
                assert_eq!(
                    must(geometry_entry.get("spread").and_then(Json::as_i64)),
                    i64::from(shadow.spread),
                    "elevation {} spread",
                    level.name()
                );
                assert_eq!(shadow.offset_x, 0);
                assert_eq!(shadow.color.r, 0);
                assert_eq!(shadow.color.g, 0);
                assert_eq!(shadow.color.b, 0);
            }
            assert_eq!(
                must(alpha_table.get(level.name()).and_then(Json::as_i64)),
                i64::from(shadow.color.a),
                "elevation {} alpha for {}",
                level.name(),
                appearance.name()
            );
        }
    }

    let motion = must(manifest.get("motion"));
    let durations = must(motion.get("durations"));
    assert_eq!(must(durations.as_object()).len(), Duration::ALL.len());
    for token in Duration::ALL {
        assert_eq!(
            must(durations.get(token.name()).and_then(Json::as_i64)),
            i64::from(token.milliseconds()),
            "duration {}",
            token.name()
        );
    }
    let easings = must(motion.get("easings"));
    assert_eq!(must(easings.as_object()).len(), Easing::ALL.len());
    for easing in Easing::ALL {
        let values = must(must(easings.get(easing.name())).as_array());
        let points = easing.control_points();
        let expected: Vec<i64> = points.iter().map(|value| i64::from(*value)).collect();
        let actual: Vec<i64> = values.iter().map(|value| must(value.as_i64())).collect();
        assert_eq!(actual, expected, "easing {}", easing.name());
    }
    let springs = must(motion.get("springs"));
    assert_eq!(must(springs.as_object()).len(), SpringPreset::ALL.len());
    for preset in SpringPreset::ALL {
        let entry = must(springs.get(preset.name()));
        let spring = preset.spring();
        assert_eq!(
            must(entry.get("stiffness").and_then(Json::as_i64)),
            i64::from(spring.stiffness()),
            "spring {} stiffness",
            preset.name()
        );
        assert_eq!(
            must(entry.get("damping").and_then(Json::as_i64)),
            i64::from(spring.damping()),
            "spring {} damping",
            preset.name()
        );
        assert_eq!(
            must(entry.get("mass").and_then(Json::as_i64)),
            i64::from(spring.mass()),
            "spring {} mass",
            preset.name()
        );
        assert_eq!(
            must(entry.get("settle_ms").and_then(Json::as_i64)),
            i64::from(preset.settle_time_ms()),
            "spring {} settle_ms",
            preset.name()
        );
    }
    let motion_roles = must(motion.get("roles"));
    assert_eq!(must(motion_roles.as_object()).len(), MotionRole::ALL.len());
    for role in MotionRole::ALL {
        let entry = must(motion_roles.get(role.name()));
        let token = role.token();
        assert_eq!(
            must(entry.get("duration").and_then(Json::as_str)),
            token.duration.name(),
            "motion role {} duration",
            role.name()
        );
        assert_eq!(
            must(entry.get("easing").and_then(Json::as_str)),
            token.easing.name(),
            "motion role {} easing",
            role.name()
        );
        let spring_entry = must(entry.get("spring"));
        match token.spring {
            Some(preset) => assert_eq!(
                spring_entry.as_str(),
                Some(preset.name()),
                "motion role {} spring",
                role.name()
            ),
            None => assert!(spring_entry.is_null(), "motion role {} spring", role.name()),
        }
    }
}
