//! Typographic hierarchy tokens and scaling.

use crate::layout::Scale;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FontFamily {
    Display,
    Sans,
    Mono,
}

impl FontFamily {
    pub const ALL: [FontFamily; 3] = [Self::Display, Self::Sans, Self::Mono];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Display => "display",
            Self::Sans => "sans",
            Self::Mono => "mono",
        }
    }

    pub const fn stack(self) -> &'static str {
        match self {
            Self::Display => {
                "Inter Display, Inter, SF Pro Display, Segoe UI Variable Display, system-ui, sans-serif"
            }
            Self::Sans => "Inter, SF Pro Text, Segoe UI Variable Text, system-ui, sans-serif",
            Self::Mono => "JetBrains Mono, SF Mono, Cascadia Code, ui-monospace, monospace",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextRole {
    Display,
    Title,
    Heading,
    Subheading,
    Body,
    BodyStrong,
    Label,
    Caption,
    Overline,
    Code,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeToken {
    pub size_px: u16,
    pub line_height_px: u16,
    pub weight: u16,
    pub tracking_milli_em: i16,
    pub family: FontFamily,
}

impl TextRole {
    pub const ALL: [TextRole; 10] = [
        Self::Display,
        Self::Title,
        Self::Heading,
        Self::Subheading,
        Self::Body,
        Self::BodyStrong,
        Self::Label,
        Self::Caption,
        Self::Overline,
        Self::Code,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Display => "display",
            Self::Title => "title",
            Self::Heading => "heading",
            Self::Subheading => "subheading",
            Self::Body => "body",
            Self::BodyStrong => "body_strong",
            Self::Label => "label",
            Self::Caption => "caption",
            Self::Overline => "overline",
            Self::Code => "code",
        }
    }

    pub const fn token(self) -> TypeToken {
        match self {
            Self::Display => TypeToken {
                size_px: 32,
                line_height_px: 40,
                weight: 700,
                tracking_milli_em: -24,
                family: FontFamily::Display,
            },
            Self::Title => TypeToken {
                size_px: 24,
                line_height_px: 32,
                weight: 600,
                tracking_milli_em: -16,
                family: FontFamily::Display,
            },
            Self::Heading => TypeToken {
                size_px: 20,
                line_height_px: 28,
                weight: 600,
                tracking_milli_em: -10,
                family: FontFamily::Sans,
            },
            Self::Subheading => TypeToken {
                size_px: 16,
                line_height_px: 24,
                weight: 600,
                tracking_milli_em: -4,
                family: FontFamily::Sans,
            },
            Self::Body => TypeToken {
                size_px: 14,
                line_height_px: 22,
                weight: 400,
                tracking_milli_em: 0,
                family: FontFamily::Sans,
            },
            Self::BodyStrong => TypeToken {
                size_px: 14,
                line_height_px: 22,
                weight: 600,
                tracking_milli_em: 0,
                family: FontFamily::Sans,
            },
            Self::Label => TypeToken {
                size_px: 13,
                line_height_px: 18,
                weight: 600,
                tracking_milli_em: 2,
                family: FontFamily::Sans,
            },
            Self::Caption => TypeToken {
                size_px: 12,
                line_height_px: 16,
                weight: 500,
                tracking_milli_em: 4,
                family: FontFamily::Sans,
            },
            Self::Overline => TypeToken {
                size_px: 11,
                line_height_px: 14,
                weight: 700,
                tracking_milli_em: 80,
                family: FontFamily::Sans,
            },
            Self::Code => TypeToken {
                size_px: 13,
                line_height_px: 20,
                weight: 400,
                tracking_milli_em: 0,
                family: FontFamily::Mono,
            },
        }
    }

    pub fn resolved(self, scale: Scale) -> TypeToken {
        let token = self.token();
        TypeToken {
            size_px: scale.apply_u16(token.size_px),
            line_height_px: scale.apply_u16(token.line_height_px),
            weight: token.weight,
            tracking_milli_em: token.tracking_milli_em,
            family: token.family,
        }
    }
}
