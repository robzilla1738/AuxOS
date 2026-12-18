//! Flat visual tokens for the AuxOS VM desktop preview.
//!
//! Every color is an sRGB `[r, g, b, a]` value in `0.0..=1.0`, ready to pass
//! directly to Rune's CPU painter. Rune stores `Instance::fill` as premultiplied
//! sRGB, so the few translucent tokens below store `rgb * alpha` with `a` in the
//! last lane. The design is flat: solid fills and simple tinted panels only, with
//! no gradients, glows, shadows, blur, or neon.
//!
//! Layout constants live in `vm_desktop.rs`: the 640x400 view reserves the
//! bottom 28 px (`y=372..400`) as the system-owned protected approval band.
//! Only `protected_bg`, `protected_border`, and `protected_ink` style that band,
//! and untrusted content never overlaps it.

/// Semantic color tokens for the VM desktop preview across three appearances.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Theme {
    pub(crate) canvas: [f32; 4],
    pub(crate) sky_haze: [f32; 4],
    pub(crate) sky_cloud: [f32; 4],
    pub(crate) surface: [f32; 4],
    pub(crate) surface_muted: [f32; 4],
    pub(crate) sidebar: [f32; 4],
    pub(crate) menu_bar: [f32; 4],
    pub(crate) window_bar: [f32; 4],
    pub(crate) dock_bg: [f32; 4],
    pub(crate) border: [f32; 4],
    pub(crate) border_strong: [f32; 4],
    pub(crate) ink: [f32; 4],
    pub(crate) ink_muted: [f32; 4],
    pub(crate) ink_subtle: [f32; 4],
    pub(crate) accent: [f32; 4],
    pub(crate) accent_on: [f32; 4],
    pub(crate) accent_soft: [f32; 4],
    pub(crate) protected_bg: [f32; 4],
    pub(crate) protected_border: [f32; 4],
    pub(crate) protected_ink: [f32; 4],
    pub(crate) success_bg: [f32; 4],
    pub(crate) success_ink: [f32; 4],
    pub(crate) danger_bg: [f32; 4],
    pub(crate) danger_ink: [f32; 4],
    pub(crate) focus_ring: [f32; 4],
    /// Pastel widget tints for the Home grid: Notes, Terminal, Draft, Grant.
    pub(crate) card_tints: [[f32; 4]; 4],
}

impl Theme {
    /// Default light appearance: soft daylight sky, frosted white chrome,
    /// white cards, deep navy ink, and one calm blue accent.
    pub(crate) const fn light() -> Self {
        Self {
            canvas: rgba(0xCDE1F5),
            sky_haze: rgba(0xDFECF9),
            sky_cloud: [0.62, 0.62, 0.62, 0.62],
            surface: rgba(0xFFFFFF),
            surface_muted: rgba(0xEDF3FA),
            sidebar: rgba(0xDCE9F8),
            menu_bar: [0.86, 0.86, 0.86, 0.86],
            window_bar: rgba(0xF6FAFD),
            dock_bg: [0.80, 0.80, 0.80, 0.80],
            border: rgba(0xC2D3E6),
            border_strong: rgba(0x7C94AF),
            ink: rgba(0x122033),
            ink_muted: rgba(0x455A73),
            ink_subtle: rgba(0x5B718B),
            accent: rgba(0x1F6FEB),
            accent_on: rgba(0xFFFFFF),
            accent_soft: rgba(0xE3EEFC),
            protected_bg: rgba(0xF5EAD4),
            protected_border: rgba(0xA67C3D),
            protected_ink: rgba(0x553D17),
            success_bg: rgba(0xE2F3E8),
            success_ink: rgba(0x1C6B46),
            danger_bg: rgba(0xFBE6E9),
            danger_ink: rgba(0xA12736),
            focus_ring: rgba(0x1F6FEB),
            card_tints: [
                rgba(0xFFF7E5),
                rgba(0xE9F2FC),
                rgba(0xEAF5EE),
                rgba(0xFCEFF1),
            ],
        }
    }

    /// Dark appearance: midnight blue-graphite surfaces, soft cool ink, and a
    /// gentle sky-blue accent without neon highlights.
    pub(crate) const fn dark() -> Self {
        Self {
            canvas: rgba(0x0F141C),
            sky_haze: rgba(0x17202E),
            sky_cloud: [0.018, 0.022, 0.029, 0.03],
            surface: rgba(0x1A202B),
            surface_muted: rgba(0x222A37),
            sidebar: rgba(0x151B25),
            menu_bar: [0.059, 0.076, 0.107, 0.88],
            window_bar: rgba(0x202732),
            dock_bg: [0.077, 0.097, 0.129, 0.82],
            border: rgba(0x323D4E),
            border_strong: rgba(0x6A7C93),
            ink: rgba(0xEAF0F8),
            ink_muted: rgba(0xA8B6C9),
            ink_subtle: rgba(0x8B9CB1),
            accent: rgba(0x7CB7FF),
            accent_on: rgba(0x0A1A2E),
            accent_soft: rgba(0x1B2E47),
            protected_bg: rgba(0x2E271B),
            protected_border: rgba(0x967640),
            protected_ink: rgba(0xEAD9B7),
            success_bg: rgba(0x1A2D26),
            success_ink: rgba(0x9ED4B0),
            danger_bg: rgba(0x332023),
            danger_ink: rgba(0xE7ADA8),
            focus_ring: rgba(0x8FC1FF),
            card_tints: [
                rgba(0x2A2519),
                rgba(0x1A2635),
                rgba(0x1A2B24),
                rgba(0x2E2024),
            ],
        }
    }

    /// High-contrast fallback: black surfaces, white structural borders and ink,
    /// warm yellow accent, and cyan focus rings. Still flat with zero glow.
    pub(crate) const fn high_contrast() -> Self {
        Self {
            canvas: rgba(0x000000),
            sky_haze: rgba(0x000000),
            sky_cloud: [0.0, 0.0, 0.0, 0.0],
            surface: rgba(0x000000),
            surface_muted: rgba(0x111111),
            sidebar: rgba(0x0A0A0A),
            menu_bar: rgba(0x000000),
            window_bar: rgba(0x0A0A0A),
            dock_bg: rgba(0x0A0A0A),
            border: rgba(0xFFFFFF),
            border_strong: rgba(0xFFFFFF),
            ink: rgba(0xFFFFFF),
            ink_muted: rgba(0xE8E8E8),
            ink_subtle: rgba(0xD0D0D0),
            accent: rgba(0xFFE066),
            accent_on: rgba(0x000000),
            accent_soft: rgba(0x1A1A1A),
            protected_bg: rgba(0x141005),
            protected_border: rgba(0xFFD84D),
            protected_ink: rgba(0xFFE9A8),
            success_bg: rgba(0x06210F),
            success_ink: rgba(0x8CF0B0),
            danger_bg: rgba(0x2A0A0A),
            danger_ink: rgba(0xFFA8A8),
            focus_ring: rgba(0x66D9FF),
            card_tints: [
                rgba(0x111111),
                rgba(0x111111),
                rgba(0x111111),
                rgba(0x111111),
            ],
        }
    }
}

/// Convert a 24-bit `0xRRGGBB` sRGB literal into an opaque normalized RGBA fill.
const fn rgba(hex: u32) -> [f32; 4] {
    [
        ((hex >> 16) & 0xFF) as f32 / 255.0,
        ((hex >> 8) & 0xFF) as f32 / 255.0,
        (hex & 0xFF) as f32 / 255.0,
        1.0,
    ]
}
