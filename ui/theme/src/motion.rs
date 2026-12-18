//! Motion durations, easing curves, spring presets, and reduced-motion resolution.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Duration {
    Instant,
    Fast,
    Normal,
    Slow,
    Deliberate,
}

impl Duration {
    pub const ALL: [Duration; 5] = [
        Self::Instant,
        Self::Fast,
        Self::Normal,
        Self::Slow,
        Self::Deliberate,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Instant => "instant",
            Self::Fast => "fast",
            Self::Normal => "normal",
            Self::Slow => "slow",
            Self::Deliberate => "deliberate",
        }
    }

    pub const fn milliseconds(self) -> u16 {
        match self {
            Self::Instant => 0,
            Self::Fast => 90,
            Self::Normal => 160,
            Self::Slow => 240,
            Self::Deliberate => 320,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Easing {
    Linear,
    Standard,
    Emphasized,
    Decelerate,
    Accelerate,
}

impl Easing {
    pub const ALL: [Easing; 5] = [
        Self::Linear,
        Self::Standard,
        Self::Emphasized,
        Self::Decelerate,
        Self::Accelerate,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Linear => "linear",
            Self::Standard => "standard",
            Self::Emphasized => "emphasized",
            Self::Decelerate => "decelerate",
            Self::Accelerate => "accelerate",
        }
    }

    /// Cubic-bezier control points `[x1, y1, x2, y2]` in thousandths.
    pub const fn control_points(self) -> [u16; 4] {
        match self {
            Self::Linear => [0, 0, 1000, 1000],
            Self::Standard => [400, 0, 200, 1000],
            Self::Emphasized => [200, 0, 0, 1000],
            Self::Decelerate => [0, 0, 200, 1000],
            Self::Accelerate => [400, 0, 1000, 1000],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpringPreset {
    Snappy,
    Calm,
    Gentle,
}

impl SpringPreset {
    pub const ALL: [SpringPreset; 3] = [Self::Snappy, Self::Calm, Self::Gentle];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Snappy => "snappy",
            Self::Calm => "calm",
            Self::Gentle => "gentle",
        }
    }

    pub const fn spring(self) -> Spring {
        match self {
            Self::Snappy => Spring {
                stiffness: 300,
                damping: 30,
                mass: 1,
            },
            Self::Calm => Spring {
                stiffness: 180,
                damping: 26,
                mass: 1,
            },
            Self::Gentle => Spring {
                stiffness: 120,
                damping: 24,
                mass: 1,
            },
        }
    }

    pub fn settle_time_ms(self) -> u16 {
        self.spring().settle_time_ms()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Spring {
    stiffness: u16,
    damping: u16,
    mass: u16,
}

impl Spring {
    pub const fn stiffness(self) -> u16 {
        self.stiffness
    }

    pub const fn damping(self) -> u16 {
        self.damping
    }

    pub const fn mass(self) -> u16 {
        self.mass
    }

    /// Deterministic fixed-point integration at 120 Hz until the spring settles
    /// within 0.001 of its target for two consecutive steps.
    pub fn settle_time_ms(self) -> u16 {
        const HZ: i64 = 120;
        const STEP_Q16: i64 = (1 << 16) / HZ;
        const ONE_Q16: i64 = 1 << 16;
        const POSITION_EPSILON_Q16: i64 = 66;
        const VELOCITY_EPSILON_Q16: i64 = 655;
        const MAX_POSITION_Q16: i64 = 4 * ONE_Q16;
        const MAX_VELOCITY_Q16: i64 = 40 * ONE_Q16;
        const MAX_STEPS: u32 = 1200;

        let stiffness = i64::from(self.stiffness);
        let damping = i64::from(self.damping);
        let mass = i64::from(self.mass);
        let mut position = 0i64;
        let mut velocity = 0i64;
        let mut settled_steps = 0u8;
        for step in 1..=MAX_STEPS {
            let displacement = ONE_Q16 - position;
            let force = stiffness * displacement - damping * velocity;
            let acceleration = force / mass;
            velocity = (velocity + ((acceleration * STEP_Q16) >> 16))
                .clamp(-MAX_VELOCITY_Q16, MAX_VELOCITY_Q16);
            position = (position + ((velocity * STEP_Q16) >> 16))
                .clamp(-MAX_POSITION_Q16, MAX_POSITION_Q16);
            if (position - ONE_Q16).abs() <= POSITION_EPSILON_Q16
                && velocity.abs() <= VELOCITY_EPSILON_Q16
            {
                settled_steps = settled_steps.saturating_add(1);
                if settled_steps >= 2 {
                    return milliseconds_for_steps(step);
                }
            } else {
                settled_steps = 0;
            }
        }
        milliseconds_for_steps(MAX_STEPS)
    }
}

fn milliseconds_for_steps(steps: u32) -> u16 {
    let milliseconds = (u64::from(steps) * 1000).div_ceil(120);
    u16::try_from(milliseconds).unwrap_or(u16::MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MotionRole {
    Instant,
    Hover,
    Press,
    Focus,
    SidebarSlide,
    WindowOpen,
    WindowClose,
    OverlayOpen,
    OverlayClose,
    Toast,
}

impl MotionRole {
    pub const ALL: [MotionRole; 10] = [
        Self::Instant,
        Self::Hover,
        Self::Press,
        Self::Focus,
        Self::SidebarSlide,
        Self::WindowOpen,
        Self::WindowClose,
        Self::OverlayOpen,
        Self::OverlayClose,
        Self::Toast,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Instant => "instant",
            Self::Hover => "hover",
            Self::Press => "press",
            Self::Focus => "focus",
            Self::SidebarSlide => "sidebar_slide",
            Self::WindowOpen => "window_open",
            Self::WindowClose => "window_close",
            Self::OverlayOpen => "overlay_open",
            Self::OverlayClose => "overlay_close",
            Self::Toast => "toast",
        }
    }

    pub const fn token(self) -> MotionToken {
        match self {
            Self::Instant => MotionToken {
                duration: Duration::Instant,
                easing: Easing::Linear,
                spring: None,
            },
            Self::Hover => MotionToken {
                duration: Duration::Fast,
                easing: Easing::Standard,
                spring: None,
            },
            Self::Press => MotionToken {
                duration: Duration::Fast,
                easing: Easing::Emphasized,
                spring: None,
            },
            Self::Focus => MotionToken {
                duration: Duration::Fast,
                easing: Easing::Decelerate,
                spring: None,
            },
            Self::SidebarSlide => MotionToken {
                duration: Duration::Slow,
                easing: Easing::Standard,
                spring: Some(SpringPreset::Calm),
            },
            Self::WindowOpen => MotionToken {
                duration: Duration::Slow,
                easing: Easing::Emphasized,
                spring: Some(SpringPreset::Snappy),
            },
            Self::WindowClose => MotionToken {
                duration: Duration::Normal,
                easing: Easing::Accelerate,
                spring: None,
            },
            Self::OverlayOpen => MotionToken {
                duration: Duration::Normal,
                easing: Easing::Emphasized,
                spring: Some(SpringPreset::Calm),
            },
            Self::OverlayClose => MotionToken {
                duration: Duration::Fast,
                easing: Easing::Accelerate,
                spring: None,
            },
            Self::Toast => MotionToken {
                duration: Duration::Slow,
                easing: Easing::Decelerate,
                spring: Some(SpringPreset::Snappy),
            },
        }
    }

    pub fn resolve(self, reduced_motion: bool) -> ResolvedMotion {
        let token = self.token();
        if reduced_motion {
            return ResolvedMotion {
                duration_ms: 0,
                easing: Easing::Linear,
                spring_ms: 0,
                animates: false,
            };
        }
        let duration_ms = token.duration.milliseconds();
        let spring_ms = token.spring.map_or(0, SpringPreset::settle_time_ms);
        ResolvedMotion {
            duration_ms,
            easing: token.easing,
            spring_ms,
            animates: duration_ms > 0 || spring_ms > 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MotionToken {
    pub duration: Duration,
    pub easing: Easing,
    pub spring: Option<SpringPreset>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedMotion {
    pub duration_ms: u16,
    pub easing: Easing,
    pub spring_ms: u16,
    pub animates: bool,
}
