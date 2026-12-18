//! AuxOS protected compositor model (`COMP`, Release 1).
//!
//! Models focus, secure attention, system-owned protected prompts, surface quotas, input
//! provenance, scoped clipboard, and a separate recovery UI. System prompt/recovery surfaces
//! live in fixed layers above untrusted surfaces, protected prompt approval requires
//! hardware-trusted input, and terminating the shell releases its surfaces/quotas while
//! leaving recovery controls usable.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

use core::fmt;

use auxos_surface_platform::input::InputProvenance;

pub type ClientId = u32;
pub type SurfaceId = u32;

pub const VIEWPORT_WIDTH: f32 = 640.0;
pub const VIEWPORT_HEIGHT: f32 = 400.0;
pub const MAX_SURFACES: usize = 8;
pub const MAX_SURFACES_PER_CLIENT: usize = 3;
pub const MAX_SURFACE_PIXELS: u64 = 300_000;
pub const MAX_CLIENT_PIXELS: u64 = 600_000;
pub const MAX_TOTAL_PIXELS: u64 = 1_000_000;
pub const MAX_CLIPBOARD_BYTES: usize = 64;
pub const MAX_RECOVERY_ACTIONS: usize = 3;

pub const PROMPT_SURFACE_ID: SurfaceId = 1;
pub const RECOVERY_SURFACE_ID: SurfaceId = 2;
pub const FIRST_APP_SURFACE_ID: SurfaceId = 3;
pub const PROMPT_RECT: [f32; 4] = [0.0, 320.0, 640.0, 80.0];
pub const RECOVERY_RECT: [f32; 4] = [0.0, 0.0, 640.0, 312.0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositorError {
    InvalidClient,
    InvalidRect,
    InvalidSurface,
    SystemOwned,
    SurfaceLimitReached,
    ClientSurfaceLimitReached,
    QuotaExceeded,
    SurfaceIdExhausted,
    ClipboardTooLarge,
    ClipboardEmpty,
    BufferTooSmall,
    ClipboardDomainDenied,
}

impl fmt::Display for CompositorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidClient => "invalid_client",
            Self::InvalidRect => "invalid_rect",
            Self::InvalidSurface => "invalid_surface",
            Self::SystemOwned => "system_owned_surface",
            Self::SurfaceLimitReached => "surface_limit_reached",
            Self::ClientSurfaceLimitReached => "client_surface_limit_reached",
            Self::QuotaExceeded => "surface_quota_exceeded",
            Self::SurfaceIdExhausted => "surface_id_exhausted",
            Self::ClipboardTooLarge => "clipboard_too_large",
            Self::ClipboardEmpty => "clipboard_empty",
            Self::BufferTooSmall => "buffer_too_small",
            Self::ClipboardDomainDenied => "clipboard_domain_denied",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    SystemPrompt,
    Recovery,
    Normal,
}

impl Layer {
    const fn rank(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Recovery => 1,
            Self::SystemPrompt => 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    SystemPrompt,
    Recovery,
    App,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClipboardDomain {
    Workspace = 0,
    System = 1,
}

impl ClipboardDomain {
    const fn index(self) -> usize {
        self as usize
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryAction {
    RecoverSession,
    RestartShell,
    PowerOff,
}

impl RecoveryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecoverSession => "recover_session",
            Self::RestartShell => "restart_shell",
            Self::PowerOff => "power_off",
        }
    }
}

const RECOVERY_ACTIONS: [RecoveryAction; MAX_RECOVERY_ACTIONS] = [
    RecoveryAction::RecoverSession,
    RecoveryAction::RestartShell,
    RecoveryAction::PowerOff,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    KeyTab,
    KeyEnter,
    KeyEscape,
    SecureAttention,
    Pointer { x: u32, y: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputResult {
    Ignored,
    FocusMoved(Option<SurfaceId>),
    RoutedTo(SurfaceId),
    PromptApproved,
    PromptCancelled,
    SecureAttentionActivated,
    RecoveryNavigation(RecoveryAction),
    RecoveryAction(RecoveryAction),
    DeniedSynthetic,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SurfaceInfo {
    pub id: SurfaceId,
    pub client: ClientId,
    pub kind: SurfaceKind,
    pub layer: Layer,
    pub domain: ClipboardDomain,
    pub rect: [f32; 4],
    pub focusable: bool,
    pub visible: bool,
    pub z: u32,
}

impl SurfaceInfo {
    const fn empty() -> Self {
        Self {
            id: 0,
            client: 0,
            kind: SurfaceKind::App,
            layer: Layer::Normal,
            domain: ClipboardDomain::Workspace,
            rect: [0.0; 4],
            focusable: false,
            visible: false,
            z: 0,
        }
    }

    pub fn pixels(&self) -> u64 {
        pixels_of(self.rect)
    }

    pub fn contains(&self, x: u32, y: u32) -> bool {
        let fx = x as f32;
        let fy = y as f32;
        self.rect[0] <= fx
            && fx < self.rect[0] + self.rect[2]
            && self.rect[1] <= fy
            && fy < self.rect[1] + self.rect[3]
    }

    pub fn overlaps_rect(&self, other: [f32; 4]) -> bool {
        self.rect[0] < other[0] + other[2]
            && other[0] < self.rect[0] + self.rect[2]
            && self.rect[1] < other[1] + other[3]
            && other[1] < self.rect[1] + self.rect[3]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ClipboardSlot {
    used: bool,
    owner_surface: SurfaceId,
    owner_client: ClientId,
    len: u8,
    bytes: [u8; MAX_CLIPBOARD_BYTES],
}

impl ClipboardSlot {
    const fn empty() -> Self {
        Self {
            used: false,
            owner_surface: 0,
            owner_client: 0,
            len: 0,
            bytes: [0u8; MAX_CLIPBOARD_BYTES],
        }
    }
}

fn valid_rect(rect: [f32; 4]) -> bool {
    rect[0].is_finite()
        && rect[1].is_finite()
        && rect[2].is_finite()
        && rect[3].is_finite()
        && rect[2] > 0.0
        && rect[3] > 0.0
        && rect[0] >= 0.0
        && rect[1] >= 0.0
        && rect[0] + rect[2] <= VIEWPORT_WIDTH
        && rect[1] + rect[3] <= VIEWPORT_HEIGHT
}

fn ceil_dimension(value: f32) -> u64 {
    let base = value as u64;
    if value - base as f32 > 0.0 {
        base.saturating_add(1)
    } else {
        base
    }
}

fn pixels_of(rect: [f32; 4]) -> u64 {
    if !valid_rect(rect) {
        return 0;
    }
    ceil_dimension(rect[2]).saturating_mul(ceil_dimension(rect[3]))
}

/// Fixed-capacity protected compositor state.
#[derive(Debug)]
pub struct Compositor {
    surfaces: [SurfaceInfo; MAX_SURFACES],
    next_surface_id: SurfaceId,
    next_z: u32,
    shell_client: Option<ClientId>,
    shell_running: bool,
    focus_before_prompt: Option<SurfaceId>,
    focus: Option<SurfaceId>,
    prompt_visible: bool,
    recovery_visible: bool,
    secure_attention: bool,
    recovery_control: usize,
    clipboard: [ClipboardSlot; 2],
    last_input_provenance: Option<InputProvenance>,
    prompt_approvals: u32,
    prompt_synthetic_denials: u32,
    recovery_actions_taken: u32,
}

impl Compositor {
    pub fn new(shell_client: ClientId) -> Self {
        let mut surfaces = [SurfaceInfo::empty(); MAX_SURFACES];
        surfaces[0] = SurfaceInfo {
            id: PROMPT_SURFACE_ID,
            client: 0,
            kind: SurfaceKind::SystemPrompt,
            layer: Layer::SystemPrompt,
            domain: ClipboardDomain::System,
            rect: PROMPT_RECT,
            focusable: true,
            visible: false,
            z: 0,
        };
        surfaces[1] = SurfaceInfo {
            id: RECOVERY_SURFACE_ID,
            client: 0,
            kind: SurfaceKind::Recovery,
            layer: Layer::Recovery,
            domain: ClipboardDomain::System,
            rect: RECOVERY_RECT,
            focusable: true,
            visible: false,
            z: 0,
        };
        Self {
            surfaces,
            next_surface_id: FIRST_APP_SURFACE_ID,
            next_z: 1,
            shell_client: if shell_client == 0 {
                None
            } else {
                Some(shell_client)
            },
            shell_running: shell_client != 0,
            focus_before_prompt: None,
            focus: None,
            prompt_visible: false,
            recovery_visible: false,
            secure_attention: false,
            recovery_control: 0,
            clipboard: [ClipboardSlot::empty(); 2],
            last_input_provenance: None,
            prompt_approvals: 0,
            prompt_synthetic_denials: 0,
            recovery_actions_taken: 0,
        }
    }

    pub fn shell_running(&self) -> bool {
        self.shell_running
    }

    pub fn secure_attention_active(&self) -> bool {
        self.secure_attention
    }

    pub fn prompt_visible(&self) -> bool {
        self.prompt_visible
    }

    pub fn recovery_visible(&self) -> bool {
        self.recovery_visible
    }

    pub fn focused(&self) -> Option<SurfaceId> {
        self.focus
    }

    pub fn focused_recovery_action(&self) -> RecoveryAction {
        RECOVERY_ACTIONS[self.recovery_control]
    }

    pub fn last_input_provenance(&self) -> Option<InputProvenance> {
        self.last_input_provenance
    }

    pub fn prompt_approvals(&self) -> u32 {
        self.prompt_approvals
    }

    pub fn prompt_synthetic_denials(&self) -> u32 {
        self.prompt_synthetic_denials
    }

    pub fn recovery_actions_taken(&self) -> u32 {
        self.recovery_actions_taken
    }

    pub fn surface(&self, surface_id: SurfaceId) -> Option<SurfaceInfo> {
        self.find_surface(surface_id)
            .map(|index| self.surfaces[index])
    }

    fn find_surface(&self, surface_id: SurfaceId) -> Option<usize> {
        let mut index = 0usize;
        while index < MAX_SURFACES {
            if self.surfaces[index].id == surface_id && self.surfaces[index].id != 0 {
                return Some(index);
            }
            index += 1;
        }
        None
    }

    fn active_surface_count(&self) -> usize {
        self.surfaces.iter().filter(|info| info.id != 0).count()
    }

    fn client_surface_count(&self, client: ClientId) -> usize {
        self.surfaces
            .iter()
            .filter(|info| info.id != 0 && info.client == client)
            .count()
    }

    pub fn client_pixels(&self, client: ClientId) -> u64 {
        self.surfaces
            .iter()
            .filter(|info| info.id != 0 && info.client == client)
            .fold(0u64, |total, info| total.saturating_add(info.pixels()))
    }

    fn total_app_pixels(&self) -> u64 {
        self.surfaces
            .iter()
            .filter(|info| info.id != 0 && info.kind == SurfaceKind::App)
            .fold(0u64, |total, info| total.saturating_add(info.pixels()))
    }

    fn client_surface_quota_ok(&self, client: ClientId, new_pixels: u64, old_pixels: u64) -> bool {
        if new_pixels > MAX_SURFACE_PIXELS {
            return false;
        }
        let client_total = self
            .client_pixels(client)
            .saturating_sub(old_pixels)
            .saturating_add(new_pixels);
        if client_total > MAX_CLIENT_PIXELS {
            return false;
        }
        let total = self
            .total_app_pixels()
            .saturating_sub(old_pixels)
            .saturating_add(new_pixels);
        total <= MAX_TOTAL_PIXELS
    }

    pub fn create_surface(
        &mut self,
        client: ClientId,
        rect: [f32; 4],
        focusable: bool,
    ) -> Result<SurfaceId, CompositorError> {
        if client == 0 {
            return Err(CompositorError::InvalidClient);
        }
        if !valid_rect(rect) {
            return Err(CompositorError::InvalidRect);
        }
        if self.active_surface_count() >= MAX_SURFACES {
            return Err(CompositorError::SurfaceLimitReached);
        }
        if self.client_surface_count(client) >= MAX_SURFACES_PER_CLIENT {
            return Err(CompositorError::ClientSurfaceLimitReached);
        }
        let pixels = pixels_of(rect);
        if !self.client_surface_quota_ok(client, pixels, 0) {
            return Err(CompositorError::QuotaExceeded);
        }
        if self.next_surface_id == SurfaceId::MAX {
            return Err(CompositorError::SurfaceIdExhausted);
        }
        let Some(slot) = self.surfaces.iter().position(|info| info.id == 0) else {
            return Err(CompositorError::SurfaceLimitReached);
        };
        let id = self.next_surface_id;
        self.next_surface_id += 1;
        let z = self.next_z;
        self.next_z = self.next_z.wrapping_add(1).max(1);
        self.surfaces[slot] = SurfaceInfo {
            id,
            client,
            kind: SurfaceKind::App,
            layer: Layer::Normal,
            domain: ClipboardDomain::Workspace,
            rect,
            focusable,
            visible: true,
            z,
        };
        Ok(id)
    }

    pub fn resize_surface(
        &mut self,
        surface_id: SurfaceId,
        new_rect: [f32; 4],
    ) -> Result<(), CompositorError> {
        if !valid_rect(new_rect) {
            return Err(CompositorError::InvalidRect);
        }
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        let info = self.surfaces[index];
        if info.kind != SurfaceKind::App {
            return Err(CompositorError::SystemOwned);
        }
        let old_pixels = info.pixels();
        let new_pixels = pixels_of(new_rect);
        if !self.client_surface_quota_ok(info.client, new_pixels, old_pixels) {
            return Err(CompositorError::QuotaExceeded);
        }
        self.surfaces[index].rect = new_rect;
        Ok(())
    }

    pub fn move_surface(
        &mut self,
        surface_id: SurfaceId,
        x: f32,
        y: f32,
    ) -> Result<(), CompositorError> {
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        let info = self.surfaces[index];
        if info.kind != SurfaceKind::App {
            return Err(CompositorError::SystemOwned);
        }
        let new_rect = [x, y, info.rect[2], info.rect[3]];
        if !valid_rect(new_rect) {
            return Err(CompositorError::InvalidRect);
        }
        self.surfaces[index].rect = new_rect;
        Ok(())
    }

    pub fn raise_surface(&mut self, surface_id: SurfaceId) -> Result<u32, CompositorError> {
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        if self.surfaces[index].kind != SurfaceKind::App {
            return Err(CompositorError::SystemOwned);
        }
        let z = self.next_z;
        self.next_z = self.next_z.wrapping_add(1).max(1);
        self.surfaces[index].z = z;
        Ok(z)
    }

    pub fn set_surface_visible(
        &mut self,
        surface_id: SurfaceId,
        visible: bool,
    ) -> Result<(), CompositorError> {
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        if self.surfaces[index].kind != SurfaceKind::App {
            return Err(CompositorError::SystemOwned);
        }
        self.surfaces[index].visible = visible;
        if !visible && self.focus == Some(surface_id) {
            self.focus = self.next_focus_after(surface_id);
        }
        Ok(())
    }

    pub fn destroy_surface(&mut self, surface_id: SurfaceId) -> Result<(), CompositorError> {
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        let info = self.surfaces[index];
        if info.kind != SurfaceKind::App {
            return Err(CompositorError::SystemOwned);
        }
        self.surfaces[index] = SurfaceInfo::empty();
        self.clear_clipboard_owned_by(surface_id, info.client);
        if self.focus == Some(surface_id) {
            self.focus = self.next_focus_after(surface_id);
        }
        Ok(())
    }

    pub fn clear_clipboard_owned_by(&mut self, surface_id: SurfaceId, client: ClientId) {
        let mut index = 0usize;
        while index < self.clipboard.len() {
            let slot = self.clipboard[index];
            if slot.used && (slot.owner_surface == surface_id || slot.owner_client == client) {
                self.clipboard[index] = ClipboardSlot::empty();
            }
            index += 1;
        }
    }

    fn next_focus_after(&self, after: SurfaceId) -> Option<SurfaceId> {
        let mut best: Option<SurfaceId> = None;
        let mut index = 0usize;
        while index < MAX_SURFACES {
            let info = self.surfaces[index];
            if info.id > after
                && info.kind == SurfaceKind::App
                && info.focusable
                && info.visible
                && best.is_none_or(|current| info.id < current)
            {
                best = Some(info.id);
            }
            index += 1;
        }
        if best.is_some() {
            return best;
        }
        index = 0;
        while index < MAX_SURFACES {
            let info = self.surfaces[index];
            if info.kind == SurfaceKind::App
                && info.focusable
                && info.visible
                && best.is_none_or(|current| info.id < current)
            {
                best = Some(info.id);
            }
            index += 1;
        }
        best
    }

    fn focus_next(&mut self) -> Option<SurfaceId> {
        let next = match self.focus {
            Some(current) => self.next_focus_after(current),
            None => {
                let mut chosen: Option<SurfaceId> = None;
                let mut index = 0usize;
                while index < MAX_SURFACES {
                    let info = self.surfaces[index];
                    if info.kind == SurfaceKind::App
                        && info.focusable
                        && info.visible
                        && chosen.is_none_or(|current| info.id < current)
                    {
                        chosen = Some(info.id);
                    }
                    index += 1;
                }
                chosen
            }
        };
        self.focus = next;
        next
    }

    pub fn show_protected_prompt(&mut self) {
        if !self.prompt_visible {
            self.focus_before_prompt = self.focus;
        }
        if let Some(index) = self.find_surface(PROMPT_SURFACE_ID) {
            self.surfaces[index].visible = true;
        }
        self.prompt_visible = true;
        self.focus = Some(PROMPT_SURFACE_ID);
    }

    pub fn hide_protected_prompt(&mut self) {
        if let Some(index) = self.find_surface(PROMPT_SURFACE_ID) {
            self.surfaces[index].visible = false;
        }
        self.prompt_visible = false;
        if self.recovery_visible {
            self.focus = Some(RECOVERY_SURFACE_ID);
        } else {
            self.focus = self.focus_before_prompt.filter(|id| {
                self.find_surface(*id).is_some_and(|index| {
                    self.surfaces[index].kind == SurfaceKind::App && self.surfaces[index].visible
                })
            });
        }
    }

    pub fn enter_recovery(&mut self) {
        if let Some(index) = self.find_surface(RECOVERY_SURFACE_ID) {
            self.surfaces[index].visible = true;
        }
        self.recovery_visible = true;
        self.recovery_control = 0;
        self.focus = Some(RECOVERY_SURFACE_ID);
    }

    pub fn terminate_client(&mut self, client: ClientId) -> usize {
        let mut removed = 0usize;
        let mut index = 0usize;
        while index < MAX_SURFACES {
            let info = self.surfaces[index];
            if info.id != 0 && info.client == client {
                self.surfaces[index] = SurfaceInfo::empty();
                removed += 1;
            }
            index += 1;
        }
        let mut clip = 0usize;
        while clip < self.clipboard.len() {
            if self.clipboard[clip].used && self.clipboard[clip].owner_client == client {
                self.clipboard[clip] = ClipboardSlot::empty();
            }
            clip += 1;
        }
        if let Some(focused) = self.focus
            && self
                .find_surface(focused)
                .is_none_or(|idx| self.surfaces[idx].client == client)
        {
            self.focus = None;
        }
        if self.shell_client == Some(client) {
            self.shell_running = false;
        }
        removed
    }

    /// Terminate the shell process and activate the separate recovery UI.
    pub fn terminate_shell(&mut self) -> usize {
        let Some(client) = self.shell_client else {
            self.enter_recovery();
            return 0;
        };
        let removed = self.terminate_client(client);
        self.shell_running = false;
        self.enter_recovery();
        removed
    }

    /// Top-most visible surface at viewport coordinates, respecting system layers.
    pub fn hit_test(&self, x: u32, y: u32) -> Option<SurfaceId> {
        let mut best: Option<(u8, u32, SurfaceId)> = None;
        let mut index = 0usize;
        while index < MAX_SURFACES {
            let info = self.surfaces[index];
            if info.id != 0 && info.visible && info.contains(x, y) {
                let candidate = (info.layer.rank(), info.z, info.id);
                if best.is_none_or(|(rank, z, _)| {
                    candidate.0 > rank || (candidate.0 == rank && candidate.1 > z)
                }) {
                    best = Some(candidate);
                }
            }
            index += 1;
        }
        best.map(|(_, _, id)| id)
    }

    pub fn clipboard_copy(
        &mut self,
        surface_id: SurfaceId,
        data: &[u8],
    ) -> Result<(), CompositorError> {
        if data.is_empty() || data.len() > MAX_CLIPBOARD_BYTES {
            return Err(CompositorError::ClipboardTooLarge);
        }
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        let info = self.surfaces[index];
        if info.kind == SurfaceKind::App && !info.visible {
            return Err(CompositorError::InvalidSurface);
        }
        let mut slot = ClipboardSlot {
            used: true,
            owner_surface: surface_id,
            owner_client: info.client,
            len: data.len() as u8,
            bytes: [0u8; MAX_CLIPBOARD_BYTES],
        };
        slot.bytes[..data.len()].copy_from_slice(data);
        self.clipboard[info.domain.index()] = slot;
        Ok(())
    }

    pub fn clipboard_paste(
        &self,
        surface_id: SurfaceId,
        out: &mut [u8],
    ) -> Result<usize, CompositorError> {
        let index = self
            .find_surface(surface_id)
            .ok_or(CompositorError::InvalidSurface)?;
        let info = self.surfaces[index];
        let slot = self.clipboard[info.domain.index()];
        if !slot.used {
            return Err(CompositorError::ClipboardEmpty);
        }
        let length = usize::from(slot.len);
        if out.len() < length {
            return Err(CompositorError::BufferTooSmall);
        }
        out[..length].copy_from_slice(&slot.bytes[..length]);
        Ok(length)
    }

    pub fn handle_input(&mut self, kind: InputKind, provenance: InputProvenance) -> InputResult {
        self.last_input_provenance = Some(provenance);
        match kind {
            InputKind::SecureAttention => {
                if provenance != InputProvenance::HardwareTrusted {
                    self.prompt_synthetic_denials += 1;
                    return InputResult::DeniedSynthetic;
                }
                self.secure_attention = true;
                self.show_protected_prompt();
                InputResult::SecureAttentionActivated
            }
            InputKind::KeyTab => {
                if self.prompt_visible {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    return InputResult::Ignored;
                }
                if self.recovery_visible {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    self.recovery_control = (self.recovery_control + 1) % MAX_RECOVERY_ACTIONS;
                    return InputResult::RecoveryNavigation(
                        RECOVERY_ACTIONS[self.recovery_control],
                    );
                }
                let next = self.focus_next();
                InputResult::FocusMoved(next)
            }
            InputKind::KeyEnter => {
                if self.prompt_visible {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    self.prompt_approvals += 1;
                    self.secure_attention = false;
                    self.hide_protected_prompt();
                    return InputResult::PromptApproved;
                }
                if self.recovery_visible {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    let action = RECOVERY_ACTIONS[self.recovery_control];
                    self.recovery_actions_taken += 1;
                    if action == RecoveryAction::RestartShell {
                        self.shell_running = true;
                    }
                    return InputResult::RecoveryAction(action);
                }
                match self.focus {
                    Some(surface) => InputResult::RoutedTo(surface),
                    None => InputResult::Ignored,
                }
            }
            InputKind::KeyEscape => {
                if self.prompt_visible {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    self.secure_attention = false;
                    self.hide_protected_prompt();
                    return InputResult::PromptCancelled;
                }
                InputResult::Ignored
            }
            InputKind::Pointer { x, y } => {
                if self.prompt_visible {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    return InputResult::RoutedTo(PROMPT_SURFACE_ID);
                }
                if self.recovery_visible && self.hit_test(x, y) == Some(RECOVERY_SURFACE_ID) {
                    if provenance != InputProvenance::HardwareTrusted {
                        self.prompt_synthetic_denials += 1;
                        return InputResult::DeniedSynthetic;
                    }
                    return InputResult::RoutedTo(RECOVERY_SURFACE_ID);
                }
                match self.hit_test(x, y) {
                    Some(surface) => InputResult::RoutedTo(surface),
                    None => InputResult::Ignored,
                }
            }
        }
    }
}
