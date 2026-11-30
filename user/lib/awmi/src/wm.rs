//! Multi-monitor output layout, hybrid floating/snapping window manager, SSD hit-testing,
//! strict surface/input isolation, and damage-tracked compositing.

use crate::dock::{DockHit, DockLayout, DockPinnedEntry, DockTrayState, DockWindowEntry, MAX_DOCK_PINNED, MAX_DOCK_WINDOWS};
use crate::geom::{DamageSet, Point, Rect};
use crate::launcher::{FS_PATH_BYTES, LaunchTarget, Launcher, OPEN_NS, Outcome, PowerAction, PowerHit, Setting, UiSettings};
use crate::lock::{LockMode, LockOutcome, LockReason, LockScreen};
use crate::perm::{PermOutcome, PermPrompt};
use crate::pixel::{Canvas, CursorKind, WinIcon};
use crate::proto::{MAX_IDENTITY_BYTES, MAX_TITLE_BYTES, TrustTier, sanitize_label, win_flags, win_state};
use crate::text::{TextRender, TextRole};
use crate::theme::{ChromeMetrics, DockConfig, Theme};

/// The Super key on its own (`proto::key::META`): pressed and released (`RELEASE`) events.
pub const KEY_META: u32 = 0x11C;
const KEY_F1: u32 = 0x110;

pub const MAX_OUTPUTS: usize = 8;
pub const MAX_WINDOWS: usize = 64;
pub const WORKSPACE_COUNT: u8 = 4;

/// A logical display output (one physical or virtual monitor from `gpu.dsvc`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Output {
    pub adapter_id: u32,
    pub bounds: Rect,
    pub refresh_mhz: u32,
    pub scale: u16,
    pub hw_cursor: bool,
    pub primary: bool,
    pub online: bool,
}

impl Output {
    /// Recommended text/UI scale percentage for an output of pixel width `width`.
    pub const fn recommended_scale(width: u32) -> u16 {
        if width >= 3840 {
            150
        } else if width >= 2560 {
            125
        } else {
            100
        }
    }
}

/// Multi-monitor virtual desktop layout.
#[derive(Clone, Debug)]
pub struct OutputLayout {
    pub outputs: [Output; MAX_OUTPUTS],
    pub count: usize,
}

impl Default for OutputLayout {
    fn default() -> Self {
        Self::new()
    }
}

impl OutputLayout {
    pub const fn new() -> Self {
        Self { outputs: [Output { adapter_id: 0, bounds: Rect::EMPTY, refresh_mhz: 60_000, scale: 100, hw_cursor: false, primary: false, online: false }; MAX_OUTPUTS], count: 0 }
    }

    pub fn clear(&mut self) {
        self.count = 0;
    }

    /// Add an output arranged cleanly left-to-right in virtual desktop coordinates, using the
    /// recommended per-output scale derived from its width.
    pub fn add_output(&mut self, adapter_id: u32, width: u32, height: u32, refresh_mhz: u32, hw_cursor: bool) -> Option<usize> {
        self.add_output_scaled(adapter_id, width, height, refresh_mhz, hw_cursor, Output::recommended_scale(width))
    }

    /// Add an output with an explicit UI/text scale percentage (`UiSettings::SCALES`; 0 = auto).
    pub fn add_output_scaled(
        &mut self,
        adapter_id: u32,
        width: u32,
        height: u32,
        refresh_mhz: u32,
        hw_cursor: bool,
        scale: u16,
    ) -> Option<usize> {
        if self.count >= MAX_OUTPUTS || width == 0 || height == 0 {
            return None;
        }
        let x = if self.count == 0 {
            0
        } else {
            let prev = self.outputs[self.count - 1].bounds;
            prev.x.saturating_add(prev.w as i32)
        };
        let eff_scale = if UiSettings::SCALES.contains(&scale) {
            scale
        } else {
            Output::recommended_scale(width)
        };
        let idx = self.count;
        self.outputs[idx] = Output {
            adapter_id,
            bounds: Rect::new(x, 0, width, height),
            refresh_mhz: if refresh_mhz == 0 { 60_000 } else { refresh_mhz },
            scale: eff_scale,
            hw_cursor,
            primary: idx == 0,
            online: true,
        };
        self.count += 1;
        Some(idx)
    }

    /// Update the scale percentage (`UiSettings::SCALES`, or 0 for recommended auto) on `adapter_id`
    /// (0 targets the primary output). Returns true if a matching output was updated.
    pub fn set_output_scale(&mut self, adapter_id: u32, scale: u16) -> bool {
        if scale != 0 && !UiSettings::SCALES.contains(&scale) {
            return false;
        }
        let target = if adapter_id == 0 {
            self.outputs[..self.count].iter_mut().find(|o| o.primary && o.online)
        } else {
            self.outputs[..self.count].iter_mut().find(|o| o.adapter_id == adapter_id && o.online)
        };
        let Some(out) = target else {
            return false;
        };
        out.scale = if scale == 0 { Output::recommended_scale(out.bounds.w) } else { scale };
        true
    }

    pub fn as_slice(&self) -> &[Output] {
        &self.outputs[..self.count]
    }

    pub fn primary(&self) -> Option<Output> {
        self.as_slice().iter().copied().find(|o| o.primary && o.online).or_else(|| self.as_slice().first().copied())
    }

    /// Virtual bounding box covering all online outputs.
    pub fn desktop_bounds(&self) -> Rect {
        let mut bb = Rect::EMPTY;
        for o in self.as_slice().iter().filter(|o| o.online) {
            bb = bb.union(o.bounds);
        }
        bb
    }

    /// Find the output containing point `p` (or primary fallback).
    pub fn output_at(&self, p: Point) -> Option<Output> {
        self.as_slice()
            .iter()
            .copied()
            .find(|o| o.online && o.bounds.contains_point(p))
            .or_else(|| self.primary())
    }

    /// Clamp a pointer position onto the nearest online output.
    pub fn clamp_point(&self, p: Point) -> Point {
        if let Some(o) = self.as_slice().iter().find(|o| o.online && o.bounds.contains_point(p)) {
            let _ = o;
            return p;
        }
        let mut best = p;
        let mut best_dist = i64::MAX;
        for o in self.as_slice().iter().filter(|o| o.online) {
            let cx = p.x.clamp(o.bounds.x, o.bounds.x + o.bounds.w as i32 - 1);
            let cy = p.y.clamp(o.bounds.y, o.bounds.y + o.bounds.h as i32 - 1);
            let dx = i64::from(p.x - cx);
            let dy = i64::from(p.y - cy);
            let d = dx * dx + dy * dy;
            if d < best_dist {
                best_dist = d;
                best = Point::new(cx, cy);
            }
        }
        best
    }

    /// Usable window work area on `output` (reserves space for the floating bottom dock on primary).
    pub fn work_area(&self, output: Output, dock_cfg: DockConfig) -> Rect {
        if output.primary {
            let res = dock_cfg.reserved_bottom().min(output.bounds.h / 2);
            Rect::new(output.bounds.x, output.bounds.y, output.bounds.w, output.bounds.h.saturating_sub(res))
        } else {
            output.bounds
        }
    }

    /// Fastest active refresh rate (in mHz) across online outputs for vsync frame pacing.
    pub fn max_refresh_mhz(&self) -> u32 {
        self.as_slice()
            .iter()
            .filter(|o| o.online)
            .map(|o| o.refresh_mhz)
            .max()
            .unwrap_or(60_000)
            .clamp(30_000, 1_000_000)
    }
}

/// Hybrid floating/snapping state of a window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SnapState {
    #[default]
    Floating,
    LeftHalf,
    RightHalf,
    TopLeft,
    TopRight,
    BottomLeft,
    BottomRight,
    Maximized,
}

impl SnapState {
    /// Compute the snapped outer frame rectangle inside `work_area`.
    pub fn target_rect(self, work: Rect) -> Rect {
        self.target_rect_gapped(work, 0)
    }

    /// Compute the snapped outer frame rectangle inside `work_area` with optional tiling gap `gap`.
    pub fn target_rect_gapped(self, work: Rect, gap: u32) -> Rect {
        if gap == 0 || work.w <= gap * 4 || work.h <= gap * 4 {
            let half_w = work.w / 2;
            let rem_w = work.w.saturating_sub(half_w);
            let half_h = work.h / 2;
            let rem_h = work.h.saturating_sub(half_h);
            return match self {
                Self::Floating | Self::Maximized => work,
                Self::LeftHalf => Rect::new(work.x, work.y, half_w, work.h),
                Self::RightHalf => Rect::new(work.x + half_w as i32, work.y, rem_w, work.h),
                Self::TopLeft => Rect::new(work.x, work.y, half_w, half_h),
                Self::TopRight => Rect::new(work.x + half_w as i32, work.y, rem_w, half_h),
                Self::BottomLeft => Rect::new(work.x, work.y + half_h as i32, half_w, rem_h),
                Self::BottomRight => Rect::new(work.x + half_w as i32, work.y + half_h as i32, rem_w, rem_h),
            };
        }
        let g = gap as i32;
        let inner = work.inset(gap);
        let half_w = inner.w.saturating_sub(gap) / 2;
        let rem_w = inner.w.saturating_sub(gap).saturating_sub(half_w);
        let half_h = inner.h.saturating_sub(gap) / 2;
        let rem_h = inner.h.saturating_sub(gap).saturating_sub(half_h);
        match self {
            Self::Floating | Self::Maximized => inner,
            Self::LeftHalf => Rect::new(inner.x, inner.y, half_w, inner.h),
            Self::RightHalf => Rect::new(inner.x + half_w as i32 + g, inner.y, rem_w, inner.h),
            Self::TopLeft => Rect::new(inner.x, inner.y, half_w, half_h),
            Self::TopRight => Rect::new(inner.x + half_w as i32 + g, inner.y, rem_w, half_h),
            Self::BottomLeft => Rect::new(inner.x, inner.y + half_h as i32 + g, half_w, rem_h),
            Self::BottomRight => Rect::new(inner.x + half_w as i32 + g, inner.y + half_h as i32 + g, rem_w, rem_h),
        }
    }
}

/// Window decoration hit-test target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WinHit {
    None,
    Client,
    TitleBar,
    BtnMinimize,
    BtnMaximize,
    BtnClose,
    Resize(ResizeEdge),
}

/// 8-way window resize edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResizeEdge {
    pub left: bool,
    pub right: bool,
    pub top: bool,
    pub bottom: bool,
}

impl ResizeEdge {
    pub const fn any(self) -> bool {
        self.left || self.right || self.top || self.bottom
    }

    pub const fn cursor_kind(self) -> CursorKind {
        if (self.left && self.top) || (self.right && self.bottom) {
            CursorKind::ResizeNWSE
        } else if (self.right && self.top) || (self.left && self.bottom) {
            CursorKind::ResizeNESW
        } else if self.left || self.right {
            CursorKind::ResizeEW
        } else if self.top || self.bottom {
            CursorKind::ResizeNS
        } else {
            CursorKind::Default
        }
    }
}

/// Metadata for one isolated client window.
#[derive(Clone, Debug)]
pub struct Window {
    pub id: u32,
    /// Owning client connection id (strict isolation: only `owner` may mutate or receive events).
    pub owner: u32,
    /// Unforgeable manifest identity supplied by `init`.
    pub identity: [u8; MAX_IDENTITY_BYTES],
    pub identity_len: u8,
    pub trust: TrustTier,
    /// App-supplied window title (never alters `identity` or `trust`).
    pub title: [u8; MAX_TITLE_BYTES],
    pub title_len: u8,
    pub workspace: u8,
    pub flags: u32,
    pub frame: Rect,
    /// Saved floating rectangle before snapping or maximizing.
    pub saved_floating: Rect,
    pub snap: SnapState,
    pub minimized: bool,
    /// Whether the client has attached and committed pixels.
    pub mapped: bool,
    pub z_order: u32,
}

impl Window {
    pub fn identity_bytes(&self) -> &[u8] {
        let n = (self.identity_len as usize).min(self.identity.len());
        &self.identity[..n]
    }

    pub fn title_bytes(&self) -> &[u8] {
        let n = (self.title_len as usize).min(self.title.len());
        &self.title[..n]
    }

    pub fn is_decorated(&self) -> bool {
        (self.flags & win_flags::DECORATED) != 0
    }

    pub fn is_resizable(&self) -> bool {
        (self.flags & win_flags::RESIZABLE) != 0
    }

    pub fn is_opaque(&self) -> bool {
        (self.flags & win_flags::OPAQUE) != 0
    }

    /// Client drawable pixel rectangle inside `self.frame`.
    pub fn client_rect(&self, chrome: ChromeMetrics) -> Rect {
        if !self.is_decorated() {
            return self.frame;
        }
        let b = chrome.border_w;
        let top = chrome.title_h;
        let cw = self.frame.w.saturating_sub(b.saturating_mul(2));
        let ch = self.frame.h.saturating_sub(top.saturating_add(b));
        Rect::new(self.frame.x.saturating_add(b as i32), self.frame.y.saturating_add(top as i32), cw, ch)
    }

    /// Outer frame size for a requested client size `(cw, ch)`.
    pub fn frame_size_for_client(cw: u32, ch: u32, flags: u32, chrome: ChromeMetrics) -> (u32, u32) {
        let cw = cw.max(chrome.min_client_w);
        let ch = ch.max(chrome.min_client_h);
        if (flags & win_flags::DECORATED) != 0 {
            (cw.saturating_add(chrome.border_w * 2), ch.saturating_add(chrome.title_h + chrome.border_w))
        } else {
            (cw, ch)
        }
    }

    /// Encode current state flags for `EVT_CONFIGURE`.
    pub fn state_bits(&self, focused_id: Option<u32>) -> u32 {
        let mut s = 0u32;
        if focused_id == Some(self.id) {
            s |= win_state::FOCUSED;
        }
        if self.snap == SnapState::Maximized {
            s |= win_state::MAXIMIZED;
        } else if self.snap != SnapState::Floating {
            s |= win_state::SNAPPED;
        }
        if self.minimized {
            s |= win_state::MINIMIZED;
        }
        s
    }

    /// Hit-test a desktop point against this window's SSD frame and client area.
    pub fn hit_test(&self, p: Point, chrome: ChromeMetrics) -> WinHit {
        if !self.frame.contains_point(p) {
            return WinHit::None;
        }
        if !self.is_decorated() {
            return WinHit::Client;
        }
        let m = chrome.resize_margin as i32;
        if self.is_resizable() && self.snap != SnapState::Maximized {
            let edge = ResizeEdge {
                left: p.x < self.frame.x + m,
                right: i64::from(p.x) >= self.frame.right() - i64::from(m),
                top: p.y < self.frame.y + m,
                bottom: i64::from(p.y) >= self.frame.bottom() - i64::from(m),
            };
            // Don't steal titlebar button clicks for top-right resize unless on the very 2px outer rim.
            let near_buttons = p.y < self.frame.y + chrome.title_h as i32
                && i64::from(p.x) >= self.frame.right() - i64::from(chrome.btn_w * 3);
            let outer_rim = p.y < self.frame.y + 2 || i64::from(p.x) >= self.frame.right() - 2;
            if edge.any() && (!near_buttons || outer_rim) {
                return WinHit::Resize(edge);
            }
        }
        let title_r = Rect::new(self.frame.x, self.frame.y, self.frame.w, chrome.title_h);
        if title_r.contains_point(p) {
            let right = self.frame.x + self.frame.w as i32;
            let bw = chrome.btn_w as i32;
            if p.x >= right - bw {
                return WinHit::BtnClose;
            }
            if p.x >= right - bw * 2 {
                return WinHit::BtnMaximize;
            }
            if p.x >= right - bw * 3 {
                return WinHit::BtnMinimize;
            }
            return WinHit::TitleBar;
        }
        WinHit::Client
    }
}

/// Active pointer drag interaction inside the window manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DragOp {
    None,
    Move {
        window_id: u32,
        grab_dx: i32,
        grab_dy: i32,
        snap_preview: Option<SnapState>,
    },
    Resize {
        window_id: u32,
        edge: ResizeEdge,
        start_ptr: Point,
        start_frame: Rect,
    },
}

/// High-level action produced by a WM input event (consumed by `awmi.dsvc` to emit IPC).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WmAction {
    None,
    /// Route key event exclusively to this `(owner, window_id)`.
    DeliverKey { owner: u32, window_id: u32 },
    /// Route pointer event (window-local coordinates) exclusively to `(owner, window_id)`.
    DeliverPointer { owner: u32, window_id: u32, local_x: i32, local_y: i32 },
    /// Ask `(owner, window_id)` to close cleanly (`EVT_CLOSE_REQUESTED`).
    RequestClose { owner: u32, window_id: u32 },
    /// Window geometry/focus changed; send `EVT_CONFIGURE`.
    Configure { owner: u32, window_id: u32 },
    /// User pressed `Super+Esc` or `Ctrl+Alt+Esc`: exit GUI session back to shell.
    ExitSession,
    /// The user opened a program's launcher entry: send it `EVT_LAUNCH`.
    Launch { owner: u32, app: u8 },
    /// The user opened a file or directory from the launcher lookup.
    OpenPath { path: [u8; FS_PATH_BYTES], len: u8, is_dir: bool },
    /// The user activated a power control action (Off, Reboot, Lock, Sleep) in the launcher.
    Power(PowerAction),
    /// The user picked a built-in action in the launcher.
    Setting(Setting),
    /// User pressed `Super+L` or `Ctrl+Alt+L` (or picked Lock screen in launcher).
    LockSession,
    /// User submitted a passphrase on the compositor lock/login screen for `identity_id`.
    UnlockAttempt { identity_id: u32 },
    /// User answered the compositor modal permission prompt.
    PermPromptResult { request_id: u32, choice: u8 },
    /// User pinned or unpinned a launcher app on the taskbar (e.g. right-click on dock or launcher).
    SetAppPinned { owner: u32, app: u8, pinned: bool },
    /// Copy a short UTF-8 string into the system clipboard (e.g. inline launcher calculator result).
    CopyText { text: [u8; 32], len: u8 },
    /// User clicked the keyboard-layout pill on the lock/login screen.
    CycleKeyboard,
    /// User adjusted volume (`0..=100`) in the Audio tray flyout.
    SetVolume(u8),
    /// User toggled mute in the Audio tray flyout.
    ToggleMute,
    /// User toggled microphone capture gate in the Audio tray flyout.
    ToggleMicAllowed,
    /// Open the Settings app from a tray flyout.
    OpenSettings,
}

/// Active floating system tray popover anchored above the right side of the dock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum TrayFlyout {
    #[default]
    None = 0,
    Audio = 1,
    Network = 2,
    Clock = 3,
}

/// Right-click titlebar context menu state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TitleMenu {
    window_id: u32,
    anchor: Point,
    hover: Option<usize>,
}

const SHADOW_MARGIN: i32 = 14;
const TITLE_DBL_CLICK_NS: u64 = 450_000_000;
const ALT_TAB_HUD_NS: u64 = 1_100_000_000;
const OSD_NS: u64 = 2_000_000_000;

/// Client surface pixel provider callback for compositing.
pub struct SurfaceView<'a> {
    pub bytes: &'a [u8],
    pub width: u32,
    pub height: u32,
    pub pitch_bytes: u32,
}

/// Core D-AWMI compositor and hybrid window manager state (zero heap allocation, zero unsafe).
pub struct WmState {
    pub theme: Theme,
    pub chrome: ChromeMetrics,
    pub dock_cfg: DockConfig,
    pub layout: OutputLayout,
    pub tray: DockTrayState,
    windows: [Option<Window>; MAX_WINDOWS],
    next_win_id: u32,
    next_z: u32,
    pub active_workspace: u8,
    pub focused: Option<u32>,
    pub hovered: Option<u32>,
    pub pointer: Point,
    pub cursor_kind: CursorKind,
    pub buttons: u8,
    pub drag: DragOp,
    pub damage: DamageSet,
    cascade_step: i32,
    /// The launcher (tap `Super`, `Alt+F1`).
    pub launcher: Launcher,
    /// Compositor-drawn unforgeable lock / login screen.
    pub lock: LockScreen,
    /// Compositor-drawn unforgeable permission prompt modal.
    pub perm_prompt: PermPrompt,
    /// Theme, text size, motion (applied by `apply_settings`).
    pub settings: UiSettings,
    /// Monotonic time (ns), set by the compositor before input and compositing (animations).
    pub now_ns: u64,
    /// Line height and average character width of body text (layout of the dock and launcher).
    pub line_h: u32,
    pub char_w: u32,
    /// `Super` went down with no other key since: its release opens the launcher.
    super_tap: bool,
    /// When the current snap preview appeared (its fade-in).
    snap_since: u64,
    /// Hovered dock element for interactive highlight & floating tooltip.
    dock_hover: DockHit,
    /// Hovered SSD titlebar button `(window_id, hit)` for crisp pill hover feedback.
    win_btn_hover: Option<(u32, WinHit)>,
    /// Last titlebar click `(window_id, now_ns)` for double-click maximize/restore.
    last_title_click: Option<(u32, u64)>,
    /// Whether the auto-hidden dock is currently revealed.
    dock_revealed: bool,
    /// Active floating tray popover (Audio / Network / Clock).
    pub flyout: TrayFlyout,
    /// Hovered interactive item inside the active tray flyout.
    flyout_hover: Option<u8>,
    /// Active right-click titlebar context menu.
    title_menu: Option<TitleMenu>,
    /// Monotonic deadline until the `Alt+Tab` visual switcher HUD auto-hides.
    alt_tab_until: u64,
    /// Transient compositor OSD / toast pill above the dock.
    osd_text: [u8; 64],
    osd_len: u8,
    osd_until: u64,
}

impl Default for WmState {
    fn default() -> Self {
        Self::new()
    }
}

impl WmState {
    pub const fn new() -> Self {
        Self {
            theme: Theme::DARK_SLATE,
            chrome: ChromeMetrics::DEFAULT,
            dock_cfg: DockConfig::DEFAULT,
            layout: OutputLayout::new(),
            tray: DockTrayState {
                active_workspace: 0,
                workspace_count: WORKSPACE_COUNT,
                workspace_occupied: 0,
                net_online: false,
                net_ip: [0; 4],
                audio_muted: false,
                audio_volume: 100,
                audio_mic_allowed: true,
                indicators: 0,
                hour: 0,
                minute: 0,
                tz_offset_min: 0,
                clock_valid: false,
                active_flyout: 0,
            },
            windows: [const { None }; MAX_WINDOWS],
            next_win_id: 1,
            next_z: 1,
            active_workspace: 0,
            focused: None,
            hovered: None,
            pointer: Point::ZERO,
            cursor_kind: CursorKind::Default,
            buttons: 0,
            drag: DragOp::None,
            damage: DamageSet::new(),
            cascade_step: 0,
            launcher: Launcher::new(),
            lock: LockScreen::new(),
            perm_prompt: PermPrompt::new(),
            settings: UiSettings::DEFAULT,
            now_ns: 0,
            line_h: 16,
            char_w: 8,
            super_tap: false,
            snap_since: 0,
            dock_hover: DockHit::None,
            win_btn_hover: None,
            last_title_click: None,
            dock_revealed: false,
            flyout: TrayFlyout::None,
            flyout_hover: None,
            title_menu: None,
            alt_tab_until: 0,
            osd_text: [0; 64],
            osd_len: 0,
            osd_until: 0,
        }
    }

    /// Show a brief non-intrusive compositor toast/OSD pill above the dock.
    pub fn show_osd(&mut self, msg: &[u8]) {
        self.osd_text.fill(0);
        self.osd_len = sanitize_label(msg, &mut self.osd_text) as u8;
        self.osd_until = self.now_ns.saturating_add(OSD_NS);
        self.damage_launcher_output();
    }

    fn effective_dock_cfg(&self) -> DockConfig {
        if self.settings.dock_autohide {
            DockConfig { height: 0, margin_bottom: 0, work_gap: 0, ..self.dock_cfg }
        } else {
            self.dock_cfg
        }
    }

    fn dock_visible(&self) -> bool {
        !self.settings.dock_autohide || self.dock_revealed || self.flyout != TrayFlyout::None || self.launcher.open
    }

    fn damage_frame(&mut self, r: Rect) {
        self.damage.add(Rect::new(
            r.x.saturating_sub(SHADOW_MARGIN),
            r.y.saturating_sub(SHADOW_MARGIN),
            r.w.saturating_add((SHADOW_MARGIN * 2) as u32),
            r.h.saturating_add((SHADOW_MARGIN * 2) as u32),
        ));
    }

    fn sync_workspace_occupancy(&mut self) {
        let mut mask = 0u8;
        for w in self.windows.iter().flatten() {
            if w.workspace < WORKSPACE_COUNT {
                mask |= 1u8 << w.workspace;
            }
        }
        self.tray.workspace_occupied = mask;
    }

    /// Apply new settings: the theme, and chrome sized for the text (line height `line_h`,
    /// average character width `char_w`, both from the compositor's text engine).
    pub fn apply_settings(&mut self, settings: UiSettings, theme: Theme, line_h: u32, char_w: u32) {
        self.settings = settings;
        self.theme = theme;
        self.line_h = line_h.clamp(8, 96);
        self.char_w = char_w.clamp(4, 48);
        self.chrome = ChromeMetrics::for_line_height(self.line_h);
        self.dock_cfg = DockConfig::for_settings(self.line_h, settings.dock_compact);
        let work_dock = self.effective_dock_cfg();
        let gap = self.settings.window_gaps.pixels();
        // Snapped and maximized windows follow the new work area and window gap setting.
        let snapped: [Option<(u32, SnapState)>; MAX_WINDOWS] =
            core::array::from_fn(|i| self.windows[i].as_ref().filter(|w| w.snap != SnapState::Floating).map(|w| (w.id, w.snap)));
        for (id, snap) in snapped.into_iter().flatten() {
            let center = self.window(id).map(|w| Point::new(w.frame.x + w.frame.w as i32 / 2, w.frame.y + w.frame.h as i32 / 2));
            let Some(out) = center.and_then(|c| self.layout.output_at(c)) else { continue };
            let work = self.layout.work_area(out, work_dock);
            if let Some(w) = self.window_mut(id) {
                w.frame = snap.target_rect_gapped(work, gap);
            }
        }
        self.damage_all();
    }

    /// Re-fit pointer and all windows after outputs are added, removed, or change resolution.
    pub fn fit_windows_to_layout(&mut self) {
        let desk = self.layout.desktop_bounds();
        if desk.w > 0 && desk.h > 0 {
            let inside = |layout: &OutputLayout, p: Point| {
                layout.as_slice().iter().any(|o| o.online && o.bounds.contains_point(p))
            };
            if !inside(&self.layout, self.pointer) {
                self.pointer = Point::new(
                    self.pointer.x.clamp(desk.x, desk.x + desk.w as i32 - 1),
                    self.pointer.y.clamp(desk.y, desk.y + desk.h as i32 - 1),
                );
            }
            if !inside(&self.layout, self.pointer)
                && let Some(p) = self.layout.primary()
            {
                self.pointer = Point::new(p.bounds.x + p.bounds.w as i32 / 2, p.bounds.y + p.bounds.h as i32 / 2);
            }
        }
        let ids: [Option<u32>; MAX_WINDOWS] = core::array::from_fn(|i| self.windows[i].as_ref().map(|w| w.id));
        let chrome = self.chrome;
        let work_dock = self.effective_dock_cfg();
        let gap = self.settings.window_gaps.pixels();
        let min_w = chrome.min_client_w + chrome.border_w * 2;
        let min_h = chrome.min_client_h + chrome.title_h + chrome.border_w;
        for id in ids.into_iter().flatten() {
            let center = self.window(id).map(|w| Point::new(w.frame.x + w.frame.w as i32 / 2, w.frame.y + w.frame.h as i32 / 2));
            let Some(out) = center.and_then(|c| self.layout.output_at(c)).or_else(|| self.layout.primary()) else { continue };
            let work = self.layout.work_area(out, work_dock);
            if work.w == 0 || work.h == 0 {
                continue;
            }
            if let Some(w) = self.window_mut(id) {
                if w.snap != SnapState::Floating {
                    w.frame = w.snap.target_rect_gapped(work, gap);
                } else {
                    let nw = w.frame.w.min(work.w).max(min_w.min(work.w));
                    let nh = w.frame.h.min(work.h).max(min_h.min(work.h));
                    let max_x = work.x + work.w.saturating_sub(nw) as i32;
                    let max_y = work.y + work.h.saturating_sub(nh) as i32;
                    w.frame = Rect::new(w.frame.x.clamp(work.x, max_x), w.frame.y.clamp(work.y, max_y), nw, nh);
                    w.saved_floating = w.frame;
                }
            }
        }
        self.sync_cursor_kind();
        self.damage_all();
    }

    pub fn engage_lock(&mut self, mode: LockMode, reason: LockReason) {
        self.launcher.hide();
        self.perm_prompt.close();
        self.flyout = TrayFlyout::None;
        self.tray.active_flyout = 0;
        self.title_menu = None;
        self.alt_tab_until = 0;
        self.osd_until = 0;
        self.drag = DragOp::None;
        self.super_tap = false;
        self.lock.engage(mode, reason);
        self.cursor_kind = self.compute_cursor_kind();
        self.damage_all();
    }

    pub fn disengage_lock(&mut self) {
        self.lock.unlock();
        self.cursor_kind = self.compute_cursor_kind();
        self.damage_all();
    }

    pub fn open_perm_prompt(&mut self, request_id: u32, app_name: &[u8], app_title: &[u8], perm_mask: u32) {
        self.launcher.hide();
        self.flyout = TrayFlyout::None;
        self.tray.active_flyout = 0;
        self.title_menu = None;
        self.drag = DragOp::None;
        self.perm_prompt.open(request_id, app_name, app_title, perm_mask);
        self.sync_cursor_kind();
        self.damage_launcher_output();
    }

    fn activate_launch_target(&self, target: LaunchTarget) -> WmAction {
        match target {
            LaunchTarget::App { owner, app } => WmAction::Launch { owner, app },
            LaunchTarget::File { index } => match self.launcher.fs_entry(index) {
                Some(e) => WmAction::OpenPath { path: e.path, len: e.path_len, is_dir: e.is_dir },
                None => WmAction::None,
            },
            LaunchTarget::Setting(s) => WmAction::Setting(s),
            LaunchTarget::Power(p) => WmAction::Power(p),
            LaunchTarget::Calc(val) => {
                let mut raw = [0u8; 32];
                let full = crate::launcher::fmt_calc_result(val, &mut raw);
                // Strip leading "= " so pasting gives the clean number.
                let mut text = [0u8; 32];
                let slice = if full > 2 { &raw[2..full] } else { &raw[..full] };
                text[..slice.len()].copy_from_slice(slice);
                WmAction::CopyText { text, len: slice.len() as u8 }
            }
        }
    }

    pub fn toggle_launcher(&mut self) {
        if self.lock.active || self.perm_prompt.active {
            return;
        }
        self.flyout = TrayFlyout::None;
        self.tray.active_flyout = 0;
        self.title_menu = None;
        if self.launcher.open {
            self.launcher.hide();
        } else {
            self.launcher.show(self.now_ns);
            self.drag = DragOp::None;
        }
        self.sync_cursor_kind();
        self.damage_launcher_output();
    }

    /// Determine the context-aware minimal cursor shape for the current pointer position and state.
    pub fn compute_cursor_kind(&self) -> CursorKind {
        let p = self.pointer;
        if self.lock.active {
            if let Some(prim) = self.layout.primary()
                && prim.bounds.contains_point(p)
            {
                let local = Point::new(p.x - prim.bounds.x, p.y - prim.bounds.y);
                return self.lock.cursor_at(local, prim.bounds.w, prim.bounds.h, self.line_h);
            }
            return CursorKind::Default;
        }
        if self.perm_prompt.active {
            if let Some(prim) = self.layout.primary()
                && prim.bounds.contains_point(p)
            {
                let local = Point::new(p.x - prim.bounds.x, p.y - prim.bounds.y);
                return self.perm_prompt.cursor_at(local, prim.bounds.w, prim.bounds.h, self.line_h);
            }
            return CursorKind::Default;
        }
        if self.launcher.open {
            if let Some(prim) = self.layout.primary()
                && prim.bounds.contains_point(p)
            {
                let local = Point::new(p.x - prim.bounds.x, p.y - prim.bounds.y);
                let rects = self.launcher.rects(prim.bounds.w, prim.bounds.h, self.line_h);
                if rects.field.contains_point(local) {
                    return CursorKind::Text;
                }
                if rects.rows[..rects.n].iter().any(|r| r.contains_point(local))
                    || self.launcher.hit_power(&rects, local).is_some()
                {
                    return CursorKind::Pointer;
                }
            }
            return CursorKind::Default;
        }
        match self.drag {
            DragOp::Move { .. } => return CursorKind::Move,
            DragOp::Resize { edge, .. } => return edge.cursor_kind(),
            DragOp::None => {}
        }
        if self.title_menu.is_some() {
            return CursorKind::Pointer;
        }
        if self.flyout != TrayFlyout::None
            && let Some(prim) = self.layout.primary()
            && prim.bounds.contains_point(p)
        {
            let local = Point::new(p.x - prim.bounds.x, p.y - prim.bounds.y);
            if self.flyout_rect(prim).contains_point(local) {
                return CursorKind::Pointer;
            }
        }
        if self.dock_visible()
            && let Some(prim) = self.layout.primary()
            && prim.bounds.contains_point(p)
        {
            let local = Point::new(p.x - prim.bounds.x, p.y - prim.bounds.y);
            let dl = self.dock_layout_for(prim);
            if matches!(
                dl.hit_test(local),
                DockHit::Launcher
                    | DockHit::Pinned(..)
                    | DockHit::Window(_)
                    | DockHit::Workspace(_)
                    | DockHit::NetStatus
                    | DockHit::AudioStatus
                    | DockHit::Clock
            ) {
                return CursorKind::Pointer;
            }
        }
        if let Some(wid) = self.window_at(p)
            && let Some(w) = self.window(wid)
        {
            return match w.hit_test(p, self.chrome) {
                WinHit::Resize(edge) => edge.cursor_kind(),
                WinHit::BtnClose | WinHit::BtnMinimize | WinHit::BtnMaximize => CursorKind::Pointer,
                WinHit::TitleBar | WinHit::Client | WinHit::None => CursorKind::Default,
            };
        }
        CursorKind::Default
    }

    /// Recompute `self.cursor_kind`, damaging both old and new software cursor rects if it changed.
    pub fn sync_cursor_kind(&mut self) {
        let next = self.compute_cursor_kind();
        if next != self.cursor_kind {
            if self.layout.output_at(self.pointer).is_some_and(|o| !o.hw_cursor) {
                self.damage.add(self.cursor_kind.bounds_at(self.pointer));
                self.damage.add(next.bounds_at(self.pointer));
            }
            self.cursor_kind = next;
        }
    }

    fn damage_launcher_output(&mut self) {
        if let Some(p) = self.layout.primary() {
            self.damage.add(p.bounds);
        }
    }

    /// An animation or transient HUD timer is running (the compositor keeps drawing frames).
    pub fn animating(&self) -> bool {
        if self.alt_tab_until > 0 && self.now_ns >= self.alt_tab_until {
            return true;
        }
        if self.osd_until > 0 && self.now_ns >= self.osd_until {
            return true;
        }
        if self.settings.reduce_motion {
            return false;
        }
        let since = |t: u64| self.now_ns.saturating_sub(t) < OPEN_NS;
        (self.launcher.open && since(self.launcher.opened_at))
            || (matches!(self.drag, DragOp::Move { snap_preview: Some(_), .. }) && since(self.snap_since))
    }

    /// Damage what animates or expired this frame.
    pub fn tick(&mut self) {
        if self.alt_tab_until > 0 && self.now_ns >= self.alt_tab_until {
            self.alt_tab_until = 0;
            self.damage_launcher_output();
        }
        if self.osd_until > 0 && self.now_ns >= self.osd_until {
            self.osd_until = 0;
            self.osd_len = 0;
            self.damage_launcher_output();
        }
        if self.settings.reduce_motion {
            return;
        }
        let since = |t: u64| self.now_ns.saturating_sub(t) < OPEN_NS;
        if self.launcher.open && since(self.launcher.opened_at) {
            if let Some(p) = self.layout.primary() {
                let r = self.launcher.rects(p.bounds.w, p.bounds.h, self.line_h).panel;
                self.damage.add(Rect::new(p.bounds.x + r.x - 16, p.bounds.y + r.y - 16, r.w + 32, r.h + 48));
            }
        } else if let DragOp::Move { snap_preview: Some(s), .. } = self.drag
            && since(self.snap_since)
            && let Some(out) = self.layout.output_at(self.pointer)
        {
            let work = self.layout.work_area(out, self.effective_dock_cfg());
            self.damage.add(s.target_rect_gapped(work, self.settings.window_gaps.pixels()));
        }
    }

    /// 0-255 progress of an animation that started at `since`.
    fn progress(&self, since: u64) -> u32 {
        if self.settings.reduce_motion {
            return 255;
        }
        (self.now_ns.saturating_sub(since).min(OPEN_NS) * 255 / OPEN_NS) as u32
    }

    /// Register program `owner`'s launcher entry.
    pub fn register_app(&mut self, owner: u32, app: u8, label: &[u8], identity: &[u8], trust: TrustTier) -> bool {
        self.register_app_ex(owner, app, label, identity, trust, false)
    }

    /// Register program `owner`'s launcher entry, optionally pinned to the floating dock.
    pub fn register_app_ex(
        &mut self,
        owner: u32,
        app: u8,
        label: &[u8],
        identity: &[u8],
        trust: TrustTier,
        pinned: bool,
    ) -> bool {
        let ok = self.launcher.register_ex(owner, app, label, identity, trust, pinned);
        if ok {
            if self.launcher.open {
                self.damage_launcher_output();
            }
            self.damage_dock();
        }
        ok
    }

    /// Pin or unpin an existing registered app on the floating dock.
    pub fn set_app_pinned(&mut self, owner: u32, app: u8, pinned: bool) -> bool {
        let changed = self.launcher.set_pinned(owner, app, pinned);
        if changed {
            self.damage_dock();
            if self.launcher.open {
                self.damage_launcher_output();
            }
        }
        changed
    }

    pub fn damage_all(&mut self) {
        let bb = self.layout.desktop_bounds();
        self.damage.add(bb);
    }

    pub fn damage_dock(&mut self) {
        if let Some(p) = self.layout.primary() {
            let dl = self.dock_layout_for(p);
            // Include shadow and floating tooltip band above the dock bar.
            let band = Rect::new(
                dl.bar.x - 16,
                dl.bar.y - 36,
                dl.bar.w + 32,
                dl.bar.h + 52,
            );
            self.damage.add(band.translate(p.bounds.x, p.bounds.y));
        }
    }

    pub fn window_count(&self) -> usize {
        self.windows.iter().filter(|w| w.is_some()).count()
    }

    /// Every window (any workspace, minimized or not), in slot order.
    pub fn windows(&self) -> impl Iterator<Item = &Window> {
        self.windows.iter().flatten()
    }

    /// Windows owned by client `owner`.
    pub fn owner_window_count(&self, owner: u32) -> usize {
        self.windows().filter(|w| w.owner == owner).count()
    }

    pub fn window(&self, id: u32) -> Option<&Window> {
        self.windows.iter().flatten().find(|w| w.id == id)
    }

    pub(crate) fn window_mut(&mut self, id: u32) -> Option<&mut Window> {
        self.windows.iter_mut().flatten().find(|w| w.id == id)
    }

    /// Strict ownership check: only the owning client may modify or destroy `window_id`.
    pub fn is_owner(&self, owner: u32, window_id: u32) -> bool {
        self.window(window_id).is_some_and(|w| w.owner == owner)
    }

    /// Create a new floating window owned exclusively by `owner` with `init`-verified `identity`/`trust`.
    #[allow(clippy::too_many_arguments)]
    pub fn create_window(
        &mut self,
        owner: u32,
        identity: &[u8],
        trust: TrustTier,
        client_w: u32,
        client_h: u32,
        flags: u32,
        title: &[u8],
    ) -> Option<u32> {
        let slot = self.windows.iter().position(Option::is_none)?;
        let id = self.next_win_id;
        self.next_win_id = self.next_win_id.wrapping_add(1).max(1);
        let z = self.next_z;
        self.next_z = self.next_z.wrapping_add(1);

        let prim = self.layout.primary().unwrap_or(Output {
            adapter_id: 0,
            bounds: Rect::new(0, 0, 1024, 768),
            refresh_mhz: 60_000,
            scale: 100,
            hw_cursor: false,
            primary: true,
            online: true,
        });
        let work = self.layout.work_area(prim, self.dock_cfg);
        let (fw, fh) = Window::frame_size_for_client(client_w, client_h, flags, self.chrome);
        let fw = fw.min(work.w.max(self.chrome.min_client_w));
        let fh = fh.min(work.h.max(self.chrome.min_client_h));

        let step = (self.cascade_step % 6) * 28;
        self.cascade_step = self.cascade_step.wrapping_add(1);
        let max_x = work.x + work.w.saturating_sub(fw) as i32;
        let max_y = work.y + work.h.saturating_sub(fh) as i32;
        let fx = (work.x + 48 + step).clamp(work.x, max_x.max(work.x));
        let fy = (work.y + 36 + step).clamp(work.y, max_y.max(work.y));
        let frame = Rect::new(fx, fy, fw, fh);

        let mut id_buf = [0u8; MAX_IDENTITY_BYTES];
        let id_len = sanitize_label(identity, &mut id_buf) as u8;
        let mut title_buf = [0u8; MAX_TITLE_BYTES];
        let title_len = sanitize_label(title, &mut title_buf) as u8;

        self.windows[slot] = Some(Window {
            id,
            owner,
            identity: id_buf,
            identity_len: id_len,
            trust,
            title: title_buf,
            title_len,
            workspace: self.active_workspace,
            flags,
            frame,
            saved_floating: frame,
            snap: SnapState::Floating,
            minimized: false,
            mapped: true,
            z_order: z,
        });
        self.focused = Some(id);
        self.sync_workspace_occupancy();
        self.damage_frame(frame);
        self.damage_dock();
        Some(id)
    }

    /// Update only the app-supplied title (never alters verified `identity` or `trust`).
    pub fn set_title(&mut self, owner: u32, window_id: u32, title: &[u8]) -> bool {
        let chrome = self.chrome;
        let Some(w) = self.window_mut(window_id) else {
            return false;
        };
        if w.owner != owner {
            return false;
        }
        w.title.fill(0);
        w.title_len = sanitize_label(title, &mut w.title) as u8;
        let title_bar = Rect::new(w.frame.x, w.frame.y, w.frame.w, chrome.title_h);
        self.damage.add(title_bar);
        self.damage_dock();
        true
    }

    /// Record client surface damage (clipped strictly to the window's own client rect!).
    pub fn commit_damage(&mut self, owner: u32, window_id: u32, local_rects: &[Rect]) -> bool {
        let chrome = self.chrome;
        let active_ws = self.active_workspace;
        let Some(w) = self.window(window_id) else {
            return false;
        };
        if w.owner != owner {
            return false;
        }
        if self.lock.active || w.minimized || w.workspace != active_ws {
            return true;
        }
        let client = w.client_rect(chrome);
        if local_rects.is_empty() {
            self.damage.add(client);
        } else {
            for &r in local_rects {
                let global = r.translate(client.x, client.y);
                self.damage.add_clipped(global, client);
            }
        }
        true
    }

    /// Destroy a window owned by `owner`.
    pub fn destroy_window(&mut self, owner: u32, window_id: u32) -> bool {
        let Some(pos) = self.windows.iter().position(|slot| slot.as_ref().is_some_and(|w| w.id == window_id && w.owner == owner)) else {
            return false;
        };
        if let Some(w) = self.windows[pos].take() {
            self.damage_frame(w.frame);
        }
        if self.focused == Some(window_id) {
            self.focused = self.top_visible_window();
        }
        if self.hovered == Some(window_id) {
            self.hovered = None;
        }
        if self.title_menu.is_some_and(|m| m.window_id == window_id) {
            self.title_menu = None;
            self.damage_all();
        }
        if matches!(self.drag, DragOp::Move { window_id: wid, .. } | DragOp::Resize { window_id: wid, .. } if wid == window_id) {
            self.drag = DragOp::None;
        }
        self.sync_workspace_occupancy();
        self.damage_dock();
        true
    }

    /// Destroy all windows belonging to a disconnected client.
    pub fn remove_client(&mut self, owner: u32) {
        let removed_pinned = self.launcher.remove_owner(owner);
        let mut removed = false;
        for i in 0..MAX_WINDOWS {
            if self.windows[i].as_ref().is_some_and(|w| w.owner == owner)
                && let Some(w) = self.windows[i].take()
            {
                self.damage_frame(w.frame);
                if self.focused == Some(w.id) {
                    self.focused = None;
                }
                if self.hovered == Some(w.id) {
                    self.hovered = None;
                }
                if matches!(self.drag, DragOp::Move { window_id: wid, .. } | DragOp::Resize { window_id: wid, .. } if wid == w.id) {
                    self.drag = DragOp::None;
                }
                removed = true;
            }
        }
        if removed {
            if self.focused.is_none() {
                self.focused = self.top_visible_window();
            }
            self.sync_workspace_occupancy();
            self.damage_dock();
        } else if removed_pinned {
            self.damage_dock();
        }
    }

    /// Raise and focus a window (restoring it if minimized, switching to its workspace).
    pub fn focus_window(&mut self, window_id: u32) -> Option<(u32, u32)> {
        let old_focused = self.focused;
        let z = self.next_z;
        self.next_z = self.next_z.wrapping_add(1);
        let (owner, frame, ws) = {
            let w = self.window_mut(window_id)?;
            w.minimized = false;
            w.z_order = z;
            (w.owner, w.frame, w.workspace)
        };
        if ws != self.active_workspace {
            self.switch_workspace(ws);
        }
        if let Some(old_id) = old_focused
            && old_id != window_id
            && let Some(ow) = self.window(old_id)
        {
            self.damage_frame(ow.frame);
        }
        self.focused = Some(window_id);
        self.damage_frame(frame);
        self.damage_dock();
        Some((owner, window_id))
    }

    pub fn minimize_window(&mut self, window_id: u32) -> Option<(u32, u32)> {
        let (owner, frame) = {
            let w = self.window_mut(window_id)?;
            w.minimized = true;
            (w.owner, w.frame)
        };
        self.damage_frame(frame);
        if self.focused == Some(window_id) {
            self.focused = self.top_visible_window();
        }
        self.damage_dock();
        Some((owner, window_id))
    }

    /// Apply a snap/tiling state (or toggle back to floating if already in that state).
    pub fn snap_window(&mut self, window_id: u32, snap: SnapState) -> Option<(u32, u32)> {
        let output = {
            let w = self.window(window_id)?;
            let center = Point::new(w.frame.x + (w.frame.w as i32) / 2, w.frame.y + (w.frame.h as i32) / 2);
            self.layout.output_at(center)?
        };
        let work = self.layout.work_area(output, self.effective_dock_cfg());
        let gap = self.settings.window_gaps.pixels();
        let w = self.window_mut(window_id)?;
        let old_frame = w.frame;
        if snap == SnapState::Floating || w.snap == snap {
            w.snap = SnapState::Floating;
            w.frame = w.saved_floating;
        } else {
            if w.snap == SnapState::Floating {
                w.saved_floating = w.frame;
            }
            w.snap = snap;
            w.frame = snap.target_rect_gapped(work, gap);
        }
        let owner = w.owner;
        let new_frame = w.frame;
        self.damage_frame(old_frame);
        self.damage_frame(new_frame);
        Some((owner, window_id))
    }

    pub fn switch_workspace(&mut self, ws: u8) {
        if ws >= WORKSPACE_COUNT || ws == self.active_workspace {
            return;
        }
        self.active_workspace = ws;
        self.tray.active_workspace = ws;
        self.drag = DragOp::None;
        self.title_menu = None;
        self.focused = self.top_visible_window();
        self.damage_all();
    }

    pub fn move_window_to_workspace(&mut self, window_id: u32, ws: u8) -> bool {
        if ws >= WORKSPACE_COUNT {
            return false;
        }
        let Some(w) = self.window_mut(window_id) else {
            return false;
        };
        let old = w.frame;
        w.workspace = ws;
        self.damage_frame(old);
        if ws != self.active_workspace && self.focused == Some(window_id) {
            self.focused = self.top_visible_window();
        }
        self.sync_workspace_occupancy();
        self.damage_dock();
        true
    }

    /// Cycle focus through visible windows on the active workspace (`Alt+Tab`).
    pub fn cycle_focus(&mut self) -> Option<(u32, u32)> {
        let mut ids = [0u32; MAX_WINDOWS];
        let mut n = 0usize;
        for w in self.windows.iter().flatten() {
            if w.workspace == self.active_workspace && !w.minimized {
                ids[n] = w.id;
                n += 1;
            }
        }
        if n == 0 {
            return None;
        }
        // Sort by z_order descending.
        for i in 0..n {
            for j in (i + 1)..n {
                let zi = self.window(ids[i]).map_or(0, |w| w.z_order);
                let zj = self.window(ids[j]).map_or(0, |w| w.z_order);
                if zj > zi {
                    ids.swap(i, j);
                }
            }
        }
        let next = if n >= 2 && self.focused == Some(ids[0]) { ids[1] } else { ids[0] };
        self.focus_window(next)
    }

    pub fn top_visible_window(&self) -> Option<u32> {
        self.windows
            .iter()
            .flatten()
            .filter(|w| w.workspace == self.active_workspace && !w.minimized)
            .max_by_key(|w| w.z_order)
            .map(|w| w.id)
    }

    /// Find topmost visible window containing desktop point `p`.
    pub fn window_at(&self, p: Point) -> Option<u32> {
        self.windows
            .iter()
            .flatten()
            .filter(|w| w.workspace == self.active_workspace && !w.minimized && w.frame.contains_point(p))
            .max_by_key(|w| w.z_order)
            .map(|w| w.id)
    }

    /// Handle a keyboard event (`key_val` from `libd::proto::key`, `pressed`).
    /// Intercepts WM shortcuts (`Super+*`, `Alt+Tab`, `Ctrl+Alt+Esc`) and routes all other keys
    /// strictly to the currently focused window (or drops them if no window is focused).
    pub fn handle_key(&mut self, key_val: u32, pressed: bool) -> WmAction {
        const SHIFT: u32 = 1 << 16;
        const CTRL: u32 = 1 << 17;
        const ALT: u32 = 1 << 18;
        const SUPER: u32 = 1 << 19;
        const UP: u32 = 0x101;
        const DOWN: u32 = 0x102;
        const LEFT: u32 = 0x103;
        const RIGHT: u32 = 0x104;

        let base = key_val & 0xFFFF;
        let has_super = (key_val & SUPER) != 0;
        let has_alt = (key_val & ALT) != 0;
        let has_ctrl = (key_val & CTRL) != 0;
        let has_shift = (key_val & SHIFT) != 0;

        // 1. Lock / login screen has absolute priority: blocks Super, launcher, clients, and ExitSession!
        if self.lock.active {
            self.super_tap = false;
            return match self.lock.key(key_val, pressed) {
                LockOutcome::None => WmAction::None,
                LockOutcome::Changed => {
                    self.damage_launcher_output();
                    WmAction::None
                }
                LockOutcome::Submit { identity_id } => {
                    self.damage_launcher_output();
                    WmAction::UnlockAttempt { identity_id }
                }
                LockOutcome::CycleKeyboard => {
                    self.damage_launcher_output();
                    WmAction::CycleKeyboard
                }
                LockOutcome::Power(act) => WmAction::Power(act),
            };
        }

        // 2. Unforgeable compositor permission prompt modal: blocks client key delivery.
        if self.perm_prompt.active {
            self.super_tap = false;
            if pressed && base == 0x1B && (has_super || (has_ctrl && has_alt)) {
                self.perm_prompt.close();
                self.damage_launcher_output();
                return WmAction::ExitSession;
            }
            return match self.perm_prompt.key(base, pressed) {
                PermOutcome::None => WmAction::None,
                PermOutcome::Changed => {
                    self.damage_launcher_output();
                    WmAction::None
                }
                PermOutcome::Decided { request_id, choice } => {
                    self.damage_launcher_output();
                    WmAction::PermPromptResult { request_id, choice }
                }
            };
        }

        // Super alone: a tap (down and up with nothing between) opens or closes the launcher.
        // It is the window manager's key: programs never see it.
        if base == KEY_META {
            if pressed {
                self.super_tap = true;
            } else if core::mem::take(&mut self.super_tap) {
                self.toggle_launcher();
            }
            return WmAction::None;
        }
        if pressed {
            self.super_tap = false;
        }
        if pressed && base == KEY_F1 && has_alt && !has_ctrl {
            self.toggle_launcher();
            return WmAction::None;
        }
        if self.launcher.open {
            if !pressed {
                return WmAction::None;
            }
            if base == 0x1B && (has_super || (has_ctrl && has_alt)) {
                self.launcher.hide();
                return WmAction::ExitSession;
            }
            let outcome = self.launcher.key(base);
            self.damage_launcher_output();
            return match outcome {
                Outcome::Changed => WmAction::None,
                Outcome::Close => {
                    self.launcher.hide();
                    WmAction::None
                }
                Outcome::Activate(t) => {
                    let act = self.activate_launch_target(t);
                    self.launcher.hide();
                    act
                }
            };
        }

        if pressed {
            // Exit GUI session back to shell: Super+Esc or Ctrl+Alt+Esc.
            if base == 0x1B && (has_super || (has_ctrl && has_alt)) {
                return WmAction::ExitSession;
            }
            // Lock session: Super+L or Ctrl+Alt+L.
            if (base == u32::from(b'l') || base == u32::from(b'L')) && (has_super || (has_ctrl && has_alt)) {
                return WmAction::LockSession;
            }
            // Dismiss open tray flyout or titlebar menu on Escape.
            if base == 0x1B && !has_super && !has_ctrl && !has_alt && (self.flyout != TrayFlyout::None || self.title_menu.is_some()) {
                self.flyout = TrayFlyout::None;
                self.tray.active_flyout = 0;
                self.title_menu = None;
                self.damage_all();
                return WmAction::None;
            }
            // Alt+Tab window switcher with visual HUD.
            if has_alt && !has_ctrl && !has_super && base == u32::from(b'\t') {
                if let Some((owner, wid)) = self.cycle_focus() {
                    if self.now_ns > 0 {
                        self.alt_tab_until = self.now_ns.saturating_add(ALT_TAB_HUD_NS);
                    }
                    self.damage_launcher_output();
                    return WmAction::Configure { owner, window_id: wid };
                }
                return WmAction::None;
            }
            if has_super {
                // Workspaces: Super+1..4 switch, Super+Shift+1..4 move focused window.
                if (u32::from(b'1')..=u32::from(b'4')).contains(&base) {
                    let ws = (base - u32::from(b'1')) as u8;
                    if has_shift {
                        if let Some(wid) = self.focused {
                            self.move_window_to_workspace(wid, ws);
                        }
                    } else {
                        self.switch_workspace(ws);
                    }
                    return WmAction::None;
                }
                // Close focused window: Super+Q.
                if base == u32::from(b'q') || base == u32::from(b'Q') {
                    if let Some(wid) = self.focused
                        && let Some(w) = self.window(wid)
                    {
                        return WmAction::RequestClose { owner: w.owner, window_id: wid };
                    }
                    return WmAction::None;
                }
                // Hybrid snapping / tiling shortcuts: Super+Arrows (halves/max/restore) & Super+Shift+Arrows (quarters).
                if let Some(wid) = self.focused {
                    let snap = match (base, has_shift) {
                        (LEFT, false) => Some(SnapState::LeftHalf),
                        (RIGHT, false) => Some(SnapState::RightHalf),
                        (UP, false) => Some(SnapState::Maximized),
                        (DOWN, false) => Some(SnapState::Floating),
                        (LEFT, true) => Some(SnapState::TopLeft),
                        (RIGHT, true) => Some(SnapState::TopRight),
                        (UP, true) => Some(SnapState::BottomLeft),
                        (DOWN, true) => Some(SnapState::BottomRight),
                        _ => None,
                    };
                    if let Some(s) = snap {
                        if let Some((owner, wid)) = self.snap_window(wid, s) {
                            return WmAction::Configure { owner, window_id: wid };
                        }
                        return WmAction::None;
                    }
                }
                return WmAction::None;
            }
        }

        // Strict focus isolation: deliver key ONLY to the focused window on the active workspace.
        if let Some(wid) = self.focused
            && let Some(w) = self.window(wid)
            && w.workspace == self.active_workspace
            && !w.minimized
        {
            return WmAction::DeliverKey { owner: w.owner, window_id: wid };
        }
        WmAction::None
    }

    /// Handle pointer movement/buttons/wheel (either relative `(dx, dy)` or absolute `abs`).
    pub fn handle_pointer(&mut self, dx: i32, dy: i32, abs: Option<Point>, buttons: u8) -> WmAction {
        let old_ptr = self.pointer;
        let old_kind = self.cursor_kind;
        let next = match abs {
            Some(p) => self.layout.clamp_point(p),
            None => self.layout.clamp_point(Point::new(old_ptr.x.saturating_add(dx), old_ptr.y.saturating_add(dy))),
        };
        let moved = next != old_ptr;
        if moved {
            // Damage old software-cursor rect on outputs lacking hardware cursor.
            if self.layout.output_at(old_ptr).is_some_and(|o| !o.hw_cursor) {
                self.damage.add(old_kind.bounds_at(old_ptr));
            }
            self.pointer = next;
        }
        let action = self.handle_pointer_inner(next, buttons);
        self.sync_cursor_kind();
        if moved && self.layout.output_at(next).is_some_and(|o| !o.hw_cursor) {
            self.damage.add(self.cursor_kind.bounds_at(next));
        }
        action
    }

    fn handle_pointer_inner(&mut self, next: Point, buttons: u8) -> WmAction {
        let prev_buttons = self.buttons;
        self.buttons = buttons;
        let left_pressed = (buttons & 1) != 0 && (prev_buttons & 1) == 0;
        let left_released = (buttons & 1) == 0 && (prev_buttons & 1) != 0;
        let right_pressed = (buttons & 2) != 0 && (prev_buttons & 2) == 0;

        // 1. Lock screen: traps all pointer input; zero delivery to dock or clients.
        if self.lock.active {
            if let Some(prim) = self.layout.primary()
                && prim.bounds.contains_point(next)
            {
                let local = Point::new(next.x - prim.bounds.x, next.y - prim.bounds.y);
                match self.lock.pointer(local, left_pressed, prim.bounds.w, prim.bounds.h, self.line_h) {
                    LockOutcome::None => {}
                    LockOutcome::Changed => self.damage_launcher_output(),
                    LockOutcome::Submit { identity_id } => {
                        self.damage_launcher_output();
                        return WmAction::UnlockAttempt { identity_id };
                    }
                    LockOutcome::CycleKeyboard => {
                        self.damage_launcher_output();
                        return WmAction::CycleKeyboard;
                    }
                    LockOutcome::Power(act) => return WmAction::Power(act),
                }
            }
            return WmAction::None;
        }

        // 2. Permission prompt modal: traps pointer input until answered.
        if self.perm_prompt.active {
            if let Some(prim) = self.layout.primary()
                && prim.bounds.contains_point(next)
            {
                let local = Point::new(next.x - prim.bounds.x, next.y - prim.bounds.y);
                match self.perm_prompt.pointer(local, left_pressed, prim.bounds.w, prim.bounds.h, self.line_h) {
                    PermOutcome::None => {}
                    PermOutcome::Changed => self.damage_launcher_output(),
                    PermOutcome::Decided { request_id, choice } => {
                        self.damage_launcher_output();
                        return WmAction::PermPromptResult { request_id, choice };
                    }
                }
            }
            return WmAction::None;
        }

        // The open launcher is modal: the pointer selects and opens its rows, a click elsewhere
        // closes it, and nothing reaches the windows meanwhile.
        if self.launcher.open {
            let Some(prim) = self.layout.primary() else { return WmAction::None };
            let local = Point::new(next.x - prim.bounds.x, next.y - prim.bounds.y);
            let rects = self.launcher.rects(prim.bounds.w, prim.bounds.h, self.line_h);
            let phit = self.launcher.hit_power(&rects, local);
            if self.launcher.power_hover != phit {
                self.launcher.power_hover = phit;
                self.damage.add(rects.panel.translate(prim.bounds.x, prim.bounds.y));
            }
            if let Some(ph) = phit {
                if left_pressed {
                    match ph {
                        PowerHit::Toggle => {
                            self.launcher.power_open = !self.launcher.power_open;
                            self.damage.add(rects.panel.translate(prim.bounds.x, prim.bounds.y));
                        }
                        PowerHit::Action(act) => {
                            self.launcher.hide();
                            self.damage.add(prim.bounds);
                            return WmAction::Power(act);
                        }
                    }
                }
                return WmAction::None;
            }
            let (inside, hit) = self.launcher.hit(&rects, local);
            if let Some((idx, target)) = hit {
                if self.launcher.sel != idx {
                    self.launcher.sel = idx;
                    self.damage.add(rects.panel.translate(prim.bounds.x, prim.bounds.y));
                }
                if left_pressed {
                    let act = self.activate_launch_target(target);
                    self.launcher.hide();
                    self.damage.add(prim.bounds);
                    return act;
                } else if right_pressed
                    && let LaunchTarget::App { owner, app } = target
                    && let Some(pinned) = self.launcher.toggle_pinned(owner, app)
                {
                    self.damage_dock();
                    self.damage_launcher_output();
                    return WmAction::SetAppPinned { owner, app, pinned };
                }
            } else if left_pressed && !inside {
                self.launcher.hide();
                self.damage.add(prim.bounds);
            }
            return WmAction::None;
        }

        // Active drag completion on button release.
        if left_released {
            match self.drag {
                DragOp::Move { window_id, snap_preview, .. } => {
                    self.drag = DragOp::None;
                    self.damage_all();
                    if let Some(s) = snap_preview
                        && let Some((owner, wid)) = self.snap_window(window_id, s)
                    {
                        return WmAction::Configure { owner, window_id: wid };
                    }
                    return WmAction::None;
                }
                DragOp::Resize { window_id, .. } => {
                    self.drag = DragOp::None;
                    if let Some(w) = self.window(window_id) {
                        return WmAction::Configure { owner: w.owner, window_id };
                    }
                    return WmAction::None;
                }
                DragOp::None => {}
            }
        }

        // Active drag motion.
        if (buttons & 1) != 0 {
            match self.drag {
                DragOp::Move { window_id, grab_dx, grab_dy, snap_preview: old_snap } => {
                    let preview = self.detect_edge_snap(next);
                    let mut eff_dx = grab_dx;
                    let mut unsnapped = false;
                    if let Some(w) = self.window_mut(window_id) {
                        let old = w.frame;
                        if w.snap != SnapState::Floating {
                            let old_w = w.frame.w.max(1);
                            w.snap = SnapState::Floating;
                            w.frame.w = w.saved_floating.w;
                            w.frame.h = w.saved_floating.h;
                            // Keep grab anchor proportional so unsnapping never jumps away from the cursor.
                            eff_dx = ((i64::from(grab_dx) * i64::from(w.frame.w)) / i64::from(old_w))
                                .clamp(12, i64::from(w.frame.w.saturating_sub(24).max(12))) as i32;
                            unsnapped = true;
                        }
                        w.frame.x = next.x.saturating_sub(eff_dx);
                        w.frame.y = next.y.saturating_sub(grab_dy);
                        w.saved_floating = w.frame;
                        let new = w.frame;
                        self.damage_frame(old);
                        self.damage_frame(new);
                    }
                    if unsnapped || preview != old_snap {
                        if preview != old_snap {
                            self.damage_all();
                            self.snap_since = self.now_ns;
                        }
                        self.drag = DragOp::Move { window_id, grab_dx: eff_dx, grab_dy, snap_preview: preview };
                    }
                    return WmAction::None;
                }
                DragOp::Resize { window_id, edge, start_ptr, start_frame } => {
                    let chrome = self.chrome;
                    if let Some(w) = self.window_mut(window_id) {
                        let old = w.frame;
                        let ddx = next.x - start_ptr.x;
                        let ddy = next.y - start_ptr.y;
                        let min_w = chrome.min_client_w + chrome.border_w * 2;
                        let min_h = chrome.min_client_h + chrome.title_h + chrome.border_w;
                        let mut nf = start_frame;
                        if edge.right {
                            nf.w = (i64::from(start_frame.w) + i64::from(ddx)).max(i64::from(min_w)) as u32;
                        }
                        if edge.bottom {
                            nf.h = (i64::from(start_frame.h) + i64::from(ddy)).max(i64::from(min_h)) as u32;
                        }
                        if edge.left {
                            let new_w = (i64::from(start_frame.w) - i64::from(ddx)).max(i64::from(min_w)) as u32;
                            nf.x = start_frame.x + (start_frame.w as i32 - new_w as i32);
                            nf.w = new_w;
                        }
                        if edge.top {
                            let new_h = (i64::from(start_frame.h) - i64::from(ddy)).max(i64::from(min_h)) as u32;
                            nf.y = start_frame.y + (start_frame.h as i32 - new_h as i32);
                            nf.h = new_h;
                        }
                        w.snap = SnapState::Floating;
                        w.frame = nf;
                        w.saved_floating = nf;
                        self.damage_frame(old);
                        self.damage_frame(nf);
                    }
                    return WmAction::None;
                }
                DragOp::None => {}
            }
        }

        // Right-click titlebar context menu takes priority over windows/dock while open.
        if let Some(mut menu) = self.title_menu {
            let mrect = self.title_menu_rect(menu);
            if mrect.contains_point(next) {
                let row_h = (self.line_h + 12).max(26) as i32;
                let idx = ((next.y - mrect.y - 6).max(0) / row_h) as usize;
                let idx = idx.min(6);
                if menu.hover != Some(idx) {
                    menu.hover = Some(idx);
                    self.title_menu = Some(menu);
                    self.damage_frame(mrect);
                }
                if left_pressed {
                    self.title_menu = None;
                    self.damage_frame(mrect);
                    let wid = menu.window_id;
                    return match idx {
                        0 => self.minimize_window(wid).map_or(WmAction::None, |(o, id)| WmAction::Configure { owner: o, window_id: id }),
                        1 => self.snap_window(wid, SnapState::Maximized).map_or(WmAction::None, |(o, id)| WmAction::Configure { owner: o, window_id: id }),
                        2..=5 => {
                            self.move_window_to_workspace(wid, (idx - 2) as u8);
                            WmAction::None
                        }
                        _ => self.window(wid).map_or(WmAction::None, |w| WmAction::RequestClose { owner: w.owner, window_id: wid }),
                    };
                }
                return WmAction::None;
            } else if left_pressed || right_pressed {
                self.title_menu = None;
                self.damage_frame(mrect);
            } else if menu.hover.is_some() {
                menu.hover = None;
                self.title_menu = Some(menu);
                self.damage_frame(mrect);
            }
        }

        // Active tray flyout (Audio / Network / Clock) above the dock.
        if self.flyout != TrayFlyout::None
            && let Some(prim) = self.layout.primary()
            && prim.bounds.contains_point(next)
        {
            let local = Point::new(next.x - prim.bounds.x, next.y - prim.bounds.y);
            let fr = self.flyout_rect(prim);
            if fr.contains_point(local) {
                return self.handle_flyout_pointer(local, fr, buttons, left_pressed);
            } else if left_pressed || right_pressed {
                let dl = self.dock_layout_for(prim);
                let dhit = dl.hit_test(local);
                if !matches!(dhit, DockHit::AudioStatus | DockHit::NetStatus | DockHit::Clock) {
                    self.flyout = TrayFlyout::None;
                    self.tray.active_flyout = 0;
                    self.flyout_hover = None;
                    self.damage_all();
                }
            }
        }

        // Auto-hide dock reveal/collapse tracking.
        if self.settings.dock_autohide
            && let Some(prim) = self.layout.primary()
        {
            let near_bottom = prim.bounds.contains_point(next)
                && i64::from(next.y) >= prim.bounds.bottom() - if self.dock_revealed { i64::from(self.dock_cfg.reserved_bottom() + 8) } else { 6 };
            if near_bottom != self.dock_revealed {
                self.dock_revealed = near_bottom;
                self.damage_dock();
            }
        }

        // Check dock hit on primary output first.
        if self.dock_visible()
            && let Some(prim) = self.layout.primary()
            && prim.bounds.contains_point(next)
        {
            let local = Point::new(next.x - prim.bounds.x, next.y - prim.bounds.y);
            let dl = self.dock_layout_for(prim);
            let dhit = dl.hit_test(local);
            if dhit != self.dock_hover {
                self.dock_hover = dhit;
                self.damage_dock();
            }
            if dhit != DockHit::None {
                self.hovered = None;
                if self.win_btn_hover.take().is_some() {
                    self.damage_all();
                }
                if right_pressed
                    && let DockHit::Pinned(owner, app) = dhit
                    && self.set_app_pinned(owner, app, false)
                {
                    return WmAction::SetAppPinned { owner, app, pinned: false };
                }
                if left_pressed {
                    match dhit {
                        DockHit::Launcher => {
                            self.toggle_launcher();
                        }
                        DockHit::Pinned(owner, app) => {
                            // Match running windows by verified identity first (fixes appmgr-registered .dapp matching!),
                            // falling back to owner for standalone window services.
                            let (pinned_list, pn) = self.dock_pinned();
                            let entry = pinned_list[..pn].iter().find(|e| e.owner == owner && e.app == app).copied();
                            let existing = self
                                .windows
                                .iter()
                                .flatten()
                                .filter(|w| Self::window_matches_pinned(w, owner, entry.as_ref()) && w.workspace == self.active_workspace)
                                .max_by_key(|w| w.z_order)
                                .or_else(|| {
                                    self.windows
                                        .iter()
                                        .flatten()
                                        .filter(|w| Self::window_matches_pinned(w, owner, entry.as_ref()))
                                        .max_by_key(|w| w.z_order)
                                })
                                .map(|w| w.id);
                            if let Some(wid) = existing {
                                let is_focused_vis = self.focused == Some(wid)
                                    && self.window(wid).is_some_and(|w| !w.minimized && w.workspace == self.active_workspace);
                                if is_focused_vis {
                                    if let Some((ow, id)) = self.minimize_window(wid) {
                                        return WmAction::Configure { owner: ow, window_id: id };
                                    }
                                } else if let Some((ow, id)) = self.focus_window(wid) {
                                    return WmAction::Configure { owner: ow, window_id: id };
                                }
                            } else {
                                return WmAction::Launch { owner, app };
                            }
                        }
                        DockHit::Window(wid) => {
                            let is_focused_vis = self.focused == Some(wid)
                                && self.window(wid).is_some_and(|w| !w.minimized && w.workspace == self.active_workspace);
                            if is_focused_vis {
                                if let Some((owner, id)) = self.minimize_window(wid) {
                                    return WmAction::Configure { owner, window_id: id };
                                }
                            } else if let Some((owner, id)) = self.focus_window(wid) {
                                return WmAction::Configure { owner, window_id: id };
                            }
                        }
                        DockHit::Workspace(ws) => {
                            self.switch_workspace(ws);
                        }
                        DockHit::AudioStatus => self.toggle_flyout(TrayFlyout::Audio),
                        DockHit::NetStatus => self.toggle_flyout(TrayFlyout::Network),
                        DockHit::Clock => self.toggle_flyout(TrayFlyout::Clock),
                        _ => {}
                    }
                }
                return WmAction::None;
            }
        } else if self.dock_hover != DockHit::None {
            self.dock_hover = DockHit::None;
            self.damage_dock();
        }

        // Window hit-testing (topmost Z-order).
        let Some(wid) = self.window_at(next) else {
            self.hovered = None;
            if let Some((owid, _)) = self.win_btn_hover.take()
                && let Some(ow) = self.window(owid)
            {
                let tr = Rect::new(ow.frame.x, ow.frame.y, ow.frame.w, self.chrome.title_h);
                self.damage.add(tr);
            }
            return WmAction::None;
        };
        self.hovered = Some(wid);
        let chrome = self.chrome;
        let (owner, hit, frame, client) = {
            let Some(w) = self.window(wid) else {
                return WmAction::None;
            };
            (w.owner, w.hit_test(next, chrome), w.frame, w.client_rect(chrome))
        };

        // Update titlebar button hover feedback.
        let next_btn_hover = matches!(hit, WinHit::BtnMinimize | WinHit::BtnMaximize | WinHit::BtnClose).then_some((wid, hit));
        if next_btn_hover != self.win_btn_hover {
            if let Some((old_wid, _)) = self.win_btn_hover
                && let Some(ow) = self.window(old_wid)
            {
                self.damage.add(Rect::new(ow.frame.x, ow.frame.y, ow.frame.w, chrome.title_h));
            }
            self.win_btn_hover = next_btn_hover;
            self.damage.add(Rect::new(frame.x, frame.y, frame.w, chrome.title_h));
        }

        if right_pressed && hit == WinHit::TitleBar {
            self.focus_window(wid);
            let m = TitleMenu { window_id: wid, anchor: next, hover: None };
            let mr = self.title_menu_rect(m);
            self.title_menu = Some(m);
            self.damage_frame(mr);
            return WmAction::Configure { owner, window_id: wid };
        }

        if left_pressed {
            self.focus_window(wid);
            match hit {
                WinHit::TitleBar => {
                    // Double-click titlebar toggles Maximize / Restore.
                    if let Some((last_w, last_t)) = self.last_title_click
                        && last_w == wid
                        && self.now_ns > 0
                        && self.now_ns.saturating_sub(last_t) <= TITLE_DBL_CLICK_NS
                    {
                        self.last_title_click = None;
                        self.snap_window(wid, SnapState::Maximized);
                        return WmAction::Configure { owner, window_id: wid };
                    }
                    self.last_title_click = Some((wid, self.now_ns));
                    self.drag = DragOp::Move {
                        window_id: wid,
                        grab_dx: next.x - frame.x,
                        grab_dy: next.y - frame.y,
                        snap_preview: None,
                    };
                    return WmAction::Configure { owner, window_id: wid };
                }
                WinHit::Resize(edge) => {
                    self.drag = DragOp::Resize {
                        window_id: wid,
                        edge,
                        start_ptr: next,
                        start_frame: frame,
                    };
                    return WmAction::Configure { owner, window_id: wid };
                }
                WinHit::BtnClose => return WmAction::RequestClose { owner, window_id: wid },
                WinHit::BtnMinimize => {
                    self.minimize_window(wid);
                    return WmAction::Configure { owner, window_id: wid };
                }
                WinHit::BtnMaximize => {
                    self.snap_window(wid, SnapState::Maximized);
                    return WmAction::Configure { owner, window_id: wid };
                }
                WinHit::Client | WinHit::None => {
                    return WmAction::DeliverPointer {
                        owner,
                        window_id: wid,
                        local_x: next.x - client.x,
                        local_y: next.y - client.y,
                    };
                }
            }
        }

        if hit == WinHit::Client {
            return WmAction::DeliverPointer {
                owner,
                window_id: wid,
                local_x: next.x - client.x,
                local_y: next.y - client.y,
            };
        }
        WmAction::None
    }

    fn detect_edge_snap(&self, p: Point) -> Option<SnapState> {
        let out = self.layout.output_at(p)?;
        let work = self.layout.work_area(out, self.effective_dock_cfg());
        let margin = 12i32;
        let corner = 48i32;
        let near_l = p.x <= work.x + margin;
        let near_r = i64::from(p.x) >= work.right() - i64::from(margin);
        let near_t = p.y <= work.y + margin;
        let near_b = i64::from(p.y) >= work.bottom() - i64::from(margin);
        if near_l && p.y <= work.y + corner {
            Some(SnapState::TopLeft)
        } else if near_l && i64::from(p.y) >= work.bottom() - i64::from(corner) {
            Some(SnapState::BottomLeft)
        } else if near_r && p.y <= work.y + corner {
            Some(SnapState::TopRight)
        } else if near_r && i64::from(p.y) >= work.bottom() - i64::from(corner) {
            Some(SnapState::BottomRight)
        } else if near_l {
            Some(SnapState::LeftHalf)
        } else if near_r {
            Some(SnapState::RightHalf)
        } else if near_t && !near_b {
            Some(SnapState::Maximized)
        } else {
            None
        }
    }

    fn window_matches_pinned(w: &Window, owner: u32, entry: Option<&DockPinnedEntry>) -> bool {
        if let Some(e) = entry {
            let eid = e.identity_bytes();
            let wid = w.identity_bytes();
            if !eid.is_empty() && !wid.is_empty() {
                if wid == eid {
                    return true;
                }
                // `terminal.dapp` identifies as `terminal` or `console`.
                if (eid == b"terminal" && wid == b"console") || (eid == b"console" && wid == b"terminal") {
                    return true;
                }
            }
        }
        w.owner == owner
    }

    fn toggle_flyout(&mut self, which: TrayFlyout) {
        self.title_menu = None;
        if self.flyout == which {
            self.flyout = TrayFlyout::None;
            self.tray.active_flyout = 0;
        } else {
            self.flyout = which;
            self.tray.active_flyout = which as u8;
        }
        self.flyout_hover = None;
        self.damage_all();
    }

    fn flyout_rect(&self, prim: Output) -> Rect {
        let dl = self.dock_layout_for(prim);
        let w = match self.flyout {
            TrayFlyout::Audio => 272u32,
            TrayFlyout::Network => 264u32,
            TrayFlyout::Clock => 264u32,
            TrayFlyout::None => return Rect::EMPTY,
        }
        .min(prim.bounds.w.saturating_sub(24));
        let h = match self.flyout {
            TrayFlyout::Audio => 162u32,
            TrayFlyout::Network => 136u32,
            TrayFlyout::Clock => 166u32,
            TrayFlyout::None => 0,
        };
        let x = (dl.bar.x + dl.bar.w as i32 - w as i32).max(12);
        let y = (dl.bar.y - h as i32 - 10).max(12);
        Rect::new(x, y, w, h)
    }

    fn handle_flyout_pointer(&mut self, local: Point, fr: Rect, buttons: u8, left_pressed: bool) -> WmAction {
        let mut hov: Option<u8> = None;
        let pad = 14i32;
        let inner_w = fr.w.saturating_sub(28);
        match self.flyout {
            TrayFlyout::Audio => {
                let track = Rect::new(fr.x + pad, fr.y + 44, inner_w, 22);
                let mute_btn = Rect::new(fr.x + pad, fr.y + 76, (inner_w - 8) / 2, 30);
                let mic_btn = Rect::new(mute_btn.x + mute_btn.w as i32 + 8, fr.y + 76, (inner_w - 8) / 2, 30);
                let set_btn = Rect::new(fr.x + pad, fr.y + 116, inner_w, 30);
                if track.contains_point(local) {
                    hov = Some(1);
                    if (buttons & 1) != 0 {
                        let rel = (local.x - track.x).clamp(0, track.w as i32);
                        let vol = ((rel * 100 + (track.w as i32) / 2) / track.w.max(1) as i32).clamp(0, 100) as u8;
                        self.tray.audio_volume = vol;
                        self.damage_all();
                        return WmAction::SetVolume(vol);
                    }
                } else if mute_btn.contains_point(local) {
                    hov = Some(2);
                    if left_pressed {
                        self.damage_all();
                        return WmAction::ToggleMute;
                    }
                } else if mic_btn.contains_point(local) {
                    hov = Some(3);
                    if left_pressed {
                        self.damage_all();
                        return WmAction::ToggleMicAllowed;
                    }
                } else if set_btn.contains_point(local) {
                    hov = Some(4);
                    if left_pressed {
                        self.flyout = TrayFlyout::None;
                        self.tray.active_flyout = 0;
                        self.damage_all();
                        return WmAction::OpenSettings;
                    }
                }
            }
            TrayFlyout::Network => {
                let set_btn = Rect::new(fr.x + pad, fr.y + 92, inner_w, 30);
                if set_btn.contains_point(local) {
                    hov = Some(1);
                    if left_pressed {
                        self.flyout = TrayFlyout::None;
                        self.tray.active_flyout = 0;
                        self.damage_all();
                        return WmAction::OpenSettings;
                    }
                }
            }
            TrayFlyout::Clock => {
                let bw = (inner_w.saturating_sub(8)) / 2;
                let r1 = fr.y + 84;
                let r2 = fr.y + 122;
                let btns = [
                    (Rect::new(fr.x + pad, r1, bw, 30), PowerAction::Lock),
                    (Rect::new(fr.x + pad + bw as i32 + 8, r1, bw, 30), PowerAction::Sleep),
                    (Rect::new(fr.x + pad, r2, bw, 30), PowerAction::Reboot),
                    (Rect::new(fr.x + pad + bw as i32 + 8, r2, bw, 30), PowerAction::Off),
                ];
                for (i, (br, act)) in btns.iter().enumerate() {
                    if br.contains_point(local) {
                        hov = Some((i + 1) as u8);
                        if left_pressed {
                            self.flyout = TrayFlyout::None;
                            self.tray.active_flyout = 0;
                            self.damage_all();
                            return if *act == PowerAction::Lock { WmAction::LockSession } else { WmAction::Power(*act) };
                        }
                    }
                }
            }
            TrayFlyout::None => {}
        }
        if hov != self.flyout_hover {
            self.flyout_hover = hov;
            self.damage_all();
        }
        WmAction::None
    }

    fn title_menu_rect(&self, m: TitleMenu) -> Rect {
        let w = 188u32;
        let row_h = (self.line_h + 12).max(26);
        let h = row_h * 7 + 12;
        let desk = self.layout.desktop_bounds();
        let max_x = desk.x + desk.w.saturating_sub(w) as i32;
        let max_y = desk.y + desk.h.saturating_sub(h) as i32;
        Rect::new(m.anchor.x.clamp(desk.x, max_x.max(desk.x)), m.anchor.y.clamp(desk.y, max_y.max(desk.y)), w, h)
    }

    /// The dock lists the windows of the active workspace only (each workspace has its own dock).
    fn dock_windows(&self) -> ([DockWindowEntry; MAX_DOCK_WINDOWS], usize) {
        let mut entries = [DockWindowEntry::default(); MAX_DOCK_WINDOWS];
        let mut n = 0usize;
        for w in self.windows.iter().flatten().filter(|w| w.workspace == self.active_workspace) {
            if n >= MAX_DOCK_WINDOWS {
                break;
            }
            let mut e = DockWindowEntry {
                window_id: w.id,
                workspace: w.workspace,
                focused: self.focused == Some(w.id),
                minimized: w.minimized,
                label: [0; 20],
                label_len: 0,
                identity: [0; 24],
                identity_len: 0,
            };
            let src = if !w.title_bytes().is_empty() { w.title_bytes() } else { w.identity_bytes() };
            let len = src.len().min(e.label.len());
            e.label[..len].copy_from_slice(&src[..len]);
            e.label_len = len as u8;
            let id_src = w.identity_bytes();
            let ilen = id_src.len().min(e.identity.len());
            e.identity[..ilen].copy_from_slice(&id_src[..ilen]);
            e.identity_len = ilen as u8;
            entries[n] = e;
            n += 1;
        }
        (entries, n)
    }

    fn dock_pinned(&self) -> ([DockPinnedEntry; MAX_DOCK_PINNED], usize) {
        let mut entries = [DockPinnedEntry::default(); MAX_DOCK_PINNED];
        let n = self.launcher.pinned_entries(&mut entries);
        for e in entries.iter_mut().take(n) {
            let mut running = false;
            let mut focused = false;
            for w in self.windows.iter().flatten() {
                if Self::window_matches_pinned(w, e.owner, Some(e)) {
                    running = true;
                    if self.focused == Some(w.id) && !w.minimized && w.workspace == self.active_workspace {
                        focused = true;
                    }
                }
            }
            e.running = running;
            e.focused = focused;
        }
        (entries, n)
    }

    pub(crate) fn dock_layout_for(&self, out: Output) -> DockLayout {
        let (pinned, pn) = self.dock_pinned();
        let (entries, n) = self.dock_windows();
        DockLayout::compute_with_pinned(out.bounds.w, out.bounds.h, self.dock_cfg, &pinned[..pn], &entries[..n], &self.tray, self.char_w)
    }

    /// Composite all dirty rectangles for `output` into `canvas` (flat backdrop fallback).
    pub fn composite_output<'s, F>(&self, output: Output, canvas: &mut Canvas<'_>, text: &mut dyn TextRender, fetch_surface: F) -> DamageSet
    where
        F: FnMut(u32) -> Option<SurfaceView<'s>>,
    {
        self.composite_output_with_backdrop(output, canvas, text, None, fetch_surface)
    }

    /// Composite all dirty rectangles for `output` into `canvas` using an optional cached backdrop.
    /// `fetch_surface` supplies the read-only client buffer bytes for each `window_id`.
    /// Returns the output-local `DamageSet` that was rendered (ready for `gpu::present`).
    pub fn composite_output_with_backdrop<'s, F>(
        &self,
        output: Output,
        canvas: &mut Canvas<'_>,
        text: &mut dyn TextRender,
        backdrop: Option<(&[u32], u32, u32)>,
        mut fetch_surface: F,
    ) -> DamageSet
    where
        F: FnMut(u32) -> Option<SurfaceView<'s>>,
    {
        let local_damage = self.damage.for_output(output.bounds);
        if local_damage.is_empty() {
            return local_damage;
        }

        // When locked, render ONLY the opaque compositor lock/login screen (zero client window pixels!).
        if self.lock.active {
            for &clip in local_damage.as_slice() {
                self.lock.render_with_backdrop(canvas, clip, &self.theme, text, &self.tray, output.primary, self.line_h, backdrop);
                if !output.hw_cursor && output.bounds.contains_point(self.pointer) {
                    canvas.draw_sw_cursor_kind(clip, self.pointer.x - output.bounds.x, self.pointer.y - output.bounds.y, self.cursor_kind);
                }
            }
            return local_damage;
        }

        // Collect visible windows on the active workspace, sorted bottom-to-top by z_order.
        let mut order = [0usize; MAX_WINDOWS];
        let mut count = 0usize;
        for (i, slot) in self.windows.iter().enumerate() {
            if let Some(w) = slot
                && w.workspace == self.active_workspace
                && !w.minimized
                && w.mapped
            {
                let padded = Rect::new(
                    w.frame.x - SHADOW_MARGIN,
                    w.frame.y - SHADOW_MARGIN,
                    w.frame.w + (SHADOW_MARGIN * 2) as u32,
                    w.frame.h + (SHADOW_MARGIN * 2) as u32,
                );
                if !padded.intersect(output.bounds).is_empty() {
                    order[count] = i;
                    count += 1;
                }
            }
        }
        for i in 0..count {
            for j in (i + 1)..count {
                let zi = self.windows[order[i]].as_ref().map_or(0, |w| w.z_order);
                let zj = self.windows[order[j]].as_ref().map_or(0, |w| w.z_order);
                if zj < zi {
                    order.swap(i, j);
                }
            }
        }

        let show_dock = output.primary && self.dock_visible();
        let (dock_pinned, dock_pn) = if show_dock {
            self.dock_pinned()
        } else {
            ([DockPinnedEntry::default(); MAX_DOCK_PINNED], 0)
        };
        let (dock_entries, dock_n) = if show_dock {
            self.dock_windows()
        } else {
            ([DockWindowEntry::default(); MAX_DOCK_WINDOWS], 0)
        };
        let dock_layout = show_dock.then(|| {
            DockLayout::compute_with_pinned(
                output.bounds.w,
                output.bounds.h,
                self.dock_cfg,
                &dock_pinned[..dock_pn],
                &dock_entries[..dock_n],
                &self.tray,
                self.char_w,
            )
        });
        let launcher = (output.primary && self.launcher.open).then(|| self.launcher.rects(output.bounds.w, output.bounds.h, self.line_h));
        let gap = self.settings.window_gaps.pixels();

        let snap_preview_local = match self.drag {
            DragOp::Move { snap_preview: Some(s), .. } => {
                if output.bounds.contains_point(self.pointer) {
                    let work = self.layout.work_area(output, self.effective_dock_cfg());
                    Some(s.target_rect_gapped(work, gap).translate(-output.bounds.x, -output.bounds.y).inset(4))
                } else {
                    None
                }
            }
            _ => None,
        };

        for &clip in local_damage.as_slice() {
            // 1. Cached procedural desktop backdrop (or flat theme desktop_bg fallback).
            if let Some((bg, bw, bh)) = backdrop
                && bw == output.bounds.w
                && bh == output.bounds.h
            {
                canvas.blit_backdrop(clip, bg, bw, bh);
            } else {
                canvas.fill_rect(clip, clip, self.theme.desktop_bg);
            }

            // 2. Visible windows in Z-order: soft elevation shadow + Centered Title + Left Trust Pill + Hover Controls.
            for &slot_idx in &order[..count] {
                let Some(w) = &self.windows[slot_idx] else {
                    continue;
                };
                let frame_local = w.frame.translate(-output.bounds.x, -output.bounds.y);
                let shadow_local = Rect::new(
                    frame_local.x - SHADOW_MARGIN,
                    frame_local.y - SHADOW_MARGIN,
                    frame_local.w + (SHADOW_MARGIN * 2) as u32,
                    frame_local.h + (SHADOW_MARGIN * 2) as u32,
                );
                if shadow_local.intersect(clip).is_empty() {
                    continue;
                }
                let focused = self.focused == Some(w.id);
                let flush_max = w.snap == SnapState::Maximized && gap == 0;
                let win_rad = if !w.is_decorated() || flush_max { 0 } else { self.theme.radius.min(8) };

                // Layered elevation drop shadow on floating/gapped windows (not in High Contrast).
                if w.is_decorated() && !flush_max && self.theme.focus_ring < 2 {
                    canvas.draw_shadow(clip, frame_local, win_rad, 4, if focused { 96 } else { 54 });
                }

                let client_local = w.client_rect(self.chrome).translate(-output.bounds.x, -output.bounds.y);

                if w.is_decorated() {
                    let title_bg = if focused { self.theme.title_active } else { self.theme.title_inactive };
                    let title_rect = Rect::new(frame_local.x, frame_local.y, frame_local.w, self.chrome.title_h);
                    if win_rad > 0 {
                        canvas.fill_rounded_top_rect(clip, title_rect, win_rad, title_bg);
                    } else {
                        canvas.fill_rect(clip, title_rect, title_bg);
                    }

                    // Bottom hairline separating titlebar from client area.
                    canvas.fill_rect(
                        clip,
                        Rect::new(frame_local.x + 1, frame_local.y + self.chrome.title_h as i32 - 1, frame_local.w.saturating_sub(2), 1),
                        self.theme.border_inactive,
                    );

                    // Left: Unforgeable Trust Pill (trust dot + verified manifest identity).
                    let text_mid = title_rect.y + (title_rect.h / 2) as i32;
                    let trust_col = match w.trust {
                        TrustTier::System => self.theme.trust_system,
                        TrustTier::Native => self.theme.trust_native,
                        TrustTier::Sandbox => self.theme.trust_sandbox,
                    };
                    let id_b = w.identity_bytes();
                    let btns_w = self.chrome.btn_w * 3 + 8;
                    let pill_h = (title_rect.h.saturating_sub(8)).max(18);
                    let pill_y = title_rect.y + ((title_rect.h - pill_h) / 2) as i32;
                    let id_text_w = if !id_b.is_empty() {
                        text.measure(id_b, TextRole::Small).min(title_rect.w / 3)
                    } else {
                        0
                    };
                    let pill_w = (20 + id_text_w + if id_text_w > 0 { 6 } else { 0 }).min(title_rect.w.saturating_sub(btns_w + 16));
                    let pill_r = Rect::new(title_rect.x + 8, pill_y, pill_w, pill_h);
                    let pill_fill = if w.trust == TrustTier::Sandbox {
                        (0x2E << 24) | (self.theme.trust_sandbox & 0x00FF_FFFF)
                    } else {
                        self.theme.input_bg
                    };
                    let pill_border = if w.trust == TrustTier::Sandbox {
                        self.theme.border_sandbox
                    } else {
                        self.theme.border_inactive
                    };
                    canvas.fill_rounded_rect(clip, pill_r, pill_h / 2, pill_fill, pill_border);
                    canvas.fill_circle(clip, pill_r.x + 10, text_mid, 3, trust_col);
                    if id_text_w > 0 && pill_r.w > 22 {
                        let id_fg = if w.trust == TrustTier::Sandbox { self.theme.trust_sandbox } else { self.theme.text_muted };
                        text.draw(canvas, clip, pill_r.x + 18, text_mid, id_b, TextRole::Small, id_fg, pill_r.w.saturating_sub(22));
                    }

                    // Center: Crisp centered window title (clamped cleanly between left trust pill and right controls).
                    let title_b = if !w.title_bytes().is_empty() { w.title_bytes() } else { id_b };
                    let left_bound = pill_r.x + pill_r.w as i32 + 10;
                    let right_bound = title_rect.x + title_rect.w as i32 - btns_w as i32 - 6;
                    if !title_b.is_empty() && right_bound > left_bound + self.char_w as i32 {
                        let avail = (right_bound - left_bound) as u32;
                        let tw = text.measure(title_b, TextRole::Title).min(avail);
                        let ideal_x = title_rect.x + (title_rect.w.saturating_sub(tw) / 2) as i32;
                        let tx = ideal_x.clamp(left_bound, (right_bound - tw as i32).max(left_bound));
                        let title_col = if focused { self.theme.text_primary } else { self.theme.text_muted };
                        text.draw(canvas, clip, tx, text_mid, title_b, TextRole::Title, title_col, avail);
                    }

                    // Right: Minimal window controls (`min`, `max`, `close`) with rounded hover pills.
                    let right = title_rect.x + title_rect.w as i32;
                    let bw = self.chrome.btn_w;
                    let r_close = Rect::new(right - bw as i32, title_rect.y + 1, bw, title_rect.h.saturating_sub(2));
                    let r_max = Rect::new(right - (bw * 2) as i32, title_rect.y + 1, bw, title_rect.h.saturating_sub(2));
                    let r_min = Rect::new(right - (bw * 3) as i32, title_rect.y + 1, bw, title_rect.h.saturating_sub(2));
                    let icon_col = if focused { self.theme.text_primary } else { self.theme.text_muted };

                    for (r_btn, hit_kind, icon_kind) in [
                        (r_min, WinHit::BtnMinimize, WinIcon::Minimize),
                        (
                            r_max,
                            WinHit::BtnMaximize,
                            if w.snap == SnapState::Maximized { WinIcon::Restore } else { WinIcon::Maximize },
                        ),
                        (r_close, WinHit::BtnClose, WinIcon::Close),
                    ] {
                        let is_hov = self.win_btn_hover == Some((w.id, hit_kind));
                        if is_hov {
                            let pill = r_btn.inset(3);
                            let bg = if hit_kind == WinHit::BtnClose { self.theme.btn_close_hover } else { self.theme.btn_hover };
                            canvas.fill_rounded_rect(clip, pill, 5, bg, 0);
                        }
                        let fg = if is_hov && hit_kind == WinHit::BtnClose { self.theme.text_on_accent } else { icon_col };
                        canvas.draw_win_icon(clip, r_btn, icon_kind, fg);
                    }
                }

                // Client pixel area (fallback dark client bg + zero-panic clipped surface blit).
                canvas.fill_rect(clip, client_local, self.theme.client_bg);
                if let Some(surf) = fetch_surface(w.id) {
                    canvas.blit_client_bytes(
                        clip,
                        client_local,
                        surf.bytes,
                        surf.width,
                        surf.height,
                        surf.pitch_bytes,
                        w.is_opaque(),
                    );
                }

                // Crisp 1px window border (amber hairline tint for sandboxed/foreign apps).
                if w.is_decorated() {
                    let border_col = if w.trust == TrustTier::Sandbox {
                        self.theme.border_sandbox
                    } else if focused {
                        self.theme.border_active
                    } else {
                        self.theme.border_inactive
                    };
                    if win_rad > 0 {
                        canvas.fill_rounded_rect(clip, frame_local, win_rad, 0, border_col);
                    } else {
                        canvas.stroke_rect(clip, frame_local, border_col);
                    }
                }
            }

            // 3. Snap-zone preview overlay while edge-dragging (fading in).
            if let Some(sr) = snap_preview_local {
                let p = self.progress(self.snap_since);
                let fade = |c: u32| (c & 0x00FF_FFFF) | (((c >> 24) * p / 255) << 24);
                canvas.fill_rounded_rect(clip, sr, 8, fade(self.theme.snap_preview_fill), fade(self.theme.snap_preview_border));
            }

            // 4. Unified floating hybrid bottom dock (primary output).
            if let Some(ref dl) = dock_layout {
                dl.render_with_pinned_ex(
                    canvas,
                    clip,
                    &self.theme,
                    self.dock_cfg,
                    &dock_pinned[..dock_pn],
                    &dock_entries[..dock_n],
                    &self.tray,
                    self.dock_hover,
                    self.launcher.open,
                    text,
                );
            }

            // 4b. Floating system tray flyout (Audio / Network / Clock) above the dock.
            if output.primary && self.flyout != TrayFlyout::None {
                self.render_flyout(output, canvas, clip, text);
            }

            // 4c. Right-click titlebar context menu.
            if let Some(menu) = self.title_menu {
                self.render_title_menu(output, menu, canvas, clip, text);
            }

            // 4d. Transient `Alt+Tab` visual switcher HUD.
            if output.primary && self.alt_tab_until > 0 && self.now_ns < self.alt_tab_until {
                self.render_alt_tab_hud(output, canvas, clip, text);
            }

            // 4e. Transient compositor OSD / toast pill.
            if output.primary && self.osd_len > 0 && self.now_ns < self.osd_until {
                self.render_osd(output, canvas, clip, text);
            }

            // 5. The launcher or permission prompt modal over everything but the pointer.
            if let Some(ref lr) = launcher {
                self.launcher.render(canvas, clip, &self.theme, text, lr, self.settings, self.progress(self.launcher.opened_at));
            } else if output.primary && self.perm_prompt.active {
                self.perm_prompt.render(canvas, clip, &self.theme, text, self.line_h);
            }

            // 6. Software pointer cursor fallback if adapter lacks hardware cursor.
            if !output.hw_cursor && output.bounds.contains_point(self.pointer) {
                canvas.draw_sw_cursor_kind(clip, self.pointer.x - output.bounds.x, self.pointer.y - output.bounds.y, self.cursor_kind);
            }
        }

        local_damage
    }

    fn render_flyout(&self, output: Output, canvas: &mut Canvas<'_>, clip: Rect, text: &mut dyn TextRender) {
        let fr = self.flyout_rect(output);
        if fr.is_empty() || fr.intersect(clip).is_empty() {
            return;
        }
        let t = &self.theme;
        if t.focus_ring < 2 {
            canvas.draw_shadow(clip, fr, t.radius + 4, 4, 100);
        }
        canvas.fill_rounded_rect(clip, fr, t.radius + 4, t.surface_raised, t.border_active);
        let pad = 14i32;
        let inner_w = fr.w.saturating_sub(28);
        match self.flyout {
            TrayFlyout::Audio => {
                text.draw(canvas, clip, fr.x + pad, fr.y + 22, b"Audio", TextRole::Title, t.text_primary, inner_w);
                let mut vbuf = [0u8; 8];
                let vlen = fmt_pct(self.tray.audio_volume, &mut vbuf);
                let vw = text.measure(&vbuf[..vlen], TextRole::Small);
                text.draw(canvas, clip, fr.x + fr.w as i32 - pad - vw as i32, fr.y + 22, &vbuf[..vlen], TextRole::Small, t.accent_ring, vw + 4);

                let track = Rect::new(fr.x + pad, fr.y + 52, inner_w, 6);
                canvas.fill_rounded_rect(clip, track, 3, t.border_inactive, 0);
                let fill_w = (inner_w * u32::from(self.tray.audio_volume.min(100))) / 100;
                if fill_w > 0 {
                    let col = if self.tray.audio_muted { t.status_off } else { t.accent };
                    canvas.fill_rounded_rect(clip, Rect::new(track.x, track.y, fill_w, 6), 3, col, 0);
                }
                canvas.fill_circle(clip, track.x + fill_w as i32, track.y + 3, 6, t.text_primary);

                let bw = (inner_w - 8) / 2;
                let mute_r = Rect::new(fr.x + pad, fr.y + 76, bw, 30);
                let mic_r = Rect::new(mute_r.x + bw as i32 + 8, fr.y + 76, bw, 30);
                let set_r = Rect::new(fr.x + pad, fr.y + 116, inner_w, 30);

                let draw_btn = |canvas: &mut Canvas<'_>, text: &mut dyn TextRender, r: Rect, lbl: &[u8], active: bool, hov: bool| {
                    let bg = if active { t.accent } else if hov { t.btn_hover } else { t.input_bg };
                    let fg = if active { t.text_on_accent } else { t.text_primary };
                    let brd = if active || hov { t.accent_ring } else { t.border_inactive };
                    canvas.fill_rounded_rect(clip, r, t.radius, bg, brd);
                    let lw = text.measure(lbl, TextRole::Small).min(r.w.saturating_sub(8));
                    text.draw(canvas, clip, r.x + (r.w.saturating_sub(lw) / 2) as i32, r.y + (r.h / 2) as i32, lbl, TextRole::Small, fg, lw + 2);
                };
                draw_btn(canvas, text, mute_r, if self.tray.audio_muted { b"Unmute" } else { b"Mute" }, self.tray.audio_muted, self.flyout_hover == Some(2));
                draw_btn(canvas, text, mic_r, if self.tray.audio_mic_allowed { b"Mic: On" } else { b"Mic: Off" }, !self.tray.audio_mic_allowed, self.flyout_hover == Some(3));
                draw_btn(canvas, text, set_r, b"Audio Settings", false, self.flyout_hover == Some(4));
            }
            TrayFlyout::Network => {
                text.draw(canvas, clip, fr.x + pad, fr.y + 22, b"Network", TextRole::Title, t.text_primary, inner_w);
                let dot = if self.tray.net_online { t.status_ok } else { t.status_off };
                canvas.fill_circle(clip, fr.x + pad + 4, fr.y + 48, 4, dot);
                let st_lbl: &[u8] = if self.tray.net_online { b"Connected" } else { b"Offline" };
                text.draw(canvas, clip, fr.x + pad + 16, fr.y + 48, st_lbl, TextRole::Body, t.text_primary, inner_w.saturating_sub(16));
                let mut ipb = [0u8; 24];
                let ipl = fmt_ip4(self.tray.net_ip, &mut ipb);
                text.draw(canvas, clip, fr.x + pad, fr.y + 70, &ipb[..ipl], TextRole::Small, t.text_muted, inner_w);
                let set_r = Rect::new(fr.x + pad, fr.y + 92, inner_w, 30);
                let hov = self.flyout_hover == Some(1);
                canvas.fill_rounded_rect(clip, set_r, t.radius, if hov { t.btn_hover } else { t.input_bg }, if hov { t.accent_ring } else { t.border_inactive });
                let lbl = b"Network Settings";
                let lw = text.measure(lbl, TextRole::Small);
                text.draw(canvas, clip, set_r.x + (set_r.w.saturating_sub(lw) / 2) as i32, set_r.y + 15, lbl, TextRole::Small, t.text_primary, set_r.w);
            }
            TrayFlyout::Clock => {
                let clk = if self.tray.clock_valid {
                    [
                        b'0' + (self.tray.hour / 10) % 10,
                        b'0' + (self.tray.hour % 10),
                        b':',
                        b'0' + (self.tray.minute / 10) % 10,
                        b'0' + (self.tray.minute % 10),
                    ]
                } else {
                    *b"--:--"
                };
                text.draw(canvas, clip, fr.x + pad, fr.y + 26, &clk, TextRole::Large, t.text_primary, inner_w);
                let mut tzb = [0u8; 16];
                let tzl = fmt_tz(self.tray.tz_offset_min, &mut tzb);
                text.draw(canvas, clip, fr.x + pad, fr.y + 52, &tzb[..tzl], TextRole::Small, t.text_muted, inner_w);
                canvas.fill_rect(clip, Rect::new(fr.x + pad, fr.y + 70, inner_w, 1), t.border_inactive);
                let bw = (inner_w.saturating_sub(8)) / 2;
                let items: [(Rect, &[u8], bool); 4] = [
                    (Rect::new(fr.x + pad, fr.y + 84, bw, 30), b"Lock", false),
                    (Rect::new(fr.x + pad + bw as i32 + 8, fr.y + 84, bw, 30), b"Rest", false),
                    (Rect::new(fr.x + pad, fr.y + 122, bw, 30), b"Reboot", false),
                    (Rect::new(fr.x + pad + bw as i32 + 8, fr.y + 122, bw, 30), b"Power Off", true),
                ];
                for (i, (r, lbl, danger)) in items.iter().enumerate() {
                    let hov = self.flyout_hover == Some((i + 1) as u8);
                    let bg = if hov {
                        if *danger { t.btn_close_hover } else { t.btn_hover }
                    } else {
                        t.input_bg
                    };
                    let fg = if hov && *danger {
                        t.text_on_accent
                    } else if *danger {
                        t.ind_alert_red
                    } else {
                        t.text_primary
                    };
                    let brd = if hov { t.accent_ring } else { t.border_inactive };
                    canvas.fill_rounded_rect(clip, *r, t.radius, bg, brd);
                    let lw = text.measure(lbl, TextRole::Small).min(r.w.saturating_sub(8));
                    text.draw(canvas, clip, r.x + (r.w.saturating_sub(lw) / 2) as i32, r.y + 15, lbl, TextRole::Small, fg, lw + 2);
                }
            }
            TrayFlyout::None => {}
        }
    }

    fn render_title_menu(&self, output: Output, menu: TitleMenu, canvas: &mut Canvas<'_>, clip: Rect, text: &mut dyn TextRender) {
        let mr = self.title_menu_rect(menu).translate(-output.bounds.x, -output.bounds.y);
        if mr.intersect(clip).is_empty() {
            return;
        }
        let t = &self.theme;
        if t.focus_ring < 2 {
            canvas.draw_shadow(clip, mr, t.radius + 2, 4, 100);
        }
        canvas.fill_rounded_rect(clip, mr, t.radius + 2, t.surface_raised, t.border_active);
        let row_h = (self.line_h + 12).max(26) as i32;
        let labels: [&[u8]; 7] = [
            b"Minimize",
            b"Maximize / Restore",
            b"Move to Workspace 1",
            b"Move to Workspace 2",
            b"Move to Workspace 3",
            b"Move to Workspace 4",
            b"Close Window",
        ];
        for (i, &lbl) in labels.iter().enumerate() {
            let rr = Rect::new(mr.x + 6, mr.y + 6 + (i as i32) * row_h, mr.w.saturating_sub(12), row_h as u32);
            let hov = menu.hover == Some(i);
            if hov {
                let bg = if i == 6 { t.btn_close_hover } else { t.accent };
                canvas.fill_rounded_rect(clip, rr, 5, bg, 0);
            }
            let fg = if hov {
                t.text_on_accent
            } else if i == 6 {
                t.ind_alert_red
            } else {
                t.text_primary
            };
            text.draw(canvas, clip, rr.x + 10, rr.y + (rr.h / 2) as i32, lbl, TextRole::Small, fg, rr.w.saturating_sub(16));
        }
    }

    fn render_alt_tab_hud(&self, output: Output, canvas: &mut Canvas<'_>, clip: Rect, text: &mut dyn TextRender) {
        let mut wins = [0usize; 8];
        let mut n = 0usize;
        for (i, slot) in self.windows.iter().enumerate() {
            if let Some(w) = slot
                && w.workspace == self.active_workspace
                && !w.minimized
                && n < wins.len()
            {
                wins[n] = i;
                n += 1;
            }
        }
        if n == 0 {
            return;
        }
        let tile_w = 124u32;
        let tile_h = 74u32;
        let gap = 10u32;
        let pad = 14u32;
        let w = (pad * 2 + tile_w * n as u32 + gap * (n as u32).saturating_sub(1)).min(output.bounds.w.saturating_sub(48));
        let h = tile_h + pad * 2;
        let panel = Rect::new(
            (output.bounds.w.saturating_sub(w) / 2) as i32,
            (output.bounds.h.saturating_sub(h) / 2) as i32,
            w,
            h,
        );
        if panel.intersect(clip).is_empty() {
            return;
        }
        let t = &self.theme;
        if t.focus_ring < 2 {
            canvas.draw_shadow(clip, panel, t.radius + 6, 5, 110);
        }
        canvas.fill_rounded_rect(clip, panel, t.radius + 6, t.dock_bg, t.border_active);
        let mut tx = panel.x + pad as i32;
        for &slot_idx in &wins[..n] {
            let Some(win) = &self.windows[slot_idx] else { continue };
            let tr = Rect::new(tx, panel.y + pad as i32, tile_w, tile_h);
            let sel = self.focused == Some(win.id);
            let fill = if sel { t.accent } else { t.surface_raised };
            let border = if sel { t.accent_ring } else { t.border_inactive };
            let fg = if sel { t.text_on_accent } else { t.text_primary };
            canvas.fill_rounded_rect(clip, tr, t.radius, fill, border);
            let lbl = if !win.title_bytes().is_empty() { win.title_bytes() } else { win.identity_bytes() };
            if text.icons() {
                let g = crate::dock::app_icon_glyph(win.identity_bytes(), lbl).as_bytes();
                let gw = text.measure(g, TextRole::Icon);
                text.draw(canvas, clip, tr.x + (tr.w.saturating_sub(gw) / 2) as i32, tr.y + 26, g, TextRole::Icon, fg, tr.w);
            }
            let avail = tr.w.saturating_sub(14);
            let lw = text.measure(lbl, TextRole::Small).min(avail);
            text.draw(canvas, clip, tr.x + (tr.w.saturating_sub(lw) / 2) as i32, tr.y + 54, lbl, TextRole::Small, fg, avail);
            tx += (tile_w + gap) as i32;
        }
    }

    fn render_osd(&self, output: Output, canvas: &mut Canvas<'_>, clip: Rect, text: &mut dyn TextRender) {
        let msg = &self.osd_text[..usize::from(self.osd_len).min(self.osd_text.len())];
        if msg.is_empty() {
            return;
        }
        let tw = text.measure(msg, TextRole::Title).min(output.bounds.w.saturating_sub(80));
        let pw = tw + 32;
        let ph = (self.line_h + 18).max(34);
        let y = (output.bounds.h as i32) - (self.dock_cfg.reserved_bottom() as i32) - (ph as i32) - 18;
        let r = Rect::new((output.bounds.w.saturating_sub(pw) / 2) as i32, y.max(24), pw, ph);
        if r.intersect(clip).is_empty() {
            return;
        }
        let t = &self.theme;
        if t.focus_ring < 2 {
            canvas.draw_shadow(clip, r, ph / 2, 4, 90);
        }
        canvas.fill_rounded_rect(clip, r, ph / 2, t.dock_bg, t.accent_ring);
        text.draw(canvas, clip, r.x + 16, r.y + (ph / 2) as i32, msg, TextRole::Title, t.text_primary, tw + 4);
    }
}

fn fmt_pct(v: u8, out: &mut [u8; 8]) -> usize {
    let v = v.min(100);
    let n = if v >= 100 {
        out[0] = b'1';
        out[1] = b'0';
        out[2] = b'0';
        3
    } else if v >= 10 {
        out[0] = b'0' + (v / 10);
        out[1] = b'0' + (v % 10);
        2
    } else {
        out[0] = b'0' + v;
        1
    };
    out[n] = b'%';
    n + 1
}

fn fmt_ip4(ip: [u8; 4], out: &mut [u8; 24]) -> usize {
    if ip == [0; 4] {
        let s = b"IPv4: unassigned";
        out[..s.len()].copy_from_slice(s);
        return s.len();
    }
    let mut n = 0usize;
    for (i, &b) in ip.iter().enumerate() {
        if i > 0 {
            out[n] = b'.';
            n += 1;
        }
        if b >= 100 {
            out[n] = b'0' + (b / 100);
            out[n + 1] = b'0' + ((b / 10) % 10);
            out[n + 2] = b'0' + (b % 10);
            n += 3;
        } else if b >= 10 {
            out[n] = b'0' + (b / 10);
            out[n + 1] = b'0' + (b % 10);
            n += 2;
        } else {
            out[n] = b'0' + b;
            n += 1;
        }
    }
    n
}

fn fmt_tz(off_min: i16, out: &mut [u8; 16]) -> usize {
    out[0] = b'U';
    out[1] = b'T';
    out[2] = b'C';
    if off_min == 0 {
        return 3;
    }
    out[3] = if off_min >= 0 { b'+' } else { b'-' };
    let abs = off_min.unsigned_abs();
    let h = (abs / 60) as u8;
    let m = (abs % 60) as u8;
    let mut n = 4usize;
    if h >= 10 {
        out[n] = b'0' + (h / 10);
        n += 1;
    }
    out[n] = b'0' + (h % 10);
    n += 1;
    if m > 0 {
        out[n] = b':';
        out[n + 1] = b'0' + (m / 10);
        out[n + 2] = b'0' + (m % 10);
        n += 3;
    }
    n
}
