//! Unified minimal floating bottom dock:
//! - Wide rounded island inset ~24px from the left & right edges, sitting slightly above the bottom.
//! - Left/center: running windows & pinned quick-launch slots (active focus highlight).
//! - Right: workspace switcher (1..4), network status, audio status, unforgeable privacy/security
//!   indicators (MIC LIVE = green, critical security alert = red), and UTC clock.

use crate::geom::{Point, Rect};
use crate::pixel::Canvas;
use crate::proto::indicator_bits;
use crate::text::{TextRender, TextRole};
use crate::theme::{DockConfig, Theme};

pub const MAX_DOCK_WINDOWS: usize = 12;
pub const MAX_DOCK_PINNED: usize = 8;

/// A pinned quick-launch application shown on the left side of the floating dock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DockPinnedEntry {
    pub owner: u32,
    pub app: u8,
    pub running: bool,
    pub focused: bool,
    pub label: [u8; 16],
    pub label_len: u8,
    pub identity: [u8; 24],
    pub identity_len: u8,
}

impl DockPinnedEntry {
    pub fn label_bytes(&self) -> &[u8] {
        let n = (self.label_len as usize).min(self.label.len());
        &self.label[..n]
    }

    pub fn identity_bytes(&self) -> &[u8] {
        let n = (self.identity_len as usize).min(self.identity.len());
        &self.identity[..n]
    }
}

/// Summary of a window entry shown in the dock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DockWindowEntry {
    pub window_id: u32,
    pub workspace: u8,
    pub focused: bool,
    pub minimized: bool,
    pub label: [u8; 20],
    pub label_len: u8,
    pub identity: [u8; 24],
    pub identity_len: u8,
}

impl DockWindowEntry {
    pub fn label_bytes(&self) -> &[u8] {
        let n = (self.label_len as usize).min(self.label.len());
        &self.label[..n]
    }

    pub fn identity_bytes(&self) -> &[u8] {
        let n = (self.identity_len as usize).min(self.identity.len());
        &self.identity[..n]
    }
}

/// Crisp Nerd Font icon glyph for a verified app identity or label (Font Awesome / Iosevka NF).
pub fn app_icon_glyph(identity: &[u8], label: &[u8]) -> &'static str {
    let matches_any = |pat: &[u8]| -> bool {
        let check = |hay: &[u8]| hay.windows(pat.len()).any(|w| w.eq_ignore_ascii_case(pat));
        check(identity) || check(label)
    };
    if matches_any(b"terminal") || matches_any(b"console") {
        "\u{F120}"
    } else if matches_any(b"files") {
        "\u{F07B}"
    } else if matches_any(b"browse") {
        "\u{F0AC}"
    } else if matches_any(b"editor") || matches_any(b"notes") {
        "\u{F044}"
    } else if matches_any(b"settings") {
        "\u{F013}"
    } else if matches_any(b"sysmon") || matches_any(b"monitor") {
        "\u{F201}"
    } else if matches_any(b"oobe") || matches_any(b"install") {
        "\u{F019}"
    } else if matches_any(b"demo") || matches_any(b"widget") {
        "\u{F1B2}"
    } else {
        "\u{F2D0}"
    }
}

/// Live system tray data rendered on the right side of the unified bottom dock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DockTrayState {
    pub active_workspace: u8,
    pub workspace_count: u8,
    /// Bitmask (`1 << ws`) of workspaces currently holding at least one window.
    pub workspace_occupied: u8,
    pub net_online: bool,
    pub net_ip: [u8; 4],
    pub audio_muted: bool,
    pub audio_volume: u8,
    pub audio_mic_allowed: bool,
    pub indicators: u64,
    pub hour: u8,
    pub minute: u8,
    pub tz_offset_min: i16,
    pub clock_valid: bool,
    /// Active tray flyout (`0`=None, `1`=Audio, `2`=Network, `3`=Clock).
    pub active_flyout: u8,
}

/// Hit-test result when clicking inside the floating bottom dock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DockHit {
    #[default]
    None,
    Background,
    Launcher,
    Pinned(u32, u8),
    Window(u32),
    Workspace(u8),
    NetStatus,
    AudioStatus,
    Indicator,
    Clock,
}

/// Computed rectangles for the dock and its interactive items (in output-local coordinates).
#[derive(Clone, Debug)]
pub struct DockLayout {
    pub bar: Rect,
    pub launcher_rect: Rect,
    pub launcher_sep_x: i32,
    pub pinned_rects: [(u32, u8, Rect); MAX_DOCK_PINNED],
    pub pinned_count: usize,
    pub pinned_sep_x: i32,
    pub win_rects: [(u32, Rect); MAX_DOCK_WINDOWS],
    pub win_count: usize,
    pub ws_rects: [Rect; 4],
    pub ws_count: usize,
    pub net_rect: Rect,
    pub audio_rect: Rect,
    pub mic_rect: Rect,
    pub alert_rect: Rect,
    pub clock_rect: Rect,
}

impl DockLayout {
    /// Compute the floating dock layout for an output of size `(out_w, out_h)`.
    pub fn compute(
        out_w: u32,
        out_h: u32,
        cfg: DockConfig,
        windows: &[DockWindowEntry],
        tray: &DockTrayState,
        char_w: u32,
    ) -> Self {
        Self::compute_with_pinned(out_w, out_h, cfg, &[], windows, tray, char_w)
    }

    /// Compute the floating dock layout including pinned quick-launch apps on the left.
    pub fn compute_with_pinned(
        out_w: u32,
        out_h: u32,
        cfg: DockConfig,
        pinned: &[DockPinnedEntry],
        windows: &[DockWindowEntry],
        tray: &DockTrayState,
        char_w: u32,
    ) -> Self {
        let inset_x = cfg.inset_x.min(out_w / 8);
        let bar_w = out_w.saturating_sub(inset_x.saturating_mul(2)).max(120.min(out_w));
        let bar_h = cfg.height.min(out_h / 4).max(24);
        let bar_x = ((out_w.saturating_sub(bar_w)) / 2) as i32;
        let bar_y = out_h.saturating_sub(bar_h + cfg.margin_bottom) as i32;
        let bar = Rect::new(bar_x, bar_y, bar_w, bar_h);

        let pill_h = bar_h.saturating_sub(12).max(18);
        let pill_y = bar.y + ((bar_h - pill_h) / 2) as i32;

        // Lay out right-side system tray from right to left so it never collides with windows.
        let mut rx = bar.x + bar.w as i32 - 12;

        // Clock ("HH:MM").
        let cw = char_w.max(4);
        let clock_w = (cw * 5 + 14).max(50);
        rx -= clock_w as i32;
        let clock_rect = Rect::new(rx, pill_y, clock_w, pill_h);
        rx -= 8;

        // Critical security alert pill (only occupies width when active).
        let alert_rect = if (tray.indicators & indicator_bits::SECURITY_ALERT) != 0 {
            let w = (cw * 5 + 30).max(68);
            rx -= w as i32;
            let r = Rect::new(rx, pill_y, w, pill_h);
            rx -= 6;
            r
        } else {
            Rect::EMPTY
        };

        // Unforgeable MIC LIVE green indicator (only occupies width when active).
        let mic_rect = if (tray.indicators & indicator_bits::MIC_LIVE) != 0 {
            let w = (cw * 8 + 26).max(84);
            rx -= w as i32;
            let r = Rect::new(rx, pill_y, w, pill_h);
            rx -= 6;
            r
        } else {
            Rect::EMPTY
        };

        // Audio status ("VOL").
        let audio_w = (cw * 3 + 18).max(42);
        rx -= audio_w as i32;
        let audio_rect = Rect::new(rx, pill_y, audio_w, pill_h);
        rx -= 6;

        // Network status ("NET").
        let net_w = (cw * 3 + 18).max(42);
        rx -= net_w as i32;
        let net_rect = Rect::new(rx, pill_y, net_w, pill_h);
        rx -= 10;

        // Workspace switcher pills ("1" "2" "3" "4").
        let ws_count = (tray.workspace_count as usize).clamp(1, 4);
        let ws_w = (cw + 16).max(24);
        let ws_gap = 4i32;
        let mut ws_rects = [Rect::EMPTY; 4];
        for i in (0..ws_count).rev() {
            rx -= ws_w as i32;
            ws_rects[i] = Rect::new(rx, pill_y, ws_w, pill_h);
            rx -= ws_gap;
        }
        let right_boundary = rx - 10;

        // Left: Launcher icon trigger -> subtle separator -> compact pinned icon buttons -> separator -> running windows.
        let mut lx = bar.x + 10;
        let lbtn_w = (pill_h + 6).min(38);
        let launcher_rect = if right_boundary - lx >= lbtn_w as i32 + 12 {
            let r = Rect::new(lx, pill_y, lbtn_w, pill_h);
            lx += lbtn_w as i32 + 6;
            r
        } else {
            Rect::EMPTY
        };
        let launcher_sep_x = if !launcher_rect.is_empty() {
            let sx = lx;
            lx += 8;
            sx
        } else {
            0
        };

        let mut pinned_rects = [(0u32, 0u8, Rect::EMPTY); MAX_DOCK_PINNED];
        let mut pinned_count = 0usize;
        let mut pinned_sep_x = 0i32;
        let icon_tile_w = (pill_h + 8).clamp(32, 44);
        for p in pinned.iter().take(MAX_DOCK_PINNED) {
            let avail = right_boundary - lx;
            if avail < icon_tile_w as i32 {
                break;
            }
            pinned_rects[pinned_count] = (p.owner, p.app, Rect::new(lx, pill_y, icon_tile_w, pill_h));
            pinned_count += 1;
            lx += icon_tile_w as i32 + 5;
        }
        if pinned_count > 0 {
            pinned_sep_x = lx + 1;
            lx += 9;
        }

        // Left/center: running windows (icon + short label pill).
        let mut win_rects = [(0u32, Rect::EMPTY); MAX_DOCK_WINDOWS];
        let mut win_count = 0usize;
        let max_pill_w = 148u32;
        for w in windows.iter().take(MAX_DOCK_WINDOWS) {
            let avail = right_boundary - lx;
            if avail < 56 {
                break;
            }
            let text_w = (w.label_bytes().len() as u32) * (cw + cw.div_ceil(3));
            let pw = (text_w + 42).clamp(72, max_pill_w).min(avail as u32);
            win_rects[win_count] = (w.window_id, Rect::new(lx, pill_y, pw, pill_h));
            win_count += 1;
            lx += pw as i32 + 6;
        }

        Self {
            bar,
            launcher_rect,
            launcher_sep_x,
            pinned_rects,
            pinned_count,
            pinned_sep_x,
            win_rects,
            win_count,
            ws_rects,
            ws_count,
            net_rect,
            audio_rect,
            mic_rect,
            alert_rect,
            clock_rect,
        }
    }

    pub fn hit_test(&self, p: Point) -> DockHit {
        if !self.bar.contains_point(p) {
            return DockHit::None;
        }
        if self.launcher_rect.contains_point(p) {
            return DockHit::Launcher;
        }
        for &(owner, app, r) in self.pinned_rects.iter().take(self.pinned_count) {
            if r.contains_point(p) {
                return DockHit::Pinned(owner, app);
            }
        }
        for &(wid, r) in self.win_rects.iter().take(self.win_count) {
            if r.contains_point(p) {
                return DockHit::Window(wid);
            }
        }
        for (i, r) in self.ws_rects.iter().enumerate().take(self.ws_count) {
            if r.contains_point(p) {
                return DockHit::Workspace(i as u8);
            }
        }
        if self.net_rect.contains_point(p) {
            return DockHit::NetStatus;
        }
        if self.audio_rect.contains_point(p) {
            return DockHit::AudioStatus;
        }
        if self.mic_rect.contains_point(p) || self.alert_rect.contains_point(p) {
            return DockHit::Indicator;
        }
        if self.clock_rect.contains_point(p) {
            return DockHit::Clock;
        }
        DockHit::Background
    }

    /// Render the unified minimal floating bottom dock clipped to `clip`.
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &self,
        canvas: &mut Canvas<'_>,
        clip: Rect,
        theme: &Theme,
        cfg: DockConfig,
        windows: &[DockWindowEntry],
        tray: &DockTrayState,
        text: &mut dyn TextRender,
    ) {
        self.render_with_pinned_ex(canvas, clip, theme, cfg, &[], windows, tray, DockHit::None, false, text);
    }

    /// Render the floating bottom dock including pinned quick-launch pills clipped to `clip`.
    #[allow(clippy::too_many_arguments)]
    pub fn render_with_pinned(
        &self,
        canvas: &mut Canvas<'_>,
        clip: Rect,
        theme: &Theme,
        cfg: DockConfig,
        pinned: &[DockPinnedEntry],
        windows: &[DockWindowEntry],
        tray: &DockTrayState,
        text: &mut dyn TextRender,
    ) {
        self.render_with_pinned_ex(canvas, clip, theme, cfg, pinned, windows, tray, DockHit::None, false, text);
    }

    /// Render the hybrid icon dock with hover highlights, active flyout states, and floating tooltips.
    #[allow(clippy::too_many_arguments)]
    pub fn render_with_pinned_ex(
        &self,
        canvas: &mut Canvas<'_>,
        clip: Rect,
        theme: &Theme,
        cfg: DockConfig,
        pinned: &[DockPinnedEntry],
        windows: &[DockWindowEntry],
        tray: &DockTrayState,
        hovered: DockHit,
        launcher_open: bool,
        text: &mut dyn TextRender,
    ) {
        // Tooltip sits slightly above the dock bar; include its band in the early clip test.
        let full_band = Rect::new(self.bar.x - 16, self.bar.y - 38, self.bar.w + 32, self.bar.h + 48);
        if full_band.intersect(clip).is_empty() {
            return;
        }
        // Subtle elevation shadow + dock floating surface + crisp 1px hairline border.
        if theme.focus_ring < 2 {
            canvas.draw_shadow(clip, self.bar, cfg.corner_r, 4, 90);
        }
        canvas.fill_rounded_rect(clip, self.bar, cfg.corner_r, theme.dock_bg, theme.dock_border);

        let mid = |r: Rect| r.y + (r.h / 2) as i32;
        let mut tooltip: Option<(Rect, &[u8])> = None;

        // Left: D-OS Launcher trigger button.
        if !self.launcher_rect.is_empty() {
            let r = self.launcher_rect;
            let hov = hovered == DockHit::Launcher;
            let fill = if launcher_open {
                theme.accent
            } else if hov {
                theme.btn_hover
            } else {
                0
            };
            let border = if launcher_open { theme.accent_ring } else if hov { theme.border_active } else { 0 };
            if fill != 0 || border != 0 {
                canvas.fill_rounded_rect(clip, r, 7, fill, border);
            }
            let fg = if launcher_open { theme.text_on_accent } else if hov { theme.text_primary } else { theme.accent_ring };
            if text.icons() {
                let g = "\u{F009}".as_bytes();
                let gw = text.measure(g, TextRole::Icon);
                text.draw(canvas, clip, r.x + (r.w.saturating_sub(gw) / 2) as i32, mid(r), g, TextRole::Icon, fg, r.w);
            } else {
                // Draw a crisp 2x2 geometric grid mark in bitmap-font fallback mode.
                let cx = r.x + (r.w as i32) / 2;
                let cy = mid(r);
                canvas.fill_rect(clip, Rect::new(cx - 5, cy - 5, 4, 4), fg);
                canvas.fill_rect(clip, Rect::new(cx + 1, cy - 5, 4, 4), fg);
                canvas.fill_rect(clip, Rect::new(cx - 5, cy + 1, 4, 4), fg);
                canvas.fill_rect(clip, Rect::new(cx + 1, cy + 1, 4, 4), fg);
            }
            if hov && !launcher_open {
                tooltip = Some((r, b"Launcher (Super)"));
            }
            if self.launcher_sep_x > 0 && (self.pinned_count > 0 || self.win_count > 0) {
                canvas.fill_rect(
                    clip,
                    Rect::new(self.launcher_sep_x, self.bar.y + 10, 1, self.bar.h.saturating_sub(20)),
                    theme.dock_border,
                );
            }
        }

        // Left: compact pinned quick-launch icon tiles + running window pills.
        if self.pinned_count == 0 && self.win_count == 0 {
            let x = if self.launcher_sep_x > 0 { self.launcher_sep_x + 12 } else { self.bar.x + 16 };
            text.draw(canvas, clip, x, mid(self.bar), b"D-OS", TextRole::Title, theme.text_muted, 80);
        } else {
            for &(owner, app, rect) in self.pinned_rects.iter().take(self.pinned_count) {
                let Some(entry) = pinned.iter().find(|e| e.owner == owner && e.app == app) else {
                    continue;
                };
                let hov = hovered == DockHit::Pinned(owner, app);
                let fill = if entry.focused {
                    theme.dock_pill_active
                } else if hov {
                    theme.btn_hover
                } else if entry.running {
                    theme.dock_pill_idle
                } else {
                    0
                };
                let border = if entry.focused {
                    theme.border_active
                } else if hov {
                    theme.dock_border
                } else {
                    0
                };
                if fill != 0 || border != 0 {
                    canvas.fill_rounded_rect(clip, rect, 7, fill, border);
                }
                let col = if entry.focused || hov {
                    theme.text_primary
                } else if entry.running {
                    theme.accent_strong
                } else {
                    theme.text_muted
                };
                if text.icons() {
                    let g = app_icon_glyph(entry.identity_bytes(), entry.label_bytes()).as_bytes();
                    let gw = text.measure(g, TextRole::Icon);
                    text.draw(canvas, clip, rect.x + (rect.w.saturating_sub(gw) / 2) as i32, mid(rect) - 1, g, TextRole::Icon, col, rect.w);
                } else {
                    let ch = [entry.label_bytes().first().copied().unwrap_or(b'A').to_ascii_uppercase()];
                    let cw = text.measure(&ch, TextRole::Title);
                    text.draw(canvas, clip, rect.x + (rect.w.saturating_sub(cw) / 2) as i32, mid(rect) - 1, &ch, TextRole::Title, col, rect.w);
                }
                if entry.running {
                    let dot_w = if entry.focused { 12 } else { 4 };
                    let dx = rect.x + (rect.w.saturating_sub(dot_w) / 2) as i32;
                    canvas.fill_rounded_rect(clip, Rect::new(dx, rect.y + rect.h as i32 - 3, dot_w, 2), 1, theme.accent_ring, 0);
                }
                if hov {
                    tooltip = Some((rect, entry.label_bytes()));
                }
            }
            if self.pinned_count > 0 && self.win_count > 0 {
                canvas.fill_rect(
                    clip,
                    Rect::new(self.pinned_sep_x, self.bar.y + 10, 1, self.bar.h.saturating_sub(20)),
                    theme.dock_border,
                );
            }
            for &(wid, rect) in self.win_rects.iter().take(self.win_count) {
                let Some(entry) = windows.iter().find(|e| e.window_id == wid) else {
                    continue;
                };
                let hov = hovered == DockHit::Window(wid);
                let fill = if entry.focused {
                    theme.dock_pill_active
                } else if hov {
                    theme.btn_hover
                } else {
                    theme.dock_pill_idle
                };
                let border = if entry.focused {
                    theme.border_active
                } else if hov {
                    theme.dock_border
                } else {
                    0
                };
                canvas.fill_rounded_rect(clip, rect, 7, fill, border);
                if entry.focused {
                    let bar_r = Rect::new(rect.x + 12, rect.y + rect.h as i32 - 3, rect.w.saturating_sub(24), 2);
                    canvas.fill_rect(clip, bar_r, theme.accent_ring);
                }
                let text_col = if entry.focused || hov { theme.text_primary } else { theme.text_muted };
                if text.icons() {
                    let g = app_icon_glyph(entry.identity_bytes(), entry.label_bytes()).as_bytes();
                    text.draw(canvas, clip, rect.x + 9, mid(rect), g, TextRole::Icon, if entry.focused { theme.accent_ring } else { theme.text_muted }, 20);
                    let avail = rect.w.saturating_sub(34);
                    text.draw(canvas, clip, rect.x + 28, mid(rect), entry.label_bytes(), TextRole::Body, text_col, avail);
                } else {
                    let avail = rect.w.saturating_sub(16);
                    let tw = text.measure(entry.label_bytes(), TextRole::Body).min(avail);
                    let tx = rect.x + (rect.w.saturating_sub(tw) / 2) as i32;
                    text.draw(canvas, clip, tx, mid(rect), entry.label_bytes(), TextRole::Body, text_col, avail);
                }
            }
        }

        // Right: workspace switcher pills with occupancy indicator dots.
        for (i, &r) in self.ws_rects.iter().enumerate().take(self.ws_count) {
            let active = (i as u8) == tray.active_workspace;
            let hov = hovered == DockHit::Workspace(i as u8);
            let occupied = (tray.workspace_occupied & (1u8 << i)) != 0;
            let fill = if active {
                theme.accent
            } else if hov {
                theme.btn_hover
            } else {
                0
            };
            let border = if active {
                theme.accent_ring
            } else if hov {
                theme.border_active
            } else {
                theme.border_inactive
            };
            canvas.fill_rounded_rect(clip, r, 6, fill, border);
            let digit = [b'1' + (i as u8)];
            let col = if active { theme.text_on_accent } else if occupied || hov { theme.text_primary } else { theme.text_muted };
            let dw = text.measure(&digit, TextRole::Body);
            text.draw(canvas, clip, r.x + (r.w.saturating_sub(dw) / 2) as i32, mid(r) - if occupied && !active { 1 } else { 0 }, &digit, TextRole::Body, col, r.w);
            if occupied && !active {
                canvas.fill_circle(clip, r.x + (r.w / 2) as i32, r.y + r.h as i32 - 3, 1, theme.accent_ring);
            }
        }

        // Right: subtle vertical separator before tray statuses.
        let sep_x = self.net_rect.x - 5;
        canvas.fill_rect(clip, Rect::new(sep_x, self.bar.y + 10, 1, self.bar.h.saturating_sub(20)), theme.dock_border);

        // Network tray button.
        {
            let r = self.net_rect;
            let active = tray.active_flyout == 2;
            let hov = hovered == DockHit::NetStatus;
            if active || hov {
                canvas.fill_rounded_rect(clip, r, 6, if active { theme.dock_pill_active } else { theme.btn_hover }, if active { theme.accent_ring } else { 0 });
            }
            let cy = r.y + (r.h as i32) / 2;
            let dot_col = if tray.net_online { theme.status_ok } else { theme.status_off };
            canvas.fill_circle(clip, r.x + 6, cy, 3, dot_col);
            let lbl: &[u8] = if text.icons() { "\u{F0318}".as_bytes() } else { b"NET" };
            let fg = if active || hov { theme.text_primary } else { theme.text_muted };
            text.draw(canvas, clip, r.x + 14, cy, lbl, if text.icons() { TextRole::Icon } else { TextRole::Body }, fg, r.w.saturating_sub(14));
        }

        // Audio tray button.
        {
            let r = self.audio_rect;
            let active = tray.active_flyout == 1;
            let hov = hovered == DockHit::AudioStatus;
            if active || hov {
                canvas.fill_rounded_rect(clip, r, 6, if active { theme.dock_pill_active } else { theme.btn_hover }, if active { theme.accent_ring } else { 0 });
            }
            let cy = r.y + (r.h as i32) / 2;
            let dot_col = if tray.audio_muted { theme.status_off } else { theme.status_ok };
            canvas.fill_circle(clip, r.x + 6, cy, 3, dot_col);
            let lbl: &[u8] = match (text.icons(), tray.audio_muted) {
                (true, true) => "\u{F026}".as_bytes(),
                (true, false) => "\u{F028}".as_bytes(),
                (false, true) => b"MUT",
                (false, false) => b"VOL",
            };
            let fg = if active || hov { theme.text_primary } else { theme.text_muted };
            text.draw(canvas, clip, r.x + 14, cy, lbl, if text.icons() { TextRole::Icon } else { TextRole::Body }, fg, r.w.saturating_sub(14));
        }

        // Unforgeable MIC LIVE green indicator (semantic green, clean dark pill).
        if !self.mic_rect.is_empty() {
            let r = self.mic_rect;
            canvas.fill_rounded_rect(clip, r, 6, theme.dock_pill_active, theme.ind_mic_live);
            let cy = r.y + (r.h as i32) / 2;
            canvas.fill_circle(clip, r.x + 9, cy, 3, theme.ind_mic_live);
            text.draw(canvas, clip, r.x + 17, cy, b"MIC LIVE", TextRole::Title, theme.ind_mic_live, r.w.saturating_sub(19));
        }

        // Unforgeable critical security alert indicator (semantic red).
        if !self.alert_rect.is_empty() {
            let r = self.alert_rect;
            canvas.fill_rounded_rect(clip, r, 6, theme.dock_pill_active, theme.ind_alert_red);
            let cy = r.y + (r.h as i32) / 2;
            canvas.fill_circle(clip, r.x + 9, cy, 3, theme.ind_alert_red);
            text.draw(canvas, clip, r.x + 17, cy, b"ALERT", TextRole::Title, theme.ind_alert_red, r.w.saturating_sub(19));
        }

        // Local clock tray button ("HH:MM").
        {
            let r = self.clock_rect;
            let active = tray.active_flyout == 3;
            let hov = hovered == DockHit::Clock;
            if active || hov {
                canvas.fill_rounded_rect(clip, r, 6, if active { theme.dock_pill_active } else { theme.btn_hover }, if active { theme.accent_ring } else { 0 });
            }
            let clock = if tray.clock_valid {
                [
                    b'0' + (tray.hour / 10) % 10,
                    b'0' + (tray.hour % 10),
                    b':',
                    b'0' + (tray.minute / 10) % 10,
                    b'0' + (tray.minute % 10),
                ]
            } else {
                *b"--:--"
            };
            let cw = text.measure(&clock, TextRole::Body);
            text.draw(canvas, clip, r.x + (r.w.saturating_sub(cw) / 2) as i32, mid(r), &clock, TextRole::Body, theme.text_primary, r.w.saturating_sub(4));
        }

        // Floating tooltip above hovered pinned app icon or launcher button.
        if let Some((anchor, lbl)) = tooltip
            && !lbl.is_empty()
        {
            let tw = text.measure(lbl, TextRole::Small).min(180);
            let tip_w = tw + 18;
            let tip_h = 24u32;
            let mut tx = anchor.x + (anchor.w as i32 - tip_w as i32) / 2;
            tx = tx.clamp(self.bar.x, (self.bar.x + self.bar.w as i32 - tip_w as i32).max(self.bar.x));
            let ty = self.bar.y - tip_h as i32 - 6;
            let tip_r = Rect::new(tx, ty, tip_w, tip_h);
            canvas.fill_rounded_rect(clip, tip_r, 6, theme.surface_raised, theme.border_active);
            text.draw(canvas, clip, tip_r.x + 9, tip_r.y + (tip_h / 2) as i32, lbl, TextRole::Small, theme.text_primary, tw + 2);
        }
    }
}
