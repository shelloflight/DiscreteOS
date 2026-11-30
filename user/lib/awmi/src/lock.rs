//! Compositor-drawn lock and login screen (`dosawmi`).
//!
//! Because D-AWMI renders this screen directly across every output and suppresses all client
//! window pixels, the floating dock, the launcher, and all client input delivery while active,
//! no application can imitate, obscure, or intercept passphrases typed here.

use crate::dock::DockTrayState;
use crate::geom::{Point, Rect};
use crate::launcher::PowerAction;
use crate::pixel::Canvas;
use crate::proto::sanitize_label;
use crate::text::{TextRender, TextRole};
use crate::theme::Theme;

pub const MAX_LOCK_IDENTITIES: usize = 8;
pub const MAX_PASS_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum LockMode {
    /// Initial sign-in screen before the desktop session starts.
    Login = 1,
    /// Active session locked on manual action, idle timeout, or suspend.
    #[default]
    Locked = 2,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum LockReason {
    Boot = 1,
    #[default]
    Manual = 2,
    Idle = 3,
    Sleep = 4,
}

impl LockReason {
    pub const fn label(self) -> &'static [u8] {
        self.label_for(0)
    }

    pub const fn label_for(self, lang_id: u8) -> &'static [u8] {
        match (lang_id, self) {
            (2, Self::Boot) => b"Anmelden, um Sitzung zu starten",
            (2, Self::Manual) => b"Sitzung gesperrt",
            (2, Self::Idle) => b"Nach Inaktivitaet gesperrt",
            (2, Self::Sleep) => b"Vor Ruhemodus gesperrt",
            (3, Self::Boot) => b"Connectez-vous pour demarrer",
            (3, Self::Manual) => b"Session verrouillee",
            (3, Self::Idle) => b"Verrouillee apres inactivite",
            (3, Self::Sleep) => b"Verrouillee avant mise en veille",
            (4, Self::Boot) => b"Inicia sesion para comenzar",
            (4, Self::Manual) => b"Sesion bloqueada",
            (4, Self::Idle) => b"Bloqueada por inactividad",
            (4, Self::Sleep) => b"Bloqueada antes de suspender",
            (_, Self::Boot) => b"Sign in to start your session",
            (_, Self::Manual) => b"Session locked",
            (_, Self::Idle) => b"Locked after inactivity",
            (_, Self::Sleep) => b"Locked before sleep",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockIdentity {
    pub id: u32,
    pub name: [u8; 24],
    pub name_len: u8,
    pub display: [u8; 32],
    pub display_len: u8,
    pub seal_tpm: bool,
    pub enrolled: bool,
}

impl LockIdentity {
    pub const EMPTY: Self = Self {
        id: 0,
        name: [0; 24],
        name_len: 0,
        display: [0; 32],
        display_len: 0,
        seal_tpm: false,
        enrolled: false,
    };

    pub fn new(id: u32, name: &[u8], display: &[u8], seal_tpm: bool, enrolled: bool) -> Self {
        let mut out = Self { id, seal_tpm, enrolled, ..Self::EMPTY };
        out.name_len = sanitize_label(name, &mut out.name) as u8;
        out.display_len = sanitize_label(display, &mut out.display) as u8;
        out
    }

    pub fn name_bytes(&self) -> &[u8] {
        &self.name[..usize::from(self.name_len).min(24)]
    }

    pub fn display_bytes(&self) -> &[u8] {
        let d = &self.display[..usize::from(self.display_len).min(32)];
        if d.is_empty() { self.name_bytes() } else { d }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockOutcome {
    None,
    Changed,
    /// User pressed Enter or clicked Unlock for `identity_id`.
    Submit { identity_id: u32 },
    /// User clicked the keyboard layout pill to cycle layouts.
    CycleKeyboard,
    /// User clicked a corner power control (Sleep / Reboot / Power Off).
    Power(PowerAction),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockHover {
    None,
    Unlock,
    Identity(usize),
    KbdPill,
    Power(usize),
}

#[derive(Clone, Copy, Debug, Default)]
struct LockRects {
    card: Rect,
    field: Rect,
    unlock_btn: Rect,
    id_pills: [Rect; MAX_LOCK_IDENTITIES],
    id_count: usize,
    kbd_pill: Rect,
    power_btns: [Rect; 3],
}

/// Compositor lock/login screen state (zero heap allocation, zero unsafe).
pub struct LockScreen {
    pub active: bool,
    pub mode: LockMode,
    pub reason: LockReason,
    identities: [LockIdentity; MAX_LOCK_IDENTITIES],
    count: usize,
    pub selected: usize,
    pass: [u8; MAX_PASS_BYTES],
    pass_len: usize,
    error: [u8; 64],
    error_len: usize,
    pub tpm_present: bool,
    pub lang_id: u8,
    pub kbd_id: u8,
    hover: LockHover,
}

impl Default for LockScreen {
    fn default() -> Self {
        Self::new()
    }
}

impl LockScreen {
    pub const fn new() -> Self {
        Self {
            active: false,
            mode: LockMode::Locked,
            reason: LockReason::Manual,
            identities: [LockIdentity::EMPTY; MAX_LOCK_IDENTITIES],
            count: 0,
            selected: 0,
            pass: [0; MAX_PASS_BYTES],
            pass_len: 0,
            error: [0; 64],
            error_len: 0,
            tpm_present: false,
            lang_id: 0,
            kbd_id: 0,
            hover: LockHover::None,
        }
    }

    pub fn set_language(&mut self, lang_id: u8) {
        self.lang_id = lang_id.min(4);
    }

    pub fn set_keyboard(&mut self, kbd_id: u8) {
        self.kbd_id = kbd_id.min(4);
    }

    pub const fn kbd_code(kbd_id: u8) -> &'static [u8] {
        match kbd_id {
            1 => b"UK",
            2 => b"DE",
            3 => b"FR",
            4 => b"ES",
            _ => b"US",
        }
    }

    /// Replace the identity list shown on the lock/login screen and select `active_id`.
    pub fn set_identities(&mut self, list: &[LockIdentity], active_id: u32, tpm_present: bool) {
        self.count = list.len().min(MAX_LOCK_IDENTITIES);
        for (i, item) in list.iter().take(self.count).enumerate() {
            self.identities[i] = *item;
        }
        self.tpm_present = tpm_present;
        self.selected = self.identities[..self.count].iter().position(|i| i.id == active_id).unwrap_or(0);
    }

    pub fn selected_identity(&self) -> Option<&LockIdentity> {
        (self.count > 0).then(|| &self.identities[self.selected.min(self.count - 1)])
    }

    /// Engage the unforgeable lock/login screen and wipe any leftover passphrase bytes.
    pub fn engage(&mut self, mode: LockMode, reason: LockReason) {
        self.active = true;
        self.mode = mode;
        self.reason = reason;
        self.clear_passphrase();
        self.error_len = 0;
    }

    /// Disengage the lock screen and wipe passphrase bytes immediately.
    pub fn unlock(&mut self) {
        self.clear_passphrase();
        self.error_len = 0;
        self.active = false;
    }

    /// Show an error message (e.g. wrong passphrase or throttle wait) and wipe the typed passphrase.
    pub fn set_error(&mut self, msg: &[u8]) {
        self.clear_passphrase();
        self.error.fill(0);
        self.error_len = sanitize_label(msg, &mut self.error);
    }

    pub fn passphrase(&self) -> &[u8] {
        &self.pass[..self.pass_len]
    }

    pub fn pass_len(&self) -> usize {
        self.pass_len
    }

    /// Explicitly wipe the passphrase buffer with an optimization barrier.
    pub fn clear_passphrase(&mut self) {
        self.pass.fill(0);
        core::hint::black_box(&self.pass);
        self.pass_len = 0;
    }

    pub fn error_bytes(&self) -> &[u8] {
        &self.error[..self.error_len]
    }

    fn current_id(&self) -> u32 {
        self.selected_identity().map_or(1, |i| i.id)
    }

    /// Process a key press while locked. Blocks every window/session escape shortcut.
    pub fn key(&mut self, key_val: u32, pressed: bool) -> LockOutcome {
        const CTRL: u32 = 1 << 17;
        const ALT: u32 = 1 << 18;
        const SUPER: u32 = 1 << 19;
        const UP: u32 = 0x101;
        const DOWN: u32 = 0x102;
        if !pressed {
            return LockOutcome::None;
        }
        let base = key_val & 0xFFFF;
        let mods = key_val & (CTRL | ALT | SUPER);
        // Ctrl+U clears the passphrase field.
        if (key_val & CTRL) != 0 && (base == u32::from(b'u') || base == u32::from(b'U') || base == 0x15) {
            self.clear_passphrase();
            return LockOutcome::Changed;
        }
        if mods != 0 {
            // Never leak modified shortcuts (Super+Esc, Ctrl+Alt+Esc, Alt+Tab, Super+L, etc.).
            return LockOutcome::None;
        }
        match base {
            0x0A | 0x0D => LockOutcome::Submit { identity_id: self.current_id() },
            0x08 => {
                if self.pass_len > 0 {
                    // Pop one complete UTF-8 character (handles Latin-1 accented characters too).
                    let mut new_len = self.pass_len - 1;
                    while new_len > 0 && (self.pass[new_len] & 0xC0) == 0x80 {
                        new_len -= 1;
                    }
                    self.pass[new_len..self.pass_len].fill(0);
                    self.pass_len = new_len;
                    core::hint::black_box(&self.pass);
                    return LockOutcome::Changed;
                }
                LockOutcome::None
            }
            0x09 | DOWN if self.mode == LockMode::Login && self.count > 1 => {
                self.selected = (self.selected + 1) % self.count;
                self.clear_passphrase();
                self.error_len = 0;
                LockOutcome::Changed
            }
            UP if self.mode == LockMode::Login && self.count > 1 => {
                self.selected = (self.selected + self.count - 1) % self.count;
                self.clear_passphrase();
                self.error_len = 0;
                LockOutcome::Changed
            }
            0x20..=0x7E | 0xA0..=0xFF => {
                if let Some(ch) = char::from_u32(base) {
                    let mut tmp = [0u8; 4];
                    let bytes = ch.encode_utf8(&mut tmp).as_bytes();
                    if self.pass_len + bytes.len() <= MAX_PASS_BYTES {
                        self.pass[self.pass_len..self.pass_len + bytes.len()].copy_from_slice(bytes);
                        self.pass_len += bytes.len();
                        self.error_len = 0;
                        return LockOutcome::Changed;
                    }
                }
                LockOutcome::None
            }
            _ => LockOutcome::None,
        }
    }

    fn layout(&self, out_w: u32, out_h: u32, line_h: u32) -> LockRects {
        let card_w = 420u32.min(out_w.saturating_sub(32)).max(240.min(out_w));
        let show_switcher = self.mode == LockMode::Login && self.count > 1;
        let switcher_h = if show_switcher { line_h + 18 } else { 0 };
        let field_h = (line_h + 22).max(40);
        let btn_h = (line_h + 18).max(38);
        let foot_h = if self.error_len > 0 { 28 } else { 0 };
        // Place the passphrase field cleanly across vertical center (out_h / 2) with room above for the ambient clock.
        let header_h = 88 + switcher_h;
        let card_h = (header_h + field_h + btn_h + 38 + foot_h).min(out_h.saturating_sub(64).max(180));
        let cx = (out_w.saturating_sub(card_w) / 2) as i32;
        let cy = ((out_h as i32) / 2 - header_h as i32 - (field_h as i32) / 2)
            .clamp(56, (out_h.saturating_sub(card_h + 48)) as i32);
        let card = Rect::new(cx, cy, card_w, card_h);

        let mut id_pills = [Rect::EMPTY; MAX_LOCK_IDENTITIES];
        let mut id_count = 0usize;
        if show_switcher {
            let n = self.count.min(4);
            let gap = 8u32;
            let total_w = card_w.saturating_sub(48);
            let pw = (total_w.saturating_sub(gap * (n as u32).saturating_sub(1))) / n.max(1) as u32;
            for (i, slot) in id_pills.iter_mut().enumerate().take(n) {
                *slot = Rect::new(cx + 24 + (i as u32 * (pw + gap)) as i32, cy + 78, pw, line_h + 12);
            }
            id_count = n;
        }
        let fy = cy + header_h as i32;
        let field = Rect::new(cx + 24, fy, card_w.saturating_sub(48), field_h);
        let unlock_btn = Rect::new(cx + 24, fy + field_h as i32 + 14, card_w.saturating_sub(48), btn_h);

        // Top-right keyboard layout pill (to the left of TPM badge).
        let pill_h = (line_h + 10).max(26);
        let kbd_w = 48u32;
        let kbd_pill = Rect::new(out_w as i32 - 122 - kbd_w as i32, 18, kbd_w, pill_h);

        // Bottom-right corner power controls: Rest / Reboot / Off.
        let p_h = (line_h + 12).max(28);
        let p_y = out_h as i32 - p_h as i32 - 20;
        let mut rx = out_w as i32 - 20;
        let widths = [58u32, 68, 56]; // Off, Reboot, Rest (right to left)
        let mut power_btns = [Rect::EMPTY; 3];
        // Index 0 = Sleep (Rest), 1 = Reboot, 2 = Off (left to right)
        rx -= widths[0] as i32;
        power_btns[2] = Rect::new(rx, p_y, widths[0], p_h);
        rx -= 8 + widths[1] as i32;
        power_btns[1] = Rect::new(rx, p_y, widths[1], p_h);
        rx -= 8 + widths[2] as i32;
        power_btns[0] = Rect::new(rx, p_y, widths[2], p_h);

        LockRects { card, field, unlock_btn, id_pills, id_count, kbd_pill, power_btns }
    }

    /// Process pointer movement and left clicks in primary-output coordinates while locked.
    pub fn pointer(&mut self, local: Point, left_pressed: bool, out_w: u32, out_h: u32, line_h: u32) -> LockOutcome {
        let r = self.layout(out_w, out_h, line_h);
        let mut next_hover = LockHover::None;
        if r.unlock_btn.contains_point(local) {
            next_hover = LockHover::Unlock;
        } else if r.kbd_pill.contains_point(local) {
            next_hover = LockHover::KbdPill;
        } else if let Some(i) = r.id_pills[..r.id_count].iter().position(|p| p.contains_point(local)) {
            next_hover = LockHover::Identity(i);
        } else if let Some(i) = r.power_btns.iter().position(|p| p.contains_point(local)) {
            next_hover = LockHover::Power(i);
        }
        let hover_changed = next_hover != self.hover;
        self.hover = next_hover;

        if !left_pressed {
            return if hover_changed { LockOutcome::Changed } else { LockOutcome::None };
        }
        match next_hover {
            LockHover::Identity(i) => {
                if self.selected != i {
                    self.selected = i;
                    self.clear_passphrase();
                    self.error_len = 0;
                    return LockOutcome::Changed;
                }
                LockOutcome::None
            }
            LockHover::Unlock => LockOutcome::Submit { identity_id: self.current_id() },
            LockHover::KbdPill => LockOutcome::CycleKeyboard,
            LockHover::Power(0) => LockOutcome::Power(PowerAction::Sleep),
            LockHover::Power(1) => LockOutcome::Power(PowerAction::Reboot),
            LockHover::Power(2) => LockOutcome::Power(PowerAction::Off),
            _ => if hover_changed { LockOutcome::Changed } else { LockOutcome::None },
        }
    }

    /// Context-aware cursor shape for primary-output local position `local` while locked.
    pub fn cursor_at(&self, local: Point, out_w: u32, out_h: u32, line_h: u32) -> crate::pixel::CursorKind {
        let r = self.layout(out_w, out_h, line_h);
        if r.field.contains_point(local) {
            return crate::pixel::CursorKind::Text;
        }
        if r.unlock_btn.contains_point(local)
            || r.kbd_pill.contains_point(local)
            || r.id_pills[..r.id_count].iter().any(|p| p.contains_point(local))
            || r.power_btns.iter().any(|p| p.contains_point(local))
        {
            return crate::pixel::CursorKind::Pointer;
        }
        crate::pixel::CursorKind::Default
    }

    /// Colour of the top-right `TPM 2.0` status indicator based on hardware presence and sealing state:
    /// - Green (`status_ok`): hardware TPM 2.0 present and active credential sealed by TPM 2.0.
    /// - Amber (`trust_sandbox`): hardware TPM 2.0 present, active credential not TPM-sealed.
    /// - Red (`ind_alert_red`): hardware TPM 2.0 unavailable.
    pub fn tpm_badge_color(&self, theme: &Theme) -> u32 {
        if self.tpm_present && self.selected_identity().is_some_and(|i| i.seal_tpm) {
            theme.status_ok
        } else if self.tpm_present {
            theme.trust_sandbox
        } else {
            theme.ind_alert_red
        }
    }

    /// Render the unforgeable Minimal Ambient Greeter covering 100% of `output`.
    #[allow(clippy::too_many_arguments)]
    pub fn render(
        &self,
        canvas: &mut Canvas<'_>,
        clip: Rect,
        theme: &Theme,
        text: &mut dyn TextRender,
        tray: &DockTrayState,
        is_primary: bool,
        line_h: u32,
    ) {
        self.render_with_backdrop(canvas, clip, theme, text, tray, is_primary, line_h, None);
    }

    /// Render the unforgeable Minimal Ambient Greeter with an optional cached procedural backdrop.
    #[allow(clippy::too_many_arguments)]
    pub fn render_with_backdrop(
        &self,
        canvas: &mut Canvas<'_>,
        clip: Rect,
        theme: &Theme,
        text: &mut dyn TextRender,
        tray: &DockTrayState,
        is_primary: bool,
        line_h: u32,
        backdrop: Option<(&[u32], u32, u32)>,
    ) {
        let out = canvas.bounds();
        // Opaque backdrop across 100% of the output: zero client window pixels can ever show through.
        if let Some((bg, bw, bh)) = backdrop
            && bw == out.w
            && bh == out.h
        {
            canvas.blit_backdrop(clip, bg, bw, bh);
            // Subtle dim veil for clean contrast behind ambient clock and auth card.
            if theme.focus_ring < 2 {
                canvas.fill_rect(clip, out, (0x34 << 24) | (theme.desktop_bg & 0x00FF_FFFF));
            }
        } else {
            canvas.fill_rect(clip, out, theme.desktop_bg);
        }

        // Minimal corner header: D-OS trust mark top-left; Keyboard + TPM 2.0 pills top-right.
        let r = self.layout(out.w, out.h, line_h);
        let top_mid = r.kbd_pill.y + (r.kbd_pill.h / 2) as i32;
        canvas.fill_circle(clip, 24, top_mid, 4, theme.trust_system);
        text.draw(canvas, clip, 36, top_mid, b"D-OS", TextRole::Title, theme.text_primary, 120);

        let tpm_label = b"TPM 2.0";
        let tpm_color = self.tpm_badge_color(theme);
        let tpm_pill = Rect::new(out.w as i32 - 110, r.kbd_pill.y, 92, r.kbd_pill.h);
        let pill_bg = if theme.focus_ring >= 2 { theme.surface_raised } else { theme.dock_bg };
        canvas.fill_rounded_rect(clip, tpm_pill, tpm_pill.h / 2, pill_bg, theme.dock_border);
        canvas.fill_circle(clip, tpm_pill.x + 12, top_mid, 3, tpm_color);
        text.draw(canvas, clip, tpm_pill.x + 22, top_mid, tpm_label, TextRole::Small, tpm_color, tpm_pill.w.saturating_sub(26));

        if !is_primary {
            let msg = b"Display locked";
            let mw = text.measure(msg, TextRole::Body);
            text.draw(canvas, clip, (out.w.saturating_sub(mw) / 2) as i32, (out.h / 2) as i32, msg, TextRole::Body, theme.text_muted, out.w);
            return;
        }

        // Clickable keyboard layout pill.
        let kbd_fill = if self.hover == LockHover::KbdPill { theme.btn_hover } else { pill_bg };
        let kbd_border = if self.hover == LockHover::KbdPill { theme.accent_ring } else { theme.dock_border };
        canvas.fill_rounded_rect(clip, r.kbd_pill, r.kbd_pill.h / 2, kbd_fill, kbd_border);
        let klbl = Self::kbd_code(self.kbd_id);
        let kw = text.measure(klbl, TextRole::Small);
        text.draw(canvas, clip, r.kbd_pill.x + (r.kbd_pill.w.saturating_sub(kw) / 2) as i32, top_mid, klbl, TextRole::Small, theme.text_primary, r.kbd_pill.w);

        // Oversized centered ambient clock above the auth card.
        if tray.clock_valid && r.card.y > 90 {
            let clk = [
                b'0' + (tray.hour / 10),
                b'0' + (tray.hour % 10),
                b':',
                b'0' + (tray.minute / 10),
                b'0' + (tray.minute % 10),
            ];
            let cw = text.measure(&clk, TextRole::Hero);
            let clk_y = (r.card.y - 52).max(58);
            text.draw(canvas, clip, (out.w.saturating_sub(cw) / 2) as i32, clk_y, &clk, TextRole::Hero, theme.text_primary, out.w);
        }

        // Centered floating authentication card with layered elevation shadow.
        let card_r = theme.radius + 6;
        if theme.focus_ring < 2 {
            canvas.draw_shadow(clip, r.card, card_r, 5, 110);
        }
        let card_bg = if theme.focus_ring >= 2 { theme.surface_raised } else { theme.dock_bg };
        canvas.fill_rounded_rect(clip, r.card, card_r, card_bg, theme.border_active);
        if theme.focus_ring > 1 {
            canvas.fill_rounded_rect(clip, r.card.inset(1), card_r.saturating_sub(1), 0, theme.accent_ring);
        }

        // User monogram avatar circle + Display name + localized reason subtitle.
        let id = self.selected_identity();
        let name_label = id.map_or(b"Local User".as_slice(), |i| i.display_bytes());
        let av_cx = r.card.x + 42;
        let av_cy = r.card.y + 42;
        canvas.fill_circle(clip, av_cx, av_cy, 18, theme.accent);
        let initial = [name_label.first().copied().unwrap_or(b'U').to_ascii_uppercase()];
        let iw = text.measure(&initial, TextRole::Large);
        text.draw(canvas, clip, av_cx - (iw as i32) / 2, av_cy, &initial, TextRole::Large, theme.text_on_accent, 24);

        let text_x = r.card.x + 72;
        let text_w = r.card.w.saturating_sub(96);
        text.draw(canvas, clip, text_x, r.card.y + 33, name_label, TextRole::Large, theme.text_primary, text_w);
        text.draw(canvas, clip, text_x, r.card.y + 55, self.reason.label_for(self.lang_id), TextRole::Small, theme.text_muted, text_w);

        // Optional identity selector pills in Login mode.
        for (i, pill) in r.id_pills.iter().enumerate().take(r.id_count) {
            let sel = i == self.selected;
            let hov = self.hover == LockHover::Identity(i);
            let fill = if sel {
                theme.accent
            } else if hov {
                theme.btn_hover
            } else {
                theme.input_bg
            };
            let border = if sel || hov { theme.accent_ring } else { theme.border_inactive };
            let fg = if sel { theme.text_on_accent } else { theme.text_primary };
            canvas.fill_rounded_rect(clip, *pill, theme.radius, fill, border);
            let lbl = self.identities[i].name_bytes();
            let lw = text.measure(lbl, TextRole::Small).min(pill.w.saturating_sub(12));
            text.draw(canvas, clip, pill.x + (pill.w.saturating_sub(lw) / 2) as i32, pill.y + (pill.h / 2) as i32, lbl, TextRole::Small, fg, lw + 2);
        }

        // Masked passphrase field with crisp circular dots.
        canvas.fill_rounded_rect(clip, r.field, theme.radius, theme.input_bg, theme.accent_ring);
        let fy = r.field.y + (r.field.h / 2) as i32;
        if self.pass_len == 0 {
            let ph = if id.is_some_and(|i| !i.enrolled) {
                match self.lang_id {
                    2 => b"Enter druecken zum Anmelden (kein Passwort)".as_slice(),
                    3 => b"Appuyez sur Entree (aucun mot de passe)".as_slice(),
                    4 => b"Pulsa Enter para entrar (sin contrasena)".as_slice(),
                    _ => b"Press Enter to sign in (no passphrase set)".as_slice(),
                }
            } else {
                match self.lang_id {
                    2 => b"Passphrase eingeben".as_slice(),
                    3 => b"Entrer la phrase de passe".as_slice(),
                    4 => b"Introduce la contrasena".as_slice(),
                    _ => b"Enter passphrase".as_slice(),
                }
            };
            text.draw(canvas, clip, r.field.x + 12, fy, ph, TextRole::Body, theme.text_muted, r.field.w.saturating_sub(24));
        } else {
            let shown = core::str::from_utf8(&self.pass[..self.pass_len])
                .map_or(self.pass_len, |s| s.chars().count())
                .min(28);
            let step = 11i32;
            let mut dx = r.field.x + 16;
            let max_x = r.field.x + r.field.w as i32 - 20;
            for _ in 0..shown {
                if dx + 4 > max_x {
                    break;
                }
                canvas.fill_circle(clip, dx, fy, 3, theme.text_primary);
                dx += step;
            }
            let cx = dx.min(max_x);
            canvas.fill_rect(clip, Rect::new(cx, fy - (line_h as i32 / 2) + 2, 2, line_h.saturating_sub(4).max(6)), theme.accent_ring);
        }

        // Primary Unlock / Sign In button with hover highlight.
        let btn_fill = if self.hover == LockHover::Unlock { theme.accent_hover } else { theme.accent };
        canvas.fill_rounded_rect(clip, r.unlock_btn, theme.radius, btn_fill, 0);
        let btn_lbl = if self.mode == LockMode::Login {
            match self.lang_id {
                2 => b"Anmelden".as_slice(),
                3 => b"Se connecter".as_slice(),
                4 => b"Iniciar sesion".as_slice(),
                _ => b"Sign In".as_slice(),
            }
        } else {
            match self.lang_id {
                2 => b"Entsperren".as_slice(),
                3 => b"Deverrouiller".as_slice(),
                4 => b"Desbloquear".as_slice(),
                _ => b"Unlock".as_slice(),
            }
        };
        let bw = text.measure(btn_lbl, TextRole::Body);
        text.draw(
            canvas,
            clip,
            r.unlock_btn.x + (r.unlock_btn.w.saturating_sub(bw) / 2) as i32,
            r.unlock_btn.y + (r.unlock_btn.h / 2) as i32,
            btn_lbl,
            TextRole::Body,
            theme.text_on_accent,
            r.unlock_btn.w,
        );

        // Error message below button when authentication fails.
        if self.error_len > 0 {
            let foot_y = r.unlock_btn.y + r.unlock_btn.h as i32 + 20;
            text.draw(canvas, clip, r.card.x + 24, foot_y, self.error_bytes(), TextRole::Small, theme.ind_alert_red, r.card.w.saturating_sub(48));
        }

        // Bottom-right corner power pills (Rest / Reboot / Off).
        let p_labels: [&[u8]; 3] = [b"Rest", b"Reboot", b"Off"];
        for (i, (&pb, &pl)) in r.power_btns.iter().zip(p_labels.iter()).enumerate() {
            let hov = self.hover == LockHover::Power(i);
            let fill = if hov {
                if i == 2 { theme.btn_close_hover } else { theme.btn_hover }
            } else {
                pill_bg
            };
            let border = if hov { theme.accent_ring } else { theme.dock_border };
            let fg = if hov && i == 2 { theme.text_on_accent } else { theme.text_muted };
            canvas.fill_rounded_rect(clip, pb, pb.h / 2, fill, border);
            let pw = text.measure(pl, TextRole::Small);
            text.draw(canvas, clip, pb.x + (pb.w.saturating_sub(pw) / 2) as i32, pb.y + (pb.h / 2) as i32, pl, TextRole::Small, fg, pb.w);
        }
    }
}
