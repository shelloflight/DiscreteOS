//! `console.dx` (bundled in `terminal.dapp`): the graphical terminal. A window showing the
//! terminal's shell session (one session: the same history, scrollback and running commands as the
//! text console), drawn with the monospace face (Iosevka Term with Nerd Font symbols) in the
//! theme's colours.
//!
//! Features:
//! - Theme-aware ANSI 16-color palettes (Dark Slate, Midnight Obsidian, Light Paper, High Contrast)
//! - Smooth 3-line mouse wheel scrollback via `VIEW_SCROLL` (zero key leakage into raw TUI apps)
//! - Subtle top-right scrollback indicator pill when viewing history
//! - Mouse drag cell selection + `Ctrl+Shift+C` copy / `Ctrl+Shift+V` paste via compositor clipboard
//! - Per-window font zoom (`Ctrl+=` / `Ctrl+-` / `Ctrl+0`) with live title feedback

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dosawmi::{Rect, Theme, UiSettings};
use dosui::{FontText, TextStyle};
use libd::awmi::{self as wire, Event, Window};
use libd::proto::{self, HEADER, Header, key};
use libd::sys::{self, Handle};
use libd::{Mapping, Port, Startup, println, svc, term};

use crate::app::{canvas_of, settings_of, text_engine};

const KEY_WIN: u64 = 2;
const KEY_VIEW: u64 = 3;
const CALL_NS: u64 = 5_000_000_000;
/// The window's first size, in cells.
const START_COLS: u32 = 100;
const START_ROWS: u32 = 30;
const ZOOM_MIN: u16 = 70;
const ZOOM_MAX: u16 = 180;
const ZOOM_STEP: u16 = 10;

/// The 16 colours of the session (`term::*`) in a theme: soft on dark themes, deep WCAG-readable
/// tones on Light Paper, and vivid on High Contrast.
fn palette(t: &Theme, contrast: bool) -> [u32; 16] {
    let soft_dark = [
        0,
        0xFF6B_8AF7, // blue
        0xFF5E_C98B, // green
        0xFF4F_C1C9, // cyan
        0xFFE5_6B78, // red
        0xFFC0_8AD6, // magenta
        0xFFE0_A458, // brown/yellow
        0,
        0,
        0,
        0xFF86_E3AD, // light green
        0xFF79_D8DF, // light cyan
        0xFFF2_8B96, // light red
        0xFFD5_A9E8, // light magenta
        0xFFF2_C879, // yellow
        0xFFFF_FFFF, // white
    ];
    let light = [
        0,
        0xFF1D_4ED8, // deep blue
        0xFF15_803D, // forest green
        0xFF0E_7490, // deep teal
        0xFFB9_1C1C, // crimson
        0xFF7E_22CE, // deep plum
        0xFF9A_3412, // burnt sienna
        0,
        0,
        0,
        0xFF16_6534, // bright green (deep for light bg)
        0xFF03_69A1, // bright cyan
        0xFFDC_2626, // bright red
        0xFF93_33EA, // bright magenta
        0xFFB4_5309, // amber
        0xFF0F_172A, // dark ink
    ];
    let bright = [
        0,
        0xFF8A_9BFF,
        0xFF4A_DE80,
        0xFF22_D3EE,
        0xFFFF_5555,
        0xFFE8_79F9,
        0xFFFB_BF24,
        0,
        0,
        0,
        0xFF86_EFAC,
        0xFF67_E8F9,
        0xFFFF_8A8A,
        0xFFF0_ABFC,
        0xFFFD_E047,
        0xFFFF_FFFF,
    ];
    let mut p = if contrast {
        bright
    } else if t.is_light() {
        light
    } else {
        soft_dark
    };
    p[0] = t.client_bg;
    p[7] = t.text_primary;
    p[8] = t.text_muted;
    p[9] = t.accent_ring;
    p
}

struct Term {
    win: Window,
    back: Vec<u32>,
    grid: Option<Mapping>,
    cols: u32,
    rows: u32,
    cell_w: u32,
    cell_h: u32,
    ascent: i32,
    pad: u32,
    in_flight: bool,
    /// Rows to draw again (start, end), and whether the whole window must be.
    dirty: Option<(u32, u32)>,
    full: bool,
    focused: bool,
    /// Linear cell selection `(start_col, start_row)` -> `(end_col, end_row)`.
    sel_start: Option<(u32, u32)>,
    sel_end: Option<(u32, u32)>,
    selecting: bool,
    /// Local font zoom percentage (`70..=180`, default `100`).
    zoom: u16,
    last_scroll: u32,
}

/// One call on the view channel; the reply header and its handle (if any).
fn view_call(view: Handle, op: u32, a: u64) -> Option<(Header, Handle)> {
    let mut req = [0u8; HEADER];
    Header { txid: 0, op, status: 0, a, b: 0 }.put(&mut req);
    let mut rep = [0u8; HEADER];
    let mut hs = [0 as Handle; 1];
    let (n, nh) = sys::channel_call_h(view, &req, &[], &mut rep, &mut hs, CALL_NS).ok()?;
    let h = Header::get(&rep[..n])?;
    let hd = if nh > 0 { hs[0] } else { 0 };
    if h.status != 0 {
        if hd != 0 {
            sys::handle_close(hd);
        }
        return None;
    }
    Some((h, hd))
}

impl Term {
    fn metrics(text: &FontText<'_>) -> (u32, u32, i32) {
        let st = text.style(TextStyle::Mono);
        let cw = (text.engine.advance64(st, 'M') + 32) / 64;
        let m = text.engine.metrics(st);
        (cw.max(4) as u32, m.height.max(8) as u32, m.ascent)
    }

    fn open(ep: Handle, view: Handle, text: &FontText<'_>, out_bounds: Option<(u32, u32)>) -> Option<Term> {
        let (cell_w, cell_h, ascent) = Self::metrics(text);
        let pad = 8;
        let (max_w, max_h) = match out_bounds {
            Some((ow, oh)) => (ow.saturating_sub(48).max(360), oh.saturating_sub(110).max(240)),
            None => (1440, 880),
        };
        let w = (START_COLS * cell_w + pad * 2).clamp(360, max_w);
        let h = (START_ROWS * cell_h + pad * 2).clamp(240, max_h);
        let win = Window::new(ep, w, h, wire::FLAGS_DEFAULT, b"Terminal").ok()?;
        let back = alloc::vec![0u32; (win.width as usize) * (win.height as usize)];
        let mut t = Term {
            win,
            back,
            grid: None,
            cols: 0,
            rows: 0,
            cell_w,
            cell_h,
            ascent,
            pad,
            in_flight: false,
            dirty: None,
            full: true,
            focused: true,
            sel_start: None,
            sel_end: None,
            selecting: false,
            zoom: 100,
            last_scroll: 0,
        };
        t.fit();
        let (hdr, vmo) = view_call(view, term::VIEW_ATTACH, u64::from(t.cols) | u64::from(t.rows) << 32)?;
        if vmo == 0 {
            return None;
        }
        match Mapping::of_ro(vmo, hdr.a) {
            Ok(m) => t.grid = Some(m),
            Err(e) => {
                println!("console: cannot map the terminal grid ({})", sys::status(e));
                sys::handle_close(vmo);
                return None;
            }
        }
        println!("console: terminal window {} open ({}x{} cells of {}x{} px)", t.win.id, t.cols, t.rows, cell_w, cell_h);
        Some(t)
    }

    /// The grid that fits the window.
    fn fit(&mut self) {
        self.cols = (self.win.width.saturating_sub(self.pad * 2) / self.cell_w).clamp(20, term::VIEW_MAX_COLS);
        self.rows = (self.win.height.saturating_sub(self.pad * 2) / self.cell_h).clamp(5, term::VIEW_MAX_ROWS);
    }

    fn mark(&mut self, a: u32, b: u32) {
        self.dirty = Some(match self.dirty {
            Some((x, y)) => (x.min(a), y.max(b)),
            None => (a, b),
        });
    }

    fn cell_at(&self, px: i32, py: i32) -> (u32, u32) {
        let pad = self.pad as i32;
        let col = ((px - pad).max(0) as u32 / self.cell_w.max(1)).min(self.cols.saturating_sub(1));
        let row = ((py - pad).max(0) as u32 / self.cell_h.max(1)).min(self.rows.saturating_sub(1));
        (col, row)
    }

    fn sel_range(&self) -> Option<((u32, u32), (u32, u32))> {
        let a = self.sel_start?;
        let b = self.sel_end?;
        if a == b {
            return None;
        }
        if (a.1, a.0) <= (b.1, b.0) {
            Some((a, b))
        } else {
            Some((b, a))
        }
    }

    fn extract_selection(&self) -> Option<String> {
        let ((sx, sy), (ex, ey)) = self.sel_range()?;
        let grid = self.grid.as_ref()?;
        if grid.r32(0) != term::VIEW_MAGIC {
            return None;
        }
        let gc = grid.r32(4).min(self.cols);
        let gr = grid.r32(8).min(self.rows);
        if gc == 0 || gr == 0 {
            return None;
        }
        let mut out = String::new();
        for y in sy.min(gr - 1)..=ey.min(gr - 1) {
            let x0 = if y == sy { sx } else { 0 };
            let x1 = if y == ey { ex.min(gc - 1) } else { gc - 1 };
            let mut line = String::new();
            for x in x0..=x1 {
                let cell = grid.r32((term::VIEW_HEADER + ((y * gc + x) as usize) * 4) as u64);
                let ch = char::from_u32(cell & 0x1F_FFFF).unwrap_or(' ');
                line.push(ch);
            }
            let trimmed = line.trim_end_matches(' ');
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
        }
        (!out.is_empty()).then_some(out)
    }

    fn clear_selection(&mut self) {
        if let Some(((_, sy), (_, ey))) = self.sel_range() {
            self.mark(sy, ey + 1);
        }
        self.sel_start = None;
        self.sel_end = None;
        self.selecting = false;
    }

    fn cursor_row(&self) -> Option<u32> {
        let grid = self.grid.as_ref()?;
        if grid.r32(0) != term::VIEW_MAGIC {
            return None;
        }
        let cy = grid.r32(16);
        (cy < self.rows).then_some(cy)
    }

    fn update_title(&mut self) {
        if self.zoom == 100 {
            let _ = self.win.set_title(b"Terminal");
        } else {
            let t = format!("Terminal ({}%)", self.zoom);
            let _ = self.win.set_title(t.as_bytes());
        }
    }

    fn apply_scale(&mut self, text: &mut FontText<'_>, base_scale: u16, view: Handle) {
        let eff = ((u32::from(base_scale) * u32::from(self.zoom)) / 100).clamp(70, 240) as u16;
        text.scale = eff;
        (self.cell_w, self.cell_h, self.ascent) = Self::metrics(text);
        let (oc, or) = (self.cols, self.rows);
        self.fit();
        if (oc, or) != (self.cols, self.rows) {
            let _ = view_call(view, term::VIEW_RESIZE, u64::from(self.cols) | u64::from(self.rows) << 32);
        }
        self.clear_selection();
        self.full = true;
    }

    fn draw(&mut self, text: &mut FontText<'_>, theme: &Theme, contrast: bool) {
        if self.in_flight || (self.dirty.is_none() && !self.full) {
            return;
        }
        let (gc, gr, cx, cy, scroll) = {
            let Some(grid) = self.grid.as_ref() else { return };
            if grid.r32(0) != term::VIEW_MAGIC {
                return;
            }
            (
                grid.r32(4).min(self.cols),
                grid.r32(8).min(self.rows),
                grid.r32(12),
                grid.r32(16),
                grid.r32(24),
            )
        };
        if scroll != self.last_scroll {
            self.last_scroll = scroll;
            self.mark(0, gr.min(3));
        }

        let pal = palette(theme, contrast);
        let (rows_from, rows_to) = if self.full { (0, gr) } else { self.dirty.unwrap_or((0, 0)) };
        let (rows_from, rows_to) = (rows_from.min(gr), rows_to.min(gr));
        let full = self.full;
        let focused = self.focused;
        let sel_range = self.sel_range();
        let (cw, ch, pad, ascent) = (self.cell_w, self.cell_h, self.pad as i32, self.ascent);
        let st = text.style(TextStyle::Mono);
        let (ww, wh) = (self.win.width, self.win.height);
        let need = (ww as usize) * (wh as usize);
        if self.back.len() != need {
            self.back.resize(need, pal[0]);
        }
        let Some(grid) = self.grid.as_ref() else { return };
        let Some(mut c) = dosawmi::Canvas::new(&mut self.back, ww, wh, ww) else { return };
        let all = c.bounds();
        if full {
            c.fill_rect(all, all, pal[0]);
        }
        let sel_bg = theme.accent;
        let sel_fg = theme.text_on_accent;
        for y in rows_from..rows_to {
            let py = pad + (y * ch) as i32;
            let row = Rect::new(0, py, all.w, ch);
            c.fill_rect(row, row, pal[0]);
            for x in 0..gc {
                let cell = grid.r32((term::VIEW_HEADER + ((y * gc + x) as usize) * 4) as u64);
                let ch_ = char::from_u32(cell & 0x1F_FFFF).unwrap_or('?');
                let attr = (cell >> 24) as u8;
                let (mut fg, mut bg) = (pal[usize::from(attr & 0xF)], pal[usize::from(attr >> 4)]);
                let at_cursor = x == cx && y == cy;
                let selected = sel_range.is_some_and(|((sx, sy), (ex, ey))| (y, x) >= (sy, sx) && (y, x) <= (ey, ex));
                if selected {
                    bg = sel_bg;
                    fg = sel_fg;
                }
                if at_cursor && focused {
                    (fg, bg) = (pal[0], theme.accent_ring);
                }
                let px = pad + (x * cw) as i32;
                let cell_r = Rect::new(px, py, cw, ch);
                if bg != pal[0] {
                    c.fill_rect(cell_r, cell_r, bg);
                }
                if at_cursor && !focused {
                    c.stroke_rect(cell_r, cell_r, theme.accent_ring);
                }
                if ch_ != ' ' {
                    text.draw_cell(&mut c, cell_r, px, py + ascent, st, ch_, fg);
                }
            }
        }
        // Subtle scrollback pill in top-right when scrolled into history.
        if scroll > 0 && (full || rows_from < 3) {
            let badge_txt = format!("↑ {} line{}", scroll, if scroll == 1 { "" } else { "s" });
            let bst = text.style(TextStyle::Small);
            let bm = text.engine.metrics(bst);
            let bw = (text.width(TextStyle::Small, &badge_txt) + 18).min(all.w.saturating_sub(16));
            let bh = (bm.height.max(12) as u32 + 6).min(28);
            let br = Rect::new(all.w as i32 - bw as i32 - 10, 6, bw, bh);
            c.fill_rounded_rect(all, br, bh / 2, theme.surface_raised, theme.accent);
            let tx = br.x + 9;
            let ty = br.y + ((bh as i32 - bm.height) / 2) + bm.ascent;
            text.draw_at(&mut c, br, tx, ty, &badge_txt, bst, theme.text_primary, bw.saturating_sub(12));
        }

        let damage: Vec<(i32, i32, u32, u32)> = if full {
            Vec::new()
        } else if rows_to > rows_from {
            let y0 = if rows_from == 0 { 0 } else { pad + (rows_from * ch) as i32 };
            let y1 = pad + (rows_to * ch) as i32;
            alloc::vec![(0, y0, all.w, (y1 - y0).max(0) as u32)]
        } else {
            self.dirty = None;
            return;
        };
        if let Some(front) = canvas_of(&mut self.win) {
            if full {
                front.pixels[..need].copy_from_slice(&self.back[..need]);
            } else {
                let y0 = if rows_from == 0 { 0 } else { (pad + (rows_from * ch) as i32).max(0) as usize };
                let y1 = (pad + (rows_to * ch) as i32).min(wh as i32).max(0) as usize;
                let stride = ww as usize;
                if y1 > y0 {
                    front.pixels[y0 * stride..y1 * stride].copy_from_slice(&self.back[y0 * stride..y1 * stride]);
                }
            }
        }
        self.full = false;
        self.dirty = None;
        if self.win.commit(&damage).is_ok() {
            self.in_flight = true;
        }
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer the kernel passed to the entry point.
    if !unsafe { libd::init(s, "terminal") } {
        return 1;
    }
    let ep = wire::window_endpoint();
    let view = svc::endpoint(b"terminal.view");
    if ep == 0 || view == 0 {
        println!("console: needs awmi.window and terminal.view");
        return 1;
    }
    let Ok(port) = Port::new(8) else { return 1 };
    port.arm(ep, sys::READABLE | sys::PEER_CLOSED, KEY_WIN);
    port.arm(view, sys::READABLE | sys::PEER_CLOSED, KEY_VIEW);
    let mut text = text_engine(ep, "console");
    let mut theme = Theme::DARK_SLATE;
    let mut settings = UiSettings::DEFAULT;
    let mut out_bounds: Option<(u32, u32)> = None;
    // Drain any initial EVT_SETTINGS / EVT_SESSION sent on connect before creating the window.
    while let Ok(Some(ev)) = wire::next_event(ep, 0) {
        match ev {
            Event::Settings { settings: s, theme: th } => {
                (theme, settings) = settings_of(s, &th);
                text.scale = settings.text_scale;
            }
            Event::Session { active: true, width, height, .. } if width >= 360 && height >= 240 => {
                out_bounds = Some((width, height));
            }
            _ => {}
        }
    }
    let Some(mut tm) = Term::open(ep, view, &text, out_bounds) else {
        return 1;
    };
    tm.draw(&mut text, &theme, settings.theme == dosawmi::ThemeId::HighContrast);
    let detach = |view: Handle| {
        let _ = view_call(view, term::VIEW_DETACH, 0);
    };
    loop {
        let Some((k, _)) = port.wait(sys::WAIT_FOREVER) else { continue };
        match k {
            KEY_VIEW => {
                let mut buf = [0u8; HEADER + 16];
                loop {
                    match sys::channel_read(view, &mut buf, 0) {
                        Ok(n) => {
                            if let Some(h) = Header::get(&buf[..n as usize])
                                && h.op == term::VIEW_DAMAGE
                            {
                                tm.mark(h.a as u32, h.b as u32);
                            }
                        }
                        Err(sys::ERR_SHOULD_WAIT) => {
                            port.arm(view, sys::READABLE | sys::PEER_CLOSED, KEY_VIEW);
                            break;
                        }
                        Err(_) => {
                            detach(view);
                            return 0;
                        }
                    }
                }
                tm.draw(&mut text, &theme, settings.theme == dosawmi::ThemeId::HighContrast);
            }
            _ => {
                loop {
                    let ev = match wire::next_event(ep, 0) {
                        Ok(Some(e)) => e,
                        Ok(None) => {
                            port.arm(ep, sys::READABLE | sys::PEER_CLOSED, KEY_WIN);
                            break;
                        }
                        Err(_) => {
                            detach(view);
                            return 0;
                        }
                    };
                    match ev {
                        Event::Settings { settings: s, theme: th } => {
                            (theme, settings) = settings_of(s, &th);
                            tm.apply_scale(&mut text, settings.text_scale, view);
                        }
                        Event::Session { active: false, .. } => {
                            detach(view);
                            return 0;
                        }
                        Event::Close { window } if tm.win.id == window => {
                            detach(view);
                            return 0;
                        }
                        Event::Configure { window, width, height, state } if tm.win.id == window => {
                            tm.focused = state & wire::STATE_FOCUSED != 0;
                            if tm.win.resize(width, height).is_ok() {
                                let (oc, or) = (tm.cols, tm.rows);
                                tm.fit();
                                if (oc, or) != (tm.cols, tm.rows) {
                                    let _ = view_call(view, term::VIEW_RESIZE, u64::from(tm.cols) | u64::from(tm.rows) << 32);
                                }
                            }
                            tm.clear_selection();
                            tm.full = true;
                        }
                        Event::Focus { window, focused } if tm.win.id == window => {
                            tm.focused = focused;
                            if let Some(cy) = tm.cursor_row() {
                                tm.mark(cy, cy + 1);
                            } else {
                                tm.full = true;
                            }
                        }
                        Event::Key { key: kv, .. } => {
                            if kv & key::RELEASE == 0 {
                                let ctrl = kv & key::CTRL != 0;
                                let shift = kv & key::SHIFT != 0;
                                let base = kv & key::MASK;
                                if ctrl && shift && (base == 0x03 || base == b'c' as u32 || base == b'C' as u32) {
                                    if let Some(sel) = tm.extract_selection() {
                                        let _ = wire::clipboard_set(ep, sel.as_bytes());
                                        tm.clear_selection();
                                    }
                                } else if ctrl && shift && (base == 0x16 || base == b'v' as u32 || base == b'V' as u32) {
                                    if let Ok(bytes) = wire::clipboard_get(ep)
                                        && let Ok(s) = core::str::from_utf8(&bytes)
                                    {
                                        tm.clear_selection();
                                        for ch in s.chars().take(4096) {
                                            let code = if ch == '\n' { 0x0Du32 } else { ch as u32 };
                                            if code == 0x0D || (0x20..=0x7E).contains(&code) || (0xA0..=0xFF).contains(&code) {
                                                proto::send(view, term::VIEW_KEY, u64::from(code), 0);
                                            }
                                        }
                                    }
                                } else if ctrl && (base == b'=' as u32 || base == b'+' as u32) {
                                    let next = (tm.zoom + ZOOM_STEP).min(ZOOM_MAX);
                                    if next != tm.zoom {
                                        tm.zoom = next;
                                        tm.apply_scale(&mut text, settings.text_scale, view);
                                        tm.update_title();
                                    }
                                } else if ctrl && (base == b'-' as u32 || base == b'_' as u32) {
                                    let next = tm.zoom.saturating_sub(ZOOM_STEP).max(ZOOM_MIN);
                                    if next != tm.zoom {
                                        tm.zoom = next;
                                        tm.apply_scale(&mut text, settings.text_scale, view);
                                        tm.update_title();
                                    }
                                } else if ctrl && base == b'0' as u32 {
                                    if tm.zoom != 100 {
                                        tm.zoom = 100;
                                        tm.apply_scale(&mut text, settings.text_scale, view);
                                        tm.update_title();
                                    }
                                } else {
                                    tm.clear_selection();
                                    proto::send(view, term::VIEW_KEY, u64::from(kv), 0);
                                }
                            }
                        }
                        Event::Pointer { kind, x, y, buttons, wheel, .. } => match kind {
                            wire::PTR_WHEEL if wheel != 0 => {
                                let delta = i64::from(wheel) * 3;
                                proto::send(view, term::VIEW_SCROLL, delta as u64, 0);
                            }
                            wire::PTR_BUTTON => {
                                if buttons & 1 != 0 {
                                    let old = tm.sel_range();
                                    let c = tm.cell_at(x, y);
                                    tm.sel_start = Some(c);
                                    tm.sel_end = Some(c);
                                    tm.selecting = true;
                                    if let Some(((_, sy), (_, ey))) = old {
                                        tm.mark(sy, ey + 1);
                                    }
                                } else {
                                    tm.selecting = false;
                                }
                            }
                            wire::PTR_MOVE if tm.selecting && (buttons & 1 != 0) => {
                                let prev_end = tm.sel_end;
                                let c = tm.cell_at(x, y);
                                if prev_end != Some(c) {
                                    let old = tm.sel_range();
                                    tm.sel_end = Some(c);
                                    if let Some(((_, sy), (_, ey))) = old {
                                        tm.mark(sy, ey + 1);
                                    }
                                    if let Some(((_, sy), (_, ey))) = tm.sel_range() {
                                        tm.mark(sy, ey + 1);
                                    }
                                }
                            }
                            _ => {}
                        },
                        Event::FrameDone { window, .. } if tm.win.id == window => {
                            tm.in_flight = false;
                        }
                        _ => {}
                    }
                }
                // Draw once after draining the entire event burst.
                tm.draw(&mut text, &theme, settings.theme == dosawmi::ThemeId::HighContrast);
            }
        }
    }
}
