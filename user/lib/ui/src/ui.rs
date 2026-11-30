//! The toolkit runtime: lays out an app's view, keeps the state that outlives a build (focus,
//! hover, carets, scroll offsets, transitions) by node key, turns keys and pointer events into
//! the app's messages, and repaints only what changed.
//!
//! Keyboard first (docs/ui.md): Tab / Shift+Tab move the focus through every control, Enter and
//! Space activate, arrows step sliders and move through lists, PgUp/PgDn scroll. A focus ring in
//! the accent tint shows where keyboard focus is (wider in High Contrast). Hover and press fade in
//! over ~110 ms unless motion is reduced.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use dosawmi::{Canvas, DamageSet, Point, Rect, Theme, UiSettings};

use crate::font_text::{FontText, TextStyle};
use crate::view::{Align, ButtonKind, Key, Kind, Length, Node, RichSpan, Tone};

const TRANSITION_NS: u64 = 110_000_000;
const DOUBLE_CLICK_NS: u64 = 450_000_000;

/// Key values (`libd::proto::key`).
mod k {
    pub const UP: u32 = 0x101;
    pub const DOWN: u32 = 0x102;
    pub const LEFT: u32 = 0x103;
    pub const RIGHT: u32 = 0x104;
    pub const HOME: u32 = 0x105;
    pub const END: u32 = 0x106;
    pub const PAGE_UP: u32 = 0x107;
    pub const PAGE_DOWN: u32 = 0x108;
    pub const DELETE: u32 = 0x10A;
    pub const SHIFT: u32 = 1 << 16;
    pub const CTRL: u32 = 1 << 17;
    pub const ALT: u32 = 1 << 18;
    pub const SUPER: u32 = 1 << 19;
    pub const RELEASE: u32 = 1 << 20;
}

/// FNV-1a.
#[derive(Clone, Copy)]
struct H(u64);

impl H {
    const fn new() -> H {
        H(0xcbf2_9ce4_8422_2325)
    }
    fn bytes(mut self, b: &[u8]) -> H {
        for &x in b {
            self.0 ^= u64::from(x);
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3);
        }
        self
    }
    fn u64(self, v: u64) -> H {
        self.bytes(&v.to_le_bytes())
    }
    fn rect(self, r: Rect) -> H {
        self.u64(u64::from(r.x as u32) | u64::from(r.y as u32) << 32).u64(u64::from(r.w) | u64::from(r.h) << 32)
    }
}

/// One laid-out node (preorder, parallel to the view's nodes).
#[derive(Clone, Copy)]
struct Laid {
    key: Key,
    rect: Rect,
    /// What of it can be seen (scroll viewports of its ancestors, the window).
    clip: Rect,
    parent: usize,
    tag: u8,
    focusable: bool,
    /// Hash of how it looks (its kind's data), without state.
    vis: u64,
    /// The last signature (vis + rect + state) it was painted with.
    sig: u64,
}

impl Laid {
    /// Where it can paint: its rectangle (with room for the focus ring), clipped.
    fn painted(&self) -> Rect {
        let r = if self.focusable { Rect::new(self.rect.x - 5, self.rect.y - 5, self.rect.w + 10, self.rect.h + 10) } else { self.rect };
        r.intersect(self.clip)
    }
}

const TAG_COLUMN: u8 = 1;
const TAG_ROW: u8 = 2;
const TAG_SCROLL: u8 = 4;
const TAG_TEXTAREA: u8 = 15;
const MAX_TEXTAREA_BYTES: usize = 262_144;

pub struct Ui<M> {
    root: Option<Node<M>>,
    laid: Vec<Laid>,
    damage: DamageSet,
    pub theme: Theme,
    pub settings: UiSettings,
    w: u32,
    h: u32,
    now: u64,
    focus: Option<Key>,
    /// The focus moved by keyboard (the ring shows); a click hides it.
    focus_visible: bool,
    window_focused: bool,
    hover: Option<Key>,
    pressed: Option<Key>,
    buttons: u8,
    carets: Vec<(Key, usize)>,
    anchors: Vec<(Key, usize)>,
    scrolls: Vec<(Key, i32)>,
    content_h: Vec<(Key, u32)>,
    trans: Vec<(Key, u64)>,
    slider_drag: Option<Key>,
    text_drag: Option<Key>,
    last_click: Option<(Key, u64)>,
    clipboard_in: String,
    clipboard_out: Option<String>,
    active_cursor_lc: Option<(usize, usize)>,
}

fn find<T: Copy>(v: &[(Key, T)], key: Key) -> Option<T> {
    v.iter().find(|e| e.0 == key).map(|e| e.1)
}

fn set<T: Copy>(v: &mut Vec<(Key, T)>, key: Key, val: T) {
    match v.iter_mut().find(|e| e.0 == key) {
        Some(e) => e.1 = val,
        None => v.push((key, val)),
    }
}

fn mix(a: u32, b: u32, t: u32) -> u32 {
    let t = t.min(255);
    let ch = |s: u32| {
        let (x, y) = ((a >> s) & 0xFF, (b >> s) & 0xFF);
        ((x * (255 - t) + y * t) / 255) << s
    };
    ch(24) | ch(16) | ch(8) | ch(0)
}

/// Fade `color` in from fully transparent without darkening its RGB channels toward black.
fn fade_alpha(color: u32, t: u32) -> u32 {
    let a = ((color >> 24) & 0xFF) * t.min(255) / 255;
    (color & 0x00FF_FFFF) | (a << 24)
}

struct RichPiece {
    line: usize,
    x: u32,
    w: u32,
    span_idx: usize,
    start: usize,
    end: usize,
}

fn span_style<M>(s: &RichSpan<M>) -> TextStyle {
    if s.mono {
        TextStyle::Mono
    } else if s.bold {
        TextStyle::Label
    } else {
        TextStyle::Body
    }
}

/// Word-wrap mixed inline [`RichSpan`]s into positioned pieces within `max_w`.
fn layout_rich_spans<M>(spans: &[RichSpan<M>], max_w: u32, text: &FontText<'_>) -> (Vec<RichPiece>, u32, usize) {
    let max_w = max_w.max(40);
    let mut pieces = Vec::new();
    let mut line = 0usize;
    let mut x = 0u32;
    let mut max_line_w = 0u32;

    for (si, sp) in spans.iter().enumerate() {
        let st = span_style(sp);
        let bytes = sp.text.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            // Split token by token (preserving spaces cleanly).
            let tok_start = pos;
            if bytes[pos] == b' ' {
                while pos < bytes.len() && bytes[pos] == b' ' {
                    pos += 1;
                }
            } else {
                while pos < bytes.len() && bytes[pos] != b' ' {
                    pos += 1;
                }
            }
            let slice = &sp.text[tok_start..pos];
            let tw = text.width(st, slice);
            if x > 0 && x + tw > max_w && slice != " " {
                max_line_w = max_line_w.max(x);
                line += 1;
                x = 0;
            }
            if x == 0 && slice.trim().is_empty() {
                continue;
            }
            pieces.push(RichPiece { line, x, w: tw, span_idx: si, start: tok_start, end: pos });
            x += tw;
        }
    }
    max_line_w = max_line_w.max(x);
    let total_lines = if pieces.is_empty() { 1 } else { line + 1 };
    (pieces, max_line_w, total_lines)
}

/// Ensure a CSS foreground colour stays readable against the active D-OS surface background.
fn readable_fg(css_color: u32, surface_bg: u32) -> u32 {
    let lum = |c: u32| -> u32 {
        let r = (c >> 16) & 0xFF;
        let g = (c >> 8) & 0xFF;
        let b = c & 0xFF;
        (r * 299 + g * 587 + b * 114) / 1000
    };
    let bg_l = lum(surface_bg);
    let fg_l = lum(css_color);
    if bg_l < 110 && fg_l < 95 {
        // Dark theme + very dark CSS text -> brighten smoothly while keeping hue.
        let boost = |ch: u32| (ch + 150).min(240);
        0xFF00_0000
            | (boost((css_color >> 16) & 0xFF) << 16)
            | (boost((css_color >> 8) & 0xFF) << 8)
            | boost(css_color & 0xFF)
    } else if bg_l > 160 && fg_l > 180 {
        let dim = |ch: u32| ch / 3;
        0xFF00_0000
            | (dim((css_color >> 16) & 0xFF) << 16)
            | (dim((css_color >> 8) & 0xFF) << 8)
            | dim(css_color & 0xFF)
    } else {
        css_color | 0xFF00_0000
    }
}

fn flatten<'a, M>(n: &'a Node<M>, out: &mut Vec<&'a Node<M>>) {
    out.push(n);
    for c in &n.children {
        flatten(c, out);
    }
}

/// Layout context.
struct Cx<'a> {
    text: &'a FontText<'a>,
    scale: u32,
    scrolls: &'a [(Key, i32)],
    content_h: Vec<(Key, u32)>,
    out: Vec<Laid>,
}

impl Cx<'_> {
    fn s(&self, v: u32) -> u32 {
        v * self.scale / 100
    }

    fn lh(&self, st: TextStyle) -> u32 {
        self.text.line_height(st)
    }

    fn length(&self, l: Length, auto: u32, avail: u32) -> u32 {
        match l {
            Length::Auto => auto,
            Length::Px(v) => self.s(v),
            Length::Fill => avail.max(auto),
        }
    }

    /// The preferred size of `n` given `avail_w` pixels of width.
    fn measure<M>(&self, n: &Node<M>, avail_w: u32) -> (u32, u32) {
        let p = self.s(u32::from(n.padding));
        let g = self.s(u32::from(n.gap));
        let inner = avail_w.saturating_sub(p * 2);
        let (w, h) = match &n.kind {
            Kind::Column | Kind::Panel | Kind::Scroll => {
                let mut w = 0u32;
                let mut h = 0u32;
                for (i, c) in n.children.iter().enumerate() {
                    let (cw, ch) = self.measure(c, inner);
                    w = w.max(cw);
                    h += ch + if i > 0 { g } else { 0 };
                }
                (w + p * 2, h + p * 2)
            }
            Kind::Row => {
                let mut w = 0u32;
                let mut h = 0u32;
                for (i, c) in n.children.iter().enumerate() {
                    let (cw, ch) = self.measure(c, inner);
                    w += cw + if i > 0 { g } else { 0 };
                    h = h.max(ch);
                }
                (w + p * 2, h + p * 2)
            }
            Kind::Spacer => (0, 0),
            Kind::Divider => (0, 1),
            Kind::Text { text, style, wrap, .. } => {
                let lh = self.lh(*style);
                if *wrap {
                    let mut lines = Vec::new();
                    self.text.engine.wrap(self.text.style(*style), text, inner.max(1), &mut lines);
                    let w = lines.iter().map(|&(a, b)| self.text.width(*style, &text[a..b])).max().unwrap_or(0);
                    (w + p * 2, lh * lines.len().max(1) as u32 + p * 2)
                } else {
                    (self.text.width(*style, text) + p * 2, lh + p * 2)
                }
            }
            Kind::Button { label, kind, .. } => match kind {
                ButtonKind::Ghost => (self.text.width(TextStyle::Label, label) + self.s(18), (self.lh(TextStyle::Label) + self.s(10)).max(self.s(28))),
                _ => (self.text.width(TextStyle::Label, label) + self.s(24), (self.lh(TextStyle::Label) + self.s(12)).max(self.s(30))),
            },
            Kind::Checkbox { label, .. } => (self.s(24) + self.text.width(TextStyle::Body, label), self.lh(TextStyle::Body).max(self.s(16)) + self.s(10)),
            Kind::Toggle { label, .. } => (self.s(44) + self.text.width(TextStyle::Body, label), self.lh(TextStyle::Body).max(self.s(18)) + self.s(10)),
            Kind::Slider { .. } => (self.s(220), self.s(28)),
            Kind::Input { .. } => (self.s(260), self.lh(TextStyle::Body) + self.s(18)),
            Kind::TextArea { .. } => (self.s(360), self.lh(TextStyle::Mono) * 8 + self.s(16)),
            Kind::Item { label, detail, .. } => {
                (self.text.width(TextStyle::Body, label) + self.text.width(TextStyle::Small, detail) + self.s(48), self.lh(TextStyle::Body) + self.s(18))
            }
            Kind::Progress { .. } => (self.s(220), self.s(8)),
            Kind::Image { width, height, .. } => {
                let w = (*width).max(1);
                let h = (*height).max(1);
                let max_w = inner.max(32);
                if w > max_w {
                    let sh = ((u64::from(h) * u64::from(max_w)) / u64::from(w)).max(1) as u32;
                    (max_w + p * 2, sh + p * 2)
                } else {
                    (w + p * 2, h + p * 2)
                }
            }
            Kind::RichText { spans, bg, border } => {
                let box_pad = if bg.is_some() || border.is_some() { self.s(8) } else { 0 };
                let avail = inner.saturating_sub(box_pad * 2).max(40);
                let (_, mw, lines) = layout_rich_spans(spans, avail, self.text);
                let lh = self.lh(TextStyle::Body) + self.s(2);
                (mw + (p + box_pad) * 2, lh * (lines as u32) + (p + box_pad) * 2)
            }
            Kind::Badge { text, .. } => {
                (self.text.width(TextStyle::Small, text) + self.s(16), (self.lh(TextStyle::Small) + self.s(8)).max(self.s(22)))
            }
        };
        (self.length(n.width, w, 0), self.length(n.height, h, 0))
    }

    #[allow(clippy::too_many_arguments)]
    fn arrange<M>(&mut self, n: &Node<M>, rect: Rect, clip: Rect, parent: usize, parent_key: Key, idx: usize) {
        let key = n.key.unwrap_or_else(|| H::new().u64(parent_key).u64(idx as u64).u64(u64::from(n.kind.tag())).0);
        let me = self.out.len();
        self.out.push(Laid { key, rect, clip, parent, tag: n.kind.tag(), focusable: n.kind.focusable(), vis: visual_hash(n), sig: 0 });
        let p = self.s(u32::from(n.padding));
        let g = self.s(u32::from(n.gap)) as i32;
        let inner = rect.inset(p);
        match &n.kind {
            Kind::Column | Kind::Panel => {
                // Keep children clipped inside their container so overflow never paints over sibling
                // panels or status bars; leave a small margin inside Panel padding for focus rings.
                let child_clip = if matches!(n.kind, Kind::Panel) {
                    clip.intersect(rect.inset(p.saturating_sub(self.s(3).max(2))))
                } else {
                    clip.intersect(rect)
                };
                let sizes: Vec<(u32, u32)> = n.children.iter().map(|c| self.measure(c, inner.w)).collect();
                let fills = n.children.iter().filter(|c| c.height == Length::Fill).count() as u32;
                let fixed: u32 = n.children.iter().zip(&sizes).filter(|(c, _)| c.height != Length::Fill).map(|(_, s)| s.1).sum::<u32>()
                    + g.max(0) as u32 * n.children.len().saturating_sub(1) as u32;
                let extra = inner.h.saturating_sub(fixed);
                let mut y = inner.y;
                let mut left = fills;
                let mut pool = extra;
                for (i, (c, &(mw, mh))) in n.children.iter().zip(&sizes).enumerate() {
                    let ch = if c.height == Length::Fill {
                        let share = if left <= 1 { pool } else { extra / fills };
                        left = left.saturating_sub(1);
                        pool = pool.saturating_sub(share);
                        share
                    } else {
                        mh
                    };
                    let cw = match c.width {
                        Length::Fill => inner.w,
                        Length::Px(_) => mw.min(inner.w),
                        Length::Auto => if n.align == Align::Stretch { inner.w } else { mw.min(inner.w) },
                    };
                    let x = match n.align {
                        Align::Center => inner.x + (inner.w.saturating_sub(cw) / 2) as i32,
                        Align::End => inner.x + inner.w.saturating_sub(cw) as i32,
                        _ => inner.x,
                    };
                    self.arrange(c, Rect::new(x, y, cw, ch), child_clip, me, key, i);
                    y += ch as i32 + g;
                }
            }
            Kind::Row => {
                let child_clip = clip.intersect(rect);
                let sizes: Vec<(u32, u32)> = n.children.iter().map(|c| self.measure(c, inner.w)).collect();
                let fills = n.children.iter().filter(|c| c.width == Length::Fill).count() as u32;
                let total_gaps = g.max(0) as u32 * n.children.len().saturating_sub(1) as u32;
                let avail_w = inner.w.saturating_sub(total_gaps);
                let fixed_sum: u32 = n.children.iter().zip(&sizes).filter(|(c, _)| c.width != Length::Fill).map(|(_, s)| s.0).sum();
                let has_content_fill = n.children.iter().any(|c| c.width == Length::Fill && !matches!(c.kind, Kind::Spacer));
                let reserve_fill = if has_content_fill { (avail_w / 3).min(self.s(220)) } else { 0 };
                let max_fixed = avail_w.saturating_sub(reserve_fill);
                let shrink = fixed_sum > max_fixed && fixed_sum > 0;
                let mut fixed_widths: Vec<u32> = Vec::with_capacity(n.children.len());
                let mut actual_fixed = 0u32;
                for (c, &(mw, _)) in n.children.iter().zip(&sizes) {
                    if c.width == Length::Fill {
                        fixed_widths.push(0);
                    } else {
                        let w = if shrink {
                            ((u64::from(mw) * u64::from(max_fixed)) / u64::from(fixed_sum)) as u32
                        } else {
                            mw.min(avail_w)
                        };
                        fixed_widths.push(w);
                        actual_fixed = actual_fixed.saturating_add(w);
                    }
                }
                let extra = avail_w.saturating_sub(actual_fixed);
                let mut x = inner.x;
                let mut left = fills;
                let mut pool = extra;
                for (i, (c, &(_, mh))) in n.children.iter().zip(&sizes).enumerate() {
                    let cw = if c.width == Length::Fill {
                        let share = if left <= 1 { pool } else { extra / fills };
                        left = left.saturating_sub(1);
                        pool = pool.saturating_sub(share);
                        share
                    } else {
                        fixed_widths[i]
                    };
                    let ch = match c.height {
                        Length::Fill => inner.h,
                        Length::Px(_) => mh.min(inner.h),
                        Length::Auto => if n.align == Align::Stretch { inner.h } else { mh.min(inner.h) },
                    };
                    let y = match n.align {
                        Align::Center => inner.y + (inner.h as i32 - ch as i32) / 2,
                        Align::End => inner.y + inner.h as i32 - ch as i32,
                        _ => inner.y,
                    };
                    self.arrange(c, Rect::new(x, y, cw, ch), child_clip, me, key, i);
                    x += cw as i32 + g;
                }
            }
            Kind::Scroll => {
                let content: u32 = n.children.iter().map(|c| self.measure(c, inner.w).1).max().unwrap_or(0).max(inner.h);
                set(&mut self.content_h, key, content);
                let max_off = content.saturating_sub(inner.h) as i32;
                let off = find(self.scrolls, key).unwrap_or(0).clamp(0, max_off);
                let view = clip.intersect(inner);
                for (i, c) in n.children.iter().enumerate() {
                    self.arrange(c, Rect::new(inner.x, inner.y - off, inner.w, content), view, me, key, i);
                }
            }
            _ => {}
        }
    }
}

fn visual_hash<M>(n: &Node<M>) -> u64 {
    let h = H::new().u64(u64::from(n.kind.tag()));
    match &n.kind {
        Kind::Text { text, style, tone, color, wrap } => h.bytes(text.as_bytes()).u64(*style as u64 | (*tone as u64) << 8 | u64::from(*wrap) << 16).u64(u64::from(color.unwrap_or(0))),
        Kind::Button { label, kind, on_press } => h.bytes(label.as_bytes()).u64(*kind as u64 | u64::from(on_press.is_some()) << 8),
        Kind::Checkbox { label, checked, .. } | Kind::Toggle { label, on: checked, .. } => h.bytes(label.as_bytes()).u64(u64::from(*checked)),
        Kind::Slider { value, min, max, .. } => h.u64(*value as u64).u64(*min as u64).u64(*max as u64),
        Kind::Input { value, placeholder, secret, .. } => h.bytes(value.as_bytes()).bytes(b"\0").bytes(placeholder.as_bytes()).u64(u64::from(*secret)),
        Kind::TextArea { value, placeholder, line_numbers, read_only, .. } => {
            h.bytes(value.as_bytes())
                .bytes(b"\0")
                .bytes(placeholder.as_bytes())
                .u64(u64::from(*line_numbers) | (u64::from(*read_only) << 1))
        }
        Kind::Item { label, detail, selected, .. } => h.bytes(label.as_bytes()).bytes(b"\0").bytes(detail.as_bytes()).u64(u64::from(*selected)),
        Kind::Progress { permille } => h.u64(u64::from(*permille)),
        Kind::Image { width, height, pixels } => h.u64(u64::from(*width) | (u64::from(*height) << 32)).u64(Arc::as_ptr(pixels) as usize as u64),
        Kind::RichText { spans, bg, border } => {
            let mut acc = h.u64(u64::from(bg.unwrap_or(0))).u64(u64::from(border.unwrap_or(0)));
            for sp in spans {
                acc = acc
                    .bytes(sp.text.as_bytes())
                    .u64(u64::from(sp.bold) | (u64::from(sp.mono) << 1) | (u64::from(sp.underline) << 2) | (u64::from(sp.on_click.is_some()) << 3))
                    .u64(u64::from(sp.color.unwrap_or(0)));
            }
            acc
        }
        Kind::Badge { text, tone } => h.bytes(text.as_bytes()).u64(*tone as u64),
        _ => h,
    }
    .0
}

impl<M: Clone> Ui<M> {
    pub fn new(theme: Theme, settings: UiSettings) -> Ui<M> {
        Ui {
            root: None,
            laid: Vec::new(),
            damage: DamageSet::new(),
            theme,
            settings,
            w: 0,
            h: 0,
            now: 0,
            focus: None,
            focus_visible: false,
            window_focused: true,
            hover: None,
            pressed: None,
            buttons: 0,
            carets: Vec::new(),
            anchors: Vec::new(),
            scrolls: Vec::new(),
            content_h: Vec::new(),
            trans: Vec::new(),
            slider_drag: None,
            text_drag: None,
            last_click: None,
            clipboard_in: String::new(),
            clipboard_out: None,
            active_cursor_lc: None,
        }
    }

    /// Provide the latest system clipboard contents before dispatching a paste (`Ctrl+V`).
    pub fn set_clipboard(&mut self, text: String) {
        self.clipboard_in = text;
    }

    /// Take text copied/cut (`Ctrl+C`/`Ctrl+X`) by an `Input` or `TextArea` to push to the compositor clipboard.
    pub fn take_clipboard_out(&mut self) -> Option<String> {
        self.clipboard_out.take()
    }

    /// Programmatically move keyboard focus to a keyed control (e.g. `Ctrl+F` search input).
    pub fn set_focus_key(&mut self, key: Key, text: &FontText<'_>) {
        if let Some(idx) = self.index_of(key) {
            self.focus = Some(key);
            self.focus_visible = true;
            self.scroll_into_view(idx, text);
            self.restyle();
        }
    }

    /// 1-based `(line, column)` of the active `TextArea` caret, if any.
    pub fn active_line_col(&self) -> Option<(usize, usize)> {
        self.active_cursor_lc
    }

    /// Move caret (and optional selection anchor) inside a keyed `TextArea` and scroll it into view.
    pub fn set_textarea_caret(&mut self, key: Key, caret: usize, anchor: Option<usize>, value: &str, text: &FontText<'_>) {
        let c = caret.min(value.len());
        let c = (0..=c).rev().find(|&i| value.is_char_boundary(i)).unwrap_or(0);
        let a = anchor.unwrap_or(c).min(value.len());
        let a = (0..=a).rev().find(|&i| value.is_char_boundary(i)).unwrap_or(0);
        set(&mut self.carets, key, c);
        set(&mut self.anchors, key, a);
        if let Some(idx) = self.index_of(key) {
            let rect = self.laid[idx].rect;
            self.ensure_textarea_visible(key, value, c, rect, text);
        }
        self.restyle();
    }

    pub fn size(&self) -> (u32, u32) {
        (self.w, self.h)
    }

    /// The current time (ns, monotonic): transitions advance with it.
    pub fn set_time(&mut self, now: u64) {
        self.now = now;
        if !self.trans.is_empty() {
            self.restyle();
            let now = self.now;
            let reduce = self.settings.reduce_motion;
            self.trans.retain(|&(_, t)| !reduce && now.saturating_sub(t) < TRANSITION_NS * 2);
        }
    }

    /// A transition is running: the app should draw again soon (on its next frame).
    pub fn animating(&self) -> bool {
        !self.settings.reduce_motion && self.trans.iter().any(|&(_, t)| self.now.saturating_sub(t) < TRANSITION_NS)
    }

    /// True when layout or state changes queued repaint damage not yet flushed by `paint()`.
    pub fn has_damage(&self) -> bool {
        !self.damage.is_empty()
    }

    /// New window size: everything is laid out and painted again.
    pub fn resize(&mut self, w: u32, h: u32, text: &FontText<'_>) {
        if (w, h) != (self.w, self.h) {
            self.w = w;
            self.h = h;
            self.relayout(text);
            self.damage_all();
        }
    }

    pub fn set_theme(&mut self, theme: Theme, settings: UiSettings, text: &FontText<'_>) {
        self.theme = theme;
        self.settings = settings;
        self.relayout(text);
        self.damage_all();
    }

    pub fn set_window_focus(&mut self, focused: bool) {
        if self.window_focused != focused {
            self.window_focused = focused;
            self.restyle();
        }
    }

    pub fn damage_all(&mut self) {
        self.damage.add(Rect::new(0, 0, self.w, self.h));
    }

    /// The app's new view (after its state changed).
    pub fn set_view(&mut self, view: Node<M>, text: &FontText<'_>) {
        self.root = Some(view);
        self.relayout(text);
    }

    fn relayout(&mut self, text: &FontText<'_>) {
        let Some(root) = self.root.as_ref() else { return };
        let window = Rect::new(0, 0, self.w, self.h);
        let mut cx = Cx { text, scale: u32::from(self.settings.text_scale), scrolls: &self.scrolls, content_h: Vec::new(), out: Vec::with_capacity(self.laid.len().max(16)) };
        cx.arrange(root, window, window, 0, 0x0D05, 0);
        let (content_h, out) = (cx.content_h, cx.out);
        self.content_h = content_h;
        let old = core::mem::replace(&mut self.laid, out);
        // Forget state of nodes that are gone; keep the focus on a node that still exists.
        let alive = |k: Key, l: &[Laid]| l.iter().any(|x| x.key == k);
        if self.focus.is_some_and(|f| !alive(f, &self.laid)) {
            self.focus = None;
        }
        if self.hover.is_some_and(|f| !alive(f, &self.laid)) {
            self.hover = None;
        }
        if self.last_click.is_some_and(|(k, _)| !alive(k, &self.laid)) {
            self.last_click = None;
        }
        let laid = &self.laid;
        self.carets.retain(|e| alive(e.0, laid));
        self.anchors.retain(|e| alive(e.0, laid));
        self.scrolls.retain(|e| alive(e.0, laid));
        self.compare(&old);
    }

    /// Signatures with the current state; damage where they differ from `old`.
    fn compare(&mut self, old: &[Laid]) {
        let theme_sig = {
            let mut b = [0u8; dosawmi::THEME_BYTES];
            self.theme.encode(&mut b);
            H::new().bytes(&b).u64(self.settings.pack()).u64(u64::from(self.window_focused)).0
        };
        for i in 0..self.laid.len() {
            let l = self.laid[i];
            let state = self.state_of(l.key);
            self.laid[i].sig = H::new().u64(l.vis).rect(l.rect).rect(l.clip).u64(state).u64(theme_sig).0;
        }
        for (i, l) in self.laid.iter().enumerate() {
            if l.tag == TAG_COLUMN || l.tag == TAG_ROW {
                continue; // transparent
            }
            let prev = old.get(i).filter(|o| o.key == l.key).or_else(|| old.iter().find(|o| o.key == l.key));
            match prev {
                Some(o) if o.sig == l.sig => {}
                Some(o) => {
                    self.damage.add(o.painted());
                    self.damage.add(l.painted());
                }
                None => self.damage.add(l.painted()),
            }
        }
        for o in old {
            if o.tag != TAG_COLUMN && o.tag != TAG_ROW && !self.laid.iter().any(|l| l.key == o.key) {
                self.damage.add(o.painted());
            }
        }
    }

    /// State flags in a node's signature.
    fn state_of(&self, key: Key) -> u64 {
        let focused = self.focus == Some(key) && self.window_focused;
        let mut h = H::new().u64(
            u64::from(focused)
                | u64::from(focused && self.focus_visible) << 1
                | u64::from(self.hover == Some(key)) << 2
                | u64::from(self.pressed == Some(key)) << 3
                | u64::from(self.hover_amount(key) / 16) << 8,
        );
        if let Some(c) = find(&self.carets, key) {
            h = h.u64(c as u64);
        }
        if let Some(a) = find(&self.anchors, key) {
            h = h.u64(a as u64 ^ 0xA5A5_5A5A);
        }
        if let Some(sc) = find(&self.scrolls, key) {
            h = h.u64(sc as u64 ^ 0x55AA_55AA);
        }
        h.0
    }

    /// Recompute signatures after a state change (no relayout).
    fn restyle(&mut self) {
        let laid = core::mem::take(&mut self.laid);
        self.laid = laid.clone();
        self.compare(&laid);
    }

    /// 0-255: how far `key` is into its hover state.
    fn hover_amount(&self, key: Key) -> u32 {
        let on = self.hover == Some(key) || self.pressed == Some(key);
        let p = match find(&self.trans, key) {
            Some(t) if !self.settings.reduce_motion => (self.now.saturating_sub(t).min(TRANSITION_NS) * 255 / TRANSITION_NS) as u32,
            _ => 255,
        };
        if on { p } else { 255 - p }
    }

    fn set_hover(&mut self, key: Option<Key>) {
        if self.hover == key {
            return;
        }
        let now = self.now;
        if let Some(old) = self.hover {
            set(&mut self.trans, old, now);
        }
        if let Some(new) = key {
            set(&mut self.trans, new, now);
        }
        self.hover = key;
    }

    fn index_of(&self, key: Key) -> Option<usize> {
        self.laid.iter().position(|l| l.key == key)
    }

    fn focusables(&self) -> Vec<usize> {
        self.laid.iter().enumerate().filter(|(_, l)| l.focusable).map(|(i, _)| i).collect()
    }

    /// Move keyboard focus to the next (`dir` 1) or previous (-1) control.
    pub fn focus_next(&mut self, dir: i32, text: &FontText<'_>) {
        let f = self.focusables();
        if f.is_empty() {
            return;
        }
        let cur = self.focus.and_then(|k| self.index_of(k)).and_then(|i| f.iter().position(|&x| x == i));
        let next = match cur {
            None if dir > 0 => 0,
            None => f.len() - 1,
            Some(c) => (c as i32 + dir).rem_euclid(f.len() as i32) as usize,
        };
        self.focus = Some(self.laid[f[next]].key);
        self.focus_visible = true;
        self.scroll_into_view(f[next], text);
        self.restyle();
    }

    /// Scroll the scroll areas around node `i` so it is visible.
    fn scroll_into_view(&mut self, i: usize, text: &FontText<'_>) {
        let mut changed = false;
        let mut j = i;
        while j != 0 {
            let p = self.laid[j].parent;
            if self.laid[p].tag == TAG_SCROLL {
                let view = self.laid[p].rect;
                let r = self.laid[i].rect;
                let off = find(&self.scrolls, self.laid[p].key).unwrap_or(0);
                let mut n = off;
                if r.y < view.y {
                    n -= view.y - r.y + 4;
                } else if r.bottom() > view.bottom() {
                    n += (r.bottom() - view.bottom()) as i32 + 4;
                }
                if n != off {
                    set(&mut self.scrolls, self.laid[p].key, n.max(0));
                    changed = true;
                }
            }
            j = p;
        }
        if changed {
            self.relayout(text);
        }
    }

    fn scroll_by(&mut self, scroll_idx: usize, dy: i32, text: &FontText<'_>) {
        let key = self.laid[scroll_idx].key;
        if self.laid[scroll_idx].tag == TAG_TEXTAREA {
            let rect = self.laid[scroll_idx].rect;
            let lh = text.line_height(TextStyle::Mono).max(12) as i32;
            let pad = (8 * u32::from(self.settings.text_scale) / 100) as i32;
            let vis_h = (rect.h as i32 - pad * 2).max(lh);
            let lines = self
                .root
                .as_ref()
                .and_then(|r| {
                    let mut nodes = Vec::new();
                    flatten(r, &mut nodes);
                    nodes.get(scroll_idx).and_then(|n| match &n.kind {
                        Kind::TextArea { value, .. } => Some(value.bytes().filter(|&b| b == b'\n').count() as i32 + 1),
                        _ => None,
                    })
                })
                .unwrap_or(1);
            let max = (lines * lh - vis_h).max(0);
            let off = find(&self.scrolls, key).unwrap_or(0);
            let n = (off + dy).clamp(0, max);
            if n != off {
                set(&mut self.scrolls, key, n);
                self.restyle();
            }
            return;
        }
        let view_h = self.laid[scroll_idx].rect.h;
        let max = find(&self.content_h, key).unwrap_or(0).saturating_sub(view_h) as i32;
        let off = find(&self.scrolls, key).unwrap_or(0);
        let n = (off + dy).clamp(0, max.max(0));
        if n != off {
            set(&mut self.scrolls, key, n);
            self.relayout(text);
        }
    }

    fn ensure_textarea_visible(&mut self, key: Key, value: &str, caret: usize, rect: Rect, text: &FontText<'_>) {
        let lh = text.line_height(TextStyle::Mono).max(12) as i32;
        let pad = (8 * u32::from(self.settings.text_scale) / 100) as i32;
        let vis_h = (rect.h as i32 - pad * 2).max(lh);
        let c = caret.min(value.len());
        let caret_line = value[..c].bytes().filter(|&b| b == b'\n').count() as i32;
        let total_lines = value.bytes().filter(|&b| b == b'\n').count() as i32 + 1;
        let max_off = (total_lines * lh - vis_h).max(0);
        let mut off = find(&self.scrolls, key).unwrap_or(0).clamp(0, max_off);
        let cy_top = caret_line * lh;
        let cy_bot = cy_top + lh;
        if cy_top < off {
            off = cy_top;
        } else if cy_bot > off + vis_h {
            off = cy_bot - vis_h;
        }
        set(&mut self.scrolls, key, off.clamp(0, max_off));
    }

    fn textarea_gutter_w(&self, value: &str, line_numbers: bool, text: &FontText<'_>) -> i32 {
        if !line_numbers {
            return 0;
        }
        let lines = value.bytes().filter(|&b| b == b'\n').count() + 1;
        let digits = if lines >= 10000 { 5 } else if lines >= 1000 { 4 } else { 3 };
        let cw = text.width(TextStyle::Mono, "0").max(7);
        let pad = 12 * u32::from(self.settings.text_scale) / 100;
        (cw * digits + pad) as i32
    }

    #[allow(clippy::too_many_arguments)]
    fn textarea_hit(&self, value: &str, line_numbers: bool, rect: Rect, key: Key, x: i32, y: i32, text: &FontText<'_>) -> usize {
        let st = text.style(TextStyle::Mono);
        let pad = (8 * u32::from(self.settings.text_scale) / 100) as i32;
        let gutter = self.textarea_gutter_w(value, line_numbers, text);
        let lh = text.line_height(TextStyle::Mono).max(12) as i32;
        let scroll_y = find(&self.scrolls, key).unwrap_or(0);
        let target_line = ((y - rect.y - pad + scroll_y).max(0) / lh) as usize;
        let mut off = 0usize;
        let mut chosen = value.len();
        for (cur_line, line) in value.split('\n').enumerate() {
            if cur_line == target_line {
                let col_b = text.engine.index_at(st, line, x - rect.x - pad - gutter);
                chosen = (off + col_b).min(value.len());
                break;
            }
            off += line.len() + 1;
        }
        chosen
    }

    fn input_hit(&self, value: &str, secret: bool, rect: Rect, key: Key, x: i32, text: &FontText<'_>) -> usize {
        let st = text.style(TextStyle::Body);
        let pad = (8 * u32::from(self.settings.text_scale) / 100) as i32;
        let inner_w = rect.w.saturating_sub(pad as u32 * 2);
        let caret = find(&self.carets, key).unwrap_or(value.len()).min(value.len());
        let masked;
        let (shown, shown_caret) = if secret {
            masked = "*".repeat(value.chars().count());
            (masked.as_str(), value[..caret].chars().count())
        } else {
            (value, caret)
        };
        let mut carets = Vec::new();
        text.engine.caret_positions(st, shown, &mut carets);
        let cx = (carets.iter().find(|e| e.0 >= shown_caret).map_or(0, |e| e.1) / 64) as i32;
        let shift = (cx - inner_w as i32 + 4).max(0);
        let i = text.engine.index_at(st, shown, x - rect.x - pad + shift);
        if secret {
            value.char_indices().nth(i).map_or(value.len(), |(b, _)| b)
        } else {
            i
        }
    }

    /// A key from the compositor (`proto::key` value). The app's messages.
    pub fn key(&mut self, key: u32, text: &FontText<'_>) -> Vec<M> {
        let mut out = Vec::new();
        if key & k::RELEASE != 0 {
            return out;
        }
        let base = key & 0xFFFF;
        let shift = key & k::SHIFT != 0;
        let ctrl = key & k::CTRL != 0;
        let mods = key & (k::CTRL | k::ALT | k::SUPER);
        // Tab moves focus except when inside an editable TextArea without Shift (inserts 4 spaces).
        let focused_is_editable_textarea = self.focus.and_then(|f| self.index_of(f)).is_some_and(|fi| {
            self.laid[fi].tag == TAG_TEXTAREA
                && self.root.as_ref().is_some_and(|r| {
                    let mut nodes = Vec::new();
                    flatten(r, &mut nodes);
                    matches!(nodes.get(fi).map(|n| &n.kind), Some(Kind::TextArea { read_only: false, on_change: Some(_), .. }))
                })
        });
        if base == 0x09 && mods == 0 && !(focused_is_editable_textarea && !shift) {
            self.focus_next(if shift { -1 } else { 1 }, text);
            return out;
        }
        let is_ctrl = |ch: u8, ctl: u32| -> bool {
            base == ctl || (ctrl && (base == u32::from(ch) || base == u32::from(ch.to_ascii_uppercase())))
        };
        if (base == k::PAGE_UP || base == k::PAGE_DOWN) && mods == 0 {
            if let Some(fi) = self.focus.and_then(|f| self.index_of(f))
                && self.laid[fi].tag == TAG_TEXTAREA
            {
                let page = (self.laid[fi].rect.h as i32 * 8 / 10).max(24);
                self.scroll_by(fi, if base == k::PAGE_UP { -page } else { page }, text);
                return out;
            }
            let sc = self.focus.and_then(|f| self.index_of(f)).and_then(|mut j| {
                while j != 0 {
                    j = self.laid[j].parent;
                    if self.laid[j].tag == TAG_SCROLL {
                        return Some(j);
                    }
                }
                None
            });
            if let Some(s) = sc.or_else(|| self.laid.iter().position(|l| l.tag == TAG_SCROLL)) {
                let page = self.laid[s].rect.h as i32 * 9 / 10;
                self.scroll_by(s, if base == k::PAGE_UP { -page } else { page }, text);
            }
            return out;
        }
        let Some(fi) = self.focus.and_then(|f| self.index_of(f)) else {
            if base == k::DOWN || base == k::UP {
                self.focus_next(if base == k::DOWN { 1 } else { -1 }, text);
            }
            return out;
        };
        let fkey = self.laid[fi].key;
        let frect = self.laid[fi].rect;
        let root = self.root.take();
        let mut move_focus: Option<i32> = None;
        let mut ensure_ta: Option<(String, usize)> = None;
        if let Some(root) = root.as_ref() {
            let mut nodes = Vec::new();
            flatten(root, &mut nodes);
            if let Some(n) = nodes.get(fi) {
                match &n.kind {
                    Kind::Button { on_press: Some(m), .. } if base == 0x0A || base == 0x0D || base == b' ' as u32 => out.push(m.clone()),
                    Kind::Checkbox { on_toggle: Some(m), .. } | Kind::Toggle { on_toggle: Some(m), .. } if base == 0x0A || base == 0x0D || base == b' ' as u32 => out.push(m.clone()),
                    Kind::Item { on_select, on_activate, .. } if base == 0x0A || base == 0x0D => {
                        if let Some(m) = on_activate.as_ref().or(on_select.as_ref()) {
                            out.push(m.clone());
                        }
                    }
                    Kind::Item { on_select: Some(m), .. } if base == b' ' as u32 => out.push(m.clone()),
                    Kind::Slider { value, min, max, step, on_change: Some(f) } => {
                        let v = match base {
                            k::LEFT | k::DOWN => Some(value - step),
                            k::RIGHT | k::UP => Some(value + step),
                            k::HOME => Some(*min),
                            k::END => Some(*max),
                            _ => None,
                        };
                        if let Some(v) = v.map(|v| v.clamp(*min, *max)).filter(|v| v != value) {
                            out.push(f(v));
                        }
                    }
                    Kind::Input { value, secret, on_change: Some(f), on_submit, .. } => {
                        let caret = find(&self.carets, fkey).unwrap_or(value.len()).min(value.len());
                        let caret = (0..=caret).rev().find(|&i| value.is_char_boundary(i)).unwrap_or(0);
                        let anchor = find(&self.anchors, fkey).unwrap_or(caret).min(value.len());
                        let anchor = (0..=anchor).rev().find(|&i| value.is_char_boundary(i)).unwrap_or(caret);
                        let (sel_lo, sel_hi) = if anchor < caret { (anchor, caret) } else { (caret, anchor) };
                        let has_sel = sel_lo != sel_hi;
                        let prev = value[..caret].char_indices().last().map_or(0, |(i, _)| i);
                        let next = value[caret..].chars().next().map_or(caret, |c| caret + c.len_utf8());
                        let mut new_anchor = anchor;
                        let (new_val, new_caret): (Option<String>, usize) = if is_ctrl(b'a', 0x01) {
                            new_anchor = 0;
                            (None, value.len())
                        } else if is_ctrl(b'c', 0x03) {
                            if !*secret && has_sel {
                                self.clipboard_out = Some(String::from(&value[sel_lo..sel_hi]));
                            }
                            (None, caret)
                        } else if is_ctrl(b'x', 0x18) {
                            if !*secret && has_sel {
                                self.clipboard_out = Some(String::from(&value[sel_lo..sel_hi]));
                                new_anchor = sel_lo;
                                (Some([&value[..sel_lo], &value[sel_hi..]].concat()), sel_lo)
                            } else {
                                (None, caret)
                            }
                        } else if is_ctrl(b'v', 0x16) {
                            if !self.clipboard_in.is_empty() {
                                let clean: String = self.clipboard_in.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).take(1024).collect();
                                let mut s = String::with_capacity((value.len() - (sel_hi - sel_lo) + clean.len()).min(1024));
                                s.push_str(&value[..sel_lo]);
                                let rem = 1024usize.saturating_sub(value.len() - (sel_hi - sel_lo));
                                let take_end = (0..=clean.len().min(rem)).rev().find(|&i| clean.is_char_boundary(i)).unwrap_or(0);
                                s.push_str(&clean[..take_end]);
                                let nc = s.len();
                                s.push_str(&value[sel_hi..]);
                                new_anchor = nc;
                                (Some(s), nc)
                            } else {
                                (None, caret)
                            }
                        } else {
                            match base {
                                0x0A | 0x0D => {
                                    if let Some(m) = on_submit {
                                        out.push(m.clone());
                                    }
                                    (None, caret)
                                }
                                0x08 => {
                                    if has_sel {
                                        new_anchor = sel_lo;
                                        (Some([&value[..sel_lo], &value[sel_hi..]].concat()), sel_lo)
                                    } else if caret > 0 {
                                        new_anchor = prev;
                                        (Some([&value[..prev], &value[caret..]].concat()), prev)
                                    } else {
                                        (None, caret)
                                    }
                                }
                                k::DELETE => {
                                    if has_sel {
                                        new_anchor = sel_lo;
                                        (Some([&value[..sel_lo], &value[sel_hi..]].concat()), sel_lo)
                                    } else if caret < value.len() {
                                        new_anchor = caret;
                                        (Some([&value[..caret], &value[next..]].concat()), caret)
                                    } else {
                                        (None, caret)
                                    }
                                }
                                k::LEFT => {
                                    let nc = if !shift && has_sel { sel_lo } else { prev };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::RIGHT => {
                                    let nc = if !shift && has_sel { sel_hi } else { next };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::HOME => {
                                    if !shift { new_anchor = 0; }
                                    (None, 0)
                                }
                                k::END | 0x05 => {
                                    if !shift { new_anchor = value.len(); }
                                    (None, value.len())
                                }
                                0x15 => {
                                    new_anchor = 0;
                                    (Some(String::from(&value[caret..])), 0)
                                }
                                0x20..=0x7E | 0xA0..=0xFF if mods == 0 && (value.len() - (sel_hi - sel_lo)) < 1024 => {
                                    let ch = char::from_u32(base).unwrap_or('?');
                                    let mut s = String::with_capacity(value.len() + ch.len_utf8());
                                    s.push_str(&value[..sel_lo]);
                                    s.push(ch);
                                    let nc = s.len();
                                    s.push_str(&value[sel_hi..]);
                                    new_anchor = nc;
                                    (Some(s), nc)
                                }
                                _ => (None, caret),
                            }
                        };
                        set(&mut self.carets, fkey, new_caret);
                        set(&mut self.anchors, fkey, new_anchor);
                        if let Some(v) = new_val {
                            out.push(f(v));
                        }
                    }
                    Kind::TextArea { value, read_only, on_change, .. } => {
                        let editable = !*read_only && on_change.is_some();
                        let caret = find(&self.carets, fkey).unwrap_or(value.len()).min(value.len());
                        let caret = (0..=caret).rev().find(|&i| value.is_char_boundary(i)).unwrap_or(0);
                        let anchor = find(&self.anchors, fkey).unwrap_or(caret).min(value.len());
                        let anchor = (0..=anchor).rev().find(|&i| value.is_char_boundary(i)).unwrap_or(caret);
                        let (sel_lo, sel_hi) = if anchor < caret { (anchor, caret) } else { (caret, anchor) };
                        let has_sel = sel_lo != sel_hi;
                        let prev = value[..caret].char_indices().last().map_or(0, |(i, _)| i);
                        let next = value[caret..].chars().next().map_or(caret, |c| caret + c.len_utf8());
                        let line_start = value[..caret].rfind('\n').map_or(0, |i| i + 1);
                        let line_end = value[caret..].find('\n').map_or(value.len(), |i| caret + i);
                        let col = value[line_start..caret].chars().count();
                        let mut new_anchor = anchor;
                        let (new_val, new_caret): (Option<String>, usize) = if is_ctrl(b'a', 0x01) {
                            new_anchor = 0;
                            (None, value.len())
                        } else if is_ctrl(b'c', 0x03) {
                            if has_sel {
                                self.clipboard_out = Some(String::from(&value[sel_lo..sel_hi]));
                            }
                            (None, caret)
                        } else if is_ctrl(b'x', 0x18) && editable {
                            if has_sel {
                                self.clipboard_out = Some(String::from(&value[sel_lo..sel_hi]));
                                new_anchor = sel_lo;
                                (Some([&value[..sel_lo], &value[sel_hi..]].concat()), sel_lo)
                            } else {
                                (None, caret)
                            }
                        } else if is_ctrl(b'v', 0x16) && editable {
                            if !self.clipboard_in.is_empty() {
                                let rem = MAX_TEXTAREA_BYTES.saturating_sub(value.len() - (sel_hi - sel_lo));
                                let take_end = (0..=self.clipboard_in.len().min(rem))
                                    .rev()
                                    .find(|&i| self.clipboard_in.is_char_boundary(i))
                                    .unwrap_or(0);
                                let mut s = String::with_capacity(value.len() - (sel_hi - sel_lo) + take_end);
                                s.push_str(&value[..sel_lo]);
                                s.push_str(&self.clipboard_in[..take_end]);
                                let nc = s.len();
                                s.push_str(&value[sel_hi..]);
                                new_anchor = nc;
                                (Some(s), nc)
                            } else {
                                (None, caret)
                            }
                        } else {
                            match base {
                                0x09 if mods == 0 && !shift && editable && (value.len() - (sel_hi - sel_lo) + 4) <= MAX_TEXTAREA_BYTES => {
                                    let mut s = String::with_capacity(value.len() + 4);
                                    s.push_str(&value[..sel_lo]);
                                    s.push_str("    ");
                                    let nc = s.len();
                                    s.push_str(&value[sel_hi..]);
                                    new_anchor = nc;
                                    (Some(s), nc)
                                }
                                0x0A | 0x0D if mods == 0 && editable && (value.len() - (sel_hi - sel_lo)) < MAX_TEXTAREA_BYTES => {
                                    let mut s = String::with_capacity(value.len() + 1);
                                    s.push_str(&value[..sel_lo]);
                                    s.push('\n');
                                    let nc = s.len();
                                    s.push_str(&value[sel_hi..]);
                                    new_anchor = nc;
                                    (Some(s), nc)
                                }
                                0x08 if editable => {
                                    if has_sel {
                                        new_anchor = sel_lo;
                                        (Some([&value[..sel_lo], &value[sel_hi..]].concat()), sel_lo)
                                    } else if caret > 0 {
                                        new_anchor = prev;
                                        (Some([&value[..prev], &value[caret..]].concat()), prev)
                                    } else {
                                        (None, caret)
                                    }
                                }
                                k::DELETE if editable => {
                                    if has_sel {
                                        new_anchor = sel_lo;
                                        (Some([&value[..sel_lo], &value[sel_hi..]].concat()), sel_lo)
                                    } else if caret < value.len() {
                                        new_anchor = caret;
                                        (Some([&value[..caret], &value[next..]].concat()), caret)
                                    } else {
                                        (None, caret)
                                    }
                                }
                                k::LEFT => {
                                    let nc = if !shift && has_sel { sel_lo } else { prev };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::RIGHT => {
                                    let nc = if !shift && has_sel { sel_hi } else { next };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::HOME => {
                                    let nc = if ctrl { 0 } else { line_start };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::END => {
                                    let nc = if ctrl { value.len() } else { line_end };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::UP => {
                                    let nc = if line_start == 0 {
                                        0
                                    } else {
                                        let prev_end = line_start - 1;
                                        let prev_start = value[..prev_end].rfind('\n').map_or(0, |i| i + 1);
                                        value[prev_start..prev_end]
                                            .char_indices()
                                            .nth(col)
                                            .map_or(prev_end, |(i, _)| prev_start + i)
                                    };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                k::DOWN => {
                                    let nc = if line_end >= value.len() {
                                        value.len()
                                    } else {
                                        let next_start = line_end + 1;
                                        let next_end = value[next_start..].find('\n').map_or(value.len(), |i| next_start + i);
                                        value[next_start..next_end]
                                            .char_indices()
                                            .nth(col)
                                            .map_or(next_end, |(i, _)| next_start + i)
                                    };
                                    if !shift { new_anchor = nc; }
                                    (None, nc)
                                }
                                0x20..=0x7E | 0xA0..=0xFF if mods == 0 && editable && (value.len() - (sel_hi - sel_lo)) < MAX_TEXTAREA_BYTES => {
                                    let ch = char::from_u32(base).unwrap_or('?');
                                    let mut s = String::with_capacity(value.len() + ch.len_utf8());
                                    s.push_str(&value[..sel_lo]);
                                    s.push(ch);
                                    let nc = s.len();
                                    s.push_str(&value[sel_hi..]);
                                    new_anchor = nc;
                                    (Some(s), nc)
                                }
                                _ => (None, caret),
                            }
                        };
                        set(&mut self.carets, fkey, new_caret);
                        set(&mut self.anchors, fkey, new_anchor);
                        let active_text = new_val.as_deref().unwrap_or(value.as_str());
                        let c_clamped = new_caret.min(active_text.len());
                        let ls = active_text[..c_clamped].rfind('\n').map_or(0, |i| i + 1);
                        let ln = active_text[..c_clamped].bytes().filter(|&b| b == b'\n').count() + 1;
                        let cl = active_text[ls..c_clamped].chars().count() + 1;
                        self.active_cursor_lc = Some((ln, cl));
                        ensure_ta = Some((String::from(active_text), new_caret));
                        if let (Some(v), Some(f)) = (new_val, on_change) {
                            out.push(f(v));
                        }
                    }
                    _ => {}
                }
                // Arrows move through lists and between plain controls.
                let moves = matches!(n.kind, Kind::Item { .. } | Kind::Button { .. } | Kind::Checkbox { .. } | Kind::Toggle { .. });
                if moves && (base == k::DOWN || base == k::UP) && mods == 0 {
                    move_focus = Some(if base == k::DOWN { 1 } else { -1 });
                }
            }
        }
        self.root = root;
        if let Some((txt, nc)) = ensure_ta {
            self.ensure_textarea_visible(fkey, &txt, nc, frect, text);
        }
        match move_focus {
            Some(dir) => self.focus_next(dir, text),
            None => self.restyle(),
        }
        out
    }

    /// Pointer input in window coordinates. The app's messages.
    pub fn pointer(&mut self, x: i32, y: i32, buttons: u8, wheel: i8, text: &FontText<'_>) -> Vec<M> {
        let mut out = Vec::new();
        let p = Point::new(x, y);
        let prev = self.buttons;
        self.buttons = buttons;
        let down = buttons & 1 != 0 && prev & 1 == 0;
        let up = buttons & 1 == 0 && prev & 1 != 0;
        let right_down = buttons & 2 != 0 && prev & 2 == 0;
        let visible = |l: &Laid| l.rect.intersect(l.clip).contains_point(p);
        let target = self.laid.iter().rposition(|l| l.focusable && visible(l));
        if wheel != 0 {
            if let Some(s) = self.laid.iter().rposition(|l| (l.tag == TAG_SCROLL || l.tag == TAG_TEXTAREA) && visible(l)) {
                let step = (self.text_line(text) * 3) as i32;
                self.scroll_by(s, -i32::from(wheel) * step, text);
            }
            return out;
        }
        self.set_hover(target.map(|i| self.laid[i].key));
        let root = self.root.take();
        if let Some(root) = root.as_ref() {
            let mut nodes = Vec::new();
            flatten(root, &mut nodes);
            if right_down
                && let Some(ti) = target
                && let Some(n) = nodes.get(ti)
                && let Kind::Item { on_secondary: Some(m), .. } = &n.kind
            {
                self.focus = Some(self.laid[ti].key);
                self.focus_visible = false;
                out.push(m.clone());
            }
            // Dragging a slider or text selection follows the pointer.
            let drag = self.slider_drag.or(self.text_drag).and_then(|kk| self.index_of(kk));
            let act = if down { target } else { drag };
            if let Some(i) = act
                && let Some(n) = nodes.get(i)
            {
                let l = self.laid[i];
                if down {
                    self.pressed = Some(l.key);
                    self.focus = Some(l.key);
                    self.focus_visible = false;
                }
                match &n.kind {
                    Kind::Slider { value, min, max, step, on_change: Some(f) } if buttons & 1 != 0 => {
                        self.slider_drag = Some(l.key);
                        let pad = (l.rect.h / 2) as i32;
                        let tw = (l.rect.w as i32 - pad * 2).max(1);
                        let rel = (x - l.rect.x - pad).clamp(0, tw);
                        let span = (max - min).max(1);
                        let raw = min + (rel * span + tw / 2) / tw;
                        let v = (min + ((raw - min + step / 2) / step) * step).clamp(*min, *max);
                        if v != *value {
                            out.push(f(v));
                        }
                    }
                    Kind::Input { value, secret, .. } if buttons & 1 != 0 => {
                        let idx = self.input_hit(value, *secret, l.rect, l.key, x, text);
                        set(&mut self.carets, l.key, idx);
                        if down {
                            set(&mut self.anchors, l.key, idx);
                            self.text_drag = Some(l.key);
                        }
                    }
                    Kind::TextArea { value, line_numbers, .. } if buttons & 1 != 0 => {
                        let chosen = self.textarea_hit(value, *line_numbers, l.rect, l.key, x, y, text);
                        set(&mut self.carets, l.key, chosen);
                        if down {
                            set(&mut self.anchors, l.key, chosen);
                            self.text_drag = Some(l.key);
                        }
                        let ls = value[..chosen].rfind('\n').map_or(0, |k| k + 1);
                        let ln = value[..chosen].bytes().filter(|&b| b == b'\n').count() + 1;
                        let cl = value[ls..chosen].chars().count() + 1;
                        self.active_cursor_lc = Some((ln, cl));
                    }
                    _ => {}
                }
            }
            if up {
                self.slider_drag = None;
                self.text_drag = None;
                if let (Some(pk), Some(t)) = (self.pressed.take(), target)
                    && self.laid[t].key == pk
                    && let Some(n) = nodes.get(t)
                {
                    match &n.kind {
                        Kind::Button { on_press: Some(m), .. } => {
                            self.last_click = None;
                            out.push(m.clone());
                        }
                        Kind::Checkbox { on_toggle: Some(m), .. } | Kind::Toggle { on_toggle: Some(m), .. } => {
                            self.last_click = None;
                            out.push(m.clone());
                        }
                        Kind::Item { on_select, on_activate, .. } => {
                            let is_double = self
                                .last_click
                                .is_some_and(|(k, t)| k == pk && self.now.saturating_sub(t) <= DOUBLE_CLICK_NS);
                            if is_double && let Some(m) = on_activate {
                                self.last_click = None;
                                out.push(m.clone());
                            } else {
                                self.last_click = Some((pk, self.now));
                                if let Some(m) = on_select {
                                    out.push(m.clone());
                                }
                            }
                        }
                        Kind::RichText { spans, bg, border } => {
                            self.last_click = None;
                            let l = self.laid[t];
                            let sc = u32::from(self.settings.text_scale);
                            let p = (u32::from(n.padding) * sc / 100) as i32;
                            let box_pad = if bg.is_some() || border.is_some() { (8 * sc / 100) as i32 } else { 0 };
                            let pad = p + box_pad;
                            let avail = l.rect.w.saturating_sub(pad as u32 * 2).max(40);
                            let (pieces, _, _) = layout_rich_spans(spans, avail, text);
                            let lh = (text.line_height(TextStyle::Body) + (2 * sc / 100)) as i32;
                            let rx = x - (l.rect.x + pad);
                            let ry = y - (l.rect.y + pad);
                            if rx >= 0 && ry >= 0 && lh > 0 {
                                let target_line = (ry / lh) as usize;
                                for pc in &pieces {
                                    if pc.line == target_line && (rx as u32) >= pc.x && (rx as u32) < pc.x + pc.w {
                                        if let Some(ref m) = spans[pc.span_idx].on_click {
                                            out.push(m.clone());
                                        }
                                        break;
                                    }
                                }
                            }
                        }
                        _ => self.last_click = None,
                    }
                }
            }
        }
        if up {
            self.pressed = None;
        }
        self.root = root;
        self.restyle();
        out
    }

    fn text_line(&self, text: &FontText<'_>) -> u32 {
        text.line_height(TextStyle::Body).max(12)
    }

    /// Paint what changed; the damaged rectangles (window coordinates) to commit.
    pub fn paint(&mut self, canvas: &mut Canvas<'_>, text: &mut FontText<'_>) -> DamageSet {
        let damage = core::mem::take(&mut self.damage);
        let Some(root) = self.root.as_ref() else { return damage };
        let mut nodes = Vec::new();
        flatten(root, &mut nodes);
        let win = Rect::new(0, 0, self.w, self.h);
        for &r in damage.as_slice() {
            let r = r.intersect(win);
            if r.is_empty() {
                continue;
            }
            canvas.fill_rect(r, r, self.theme.client_bg);
            for (i, l) in self.laid.iter().enumerate() {
                let clip = r.intersect(l.clip);
                if clip.intersect(l.painted()).is_empty() {
                    continue;
                }
                if let Some(n) = nodes.get(i) {
                    self.paint_node(canvas, text, n, l, clip);
                }
            }
            // Paint slim scrollbars over scrolled children.
            for l in &self.laid {
                if l.tag != TAG_SCROLL {
                    continue;
                }
                let clip = r.intersect(l.clip);
                if clip.intersect(l.rect).is_empty() {
                    continue;
                }
                let ch = find(&self.content_h, l.key).unwrap_or(0);
                if ch > l.rect.h && l.rect.h > 24 && l.rect.w > 12 {
                    let max_off = ch.saturating_sub(l.rect.h);
                    let off = find(&self.scrolls, l.key).unwrap_or(0).max(0) as u32;
                    let track_h = l.rect.h.saturating_sub(8);
                    let min_thumb = u64::from(track_h).min(18);
                    let thumb_h = ((u64::from(track_h) * u64::from(l.rect.h)) / u64::from(ch)).clamp(min_thumb, u64::from(track_h)) as u32;
                    let travel = track_h.saturating_sub(thumb_h);
                    let ty = l.rect.y + 4 + ((u64::from(travel) * u64::from(off.min(max_off))) / u64::from(max_off.max(1))) as i32;
                    let col = (0x78 << 24) | (self.theme.text_muted & 0x00FF_FFFF);
                    canvas.fill_rounded_rect(clip, Rect::new(l.rect.x + l.rect.w as i32 - 5, ty, 4, thumb_h), 2, col, 0);
                }
            }
        }
        damage
    }

    fn paint_node(&self, c: &mut Canvas<'_>, text: &mut FontText<'_>, n: &Node<M>, l: &Laid, clip: Rect) {
        let t = &self.theme;
        let r = l.rect;
        let s = |v: u32| v * u32::from(self.settings.text_scale) / 100;
        let mid = r.y + (r.h / 2) as i32;
        let focused = self.focus == Some(l.key) && self.window_focused;
        let ring = focused && self.focus_visible;
        let hov = self.hover_amount(l.key);
        let pressed = self.pressed == Some(l.key);
        match &n.kind {
            Kind::Panel => c.fill_rounded_rect(clip, r, t.radius + 2, t.surface_raised, t.border_inactive),
            Kind::Divider => c.fill_rect(clip, Rect::new(r.x, mid, r.w, 1), t.border_inactive),
            Kind::Text { text: s_txt, style, tone, color, wrap } => {
                let col = match color {
                    Some(c) => readable_fg(*c, t.client_bg),
                    None => match tone {
                        Tone::Primary => t.text_primary,
                        Tone::Muted => t.text_muted,
                        Tone::Accent => t.accent_ring,
                        Tone::Danger => t.ind_alert_red,
                        Tone::Ok => t.status_ok,
                    },
                };
                let p = s(u32::from(n.padding)) as i32;
                if *wrap {
                    let lh = text.line_height(*style) as i32;
                    let st = text.style(*style);
                    let mut lines = Vec::new();
                    text.engine.wrap(st, s_txt, r.w.saturating_sub(p as u32 * 2).max(1), &mut lines);
                    let asc = text.metrics(*style).ascent;
                    for (k, &(a, b)) in lines.iter().enumerate() {
                        text.draw_at(c, clip, r.x + p, r.y + p + k as i32 * lh + asc, &s_txt[a..b], st, col, r.w);
                    }
                } else {
                    text.draw_str(c, clip, r.x + p, mid, s_txt, *style, col, r.w.saturating_sub(p as u32 * 2));
                }
            }
            Kind::Button { label, kind, on_press } => {
                let enabled = on_press.is_some();
                let (fill, border, fg) = if !enabled {
                    match kind {
                        ButtonKind::Ghost => (0, 0, t.text_muted),
                        _ => (t.surface_raised, t.border_inactive, t.text_muted),
                    }
                } else {
                    match kind {
                        ButtonKind::Primary => {
                            let base = if pressed { t.accent_pressed } else { mix(t.accent, t.accent_hover, hov) };
                            (base, 0, t.text_on_accent)
                        }
                        ButtonKind::Secondary => (fade_alpha(t.btn_hover, hov), t.border_active, t.text_primary),
                        ButtonKind::Danger => (fade_alpha(t.btn_hover, hov), t.ind_alert_red, t.ind_alert_red),
                        ButtonKind::Ghost => (fade_alpha(t.btn_hover, hov), 0, t.text_primary),
                    }
                };
                c.fill_rounded_rect(clip, r, t.radius, fill, border);
                let tw = text.width(TextStyle::Label, label).min(r.w.saturating_sub(s(16)));
                text.draw_str(c, clip, r.x + (r.w.saturating_sub(tw) / 2) as i32, mid, label, TextStyle::Label, fg, r.w.saturating_sub(s(16)));
            }
            Kind::Badge { text: label, tone } => {
                let (fg, border) = match tone {
                    Tone::Primary => (t.text_primary, t.border_active),
                    Tone::Muted => (t.text_muted, t.border_inactive),
                    Tone::Accent => (t.accent_ring, t.accent_ring),
                    Tone::Danger => (t.ind_alert_red, t.ind_alert_red),
                    Tone::Ok => (t.status_ok, t.status_ok),
                };
                let fill = (0x24 << 24) | (border & 0x00FF_FFFF);
                c.fill_rounded_rect(clip, r, r.h / 2, fill, (0x80 << 24) | (border & 0x00FF_FFFF));
                let tw = text.width(TextStyle::Small, label).min(r.w.saturating_sub(s(10)));
                text.draw_str(c, clip, r.x + (r.w.saturating_sub(tw) / 2) as i32, mid, label, TextStyle::Small, fg, r.w.saturating_sub(s(10)));
            }
            Kind::Checkbox { label, checked, .. } => {
                let b = s(16);
                let bx = Rect::new(r.x + 1, mid - (b / 2) as i32, b, b);
                if *checked {
                    c.fill_rounded_rect(clip, bx, 3, mix(t.accent, t.accent_hover, hov), 0);
                    // The check mark.
                    let (x0, y0) = (bx.x + (b * 3 / 16) as i32, bx.y + (b / 2) as i32);
                    for d in 0..(b / 4) as i32 {
                        c.fill_rect(clip, Rect::new(x0 + d, y0 + d, 2, 2), t.text_on_accent);
                    }
                    let (x1, y1) = (x0 + (b / 4) as i32, y0 + (b / 4) as i32);
                    for d in 0..(b / 2) as i32 {
                        c.fill_rect(clip, Rect::new(x1 + d, y1 - d, 2, 2), t.text_on_accent);
                    }
                } else {
                    c.fill_rounded_rect(clip, bx, 3, t.input_bg, mix(t.text_muted, t.text_primary, hov));
                }
                text.draw_str(c, clip, r.x + s(24) as i32, mid, label, TextStyle::Body, t.text_primary, r.w.saturating_sub(s(24)));
            }
            Kind::Toggle { label, on, .. } => {
                let (tw, th) = (s(34), s(18));
                let track = Rect::new(r.x + 1, mid - (th / 2) as i32, tw, th);
                let fill = if *on { mix(t.accent, t.accent_hover, hov) } else { mix(t.border_inactive, t.border_active, hov) };
                c.fill_rounded_rect(clip, track, th / 2, fill, if *on { 0 } else { t.border_active });
                let kr = (th / 2).saturating_sub(3) as i32;
                let kx = if *on { track.x + tw as i32 - kr - 4 } else { track.x + kr + 4 };
                c.fill_circle(clip, kx, mid, kr, if *on { t.text_on_accent } else { t.text_primary });
                text.draw_str(c, clip, r.x + s(44) as i32, mid, label, TextStyle::Body, t.text_primary, r.w.saturating_sub(s(44)));
            }
            Kind::Slider { value, min, max, .. } => {
                let pad = (r.h / 2) as i32;
                let tw = (r.w as i32 - pad * 2).max(1);
                let span = (max - min).max(1);
                let pos = (value - min) * tw / span;
                c.fill_rounded_rect(clip, Rect::new(r.x + pad, mid - 2, tw as u32, 4), 2, t.border_inactive, 0);
                c.fill_rounded_rect(clip, Rect::new(r.x + pad, mid - 2, pos.max(0) as u32, 4), 2, t.accent, 0);
                let kr = (s(7) + hov / 128) as i32;
                if ring || focused {
                    c.fill_circle(clip, r.x + pad + pos, mid, kr + 3, t.accent_ring);
                }
                c.fill_circle(clip, r.x + pad + pos, mid, kr, t.text_primary);
            }
            Kind::Input { value, placeholder, secret, .. } => {
                let border = if focused { t.accent_ring } else { mix(t.border_inactive, t.border_active, hov) };
                c.fill_rounded_rect(clip, r, t.radius, t.input_bg, border);
                if focused && t.focus_ring > 1 {
                    c.fill_rounded_rect(clip, r.inset(1), t.radius.saturating_sub(1), 0, border);
                }
                let pad = s(8) as i32;
                let inner = Rect::new(r.x + pad, r.y, r.w.saturating_sub(pad as u32 * 2), r.h).intersect(clip);
                let st = text.style(TextStyle::Body);
                let caret = find(&self.carets, l.key).unwrap_or(value.len()).min(value.len());
                let anchor = find(&self.anchors, l.key).unwrap_or(caret).min(value.len());
                let masked;
                let (shown, shown_caret, shown_anchor) = if *secret {
                    masked = "*".repeat(value.chars().count());
                    (masked.as_str(), value[..caret].chars().count(), value[..anchor].chars().count())
                } else {
                    (value.as_str(), caret, anchor)
                };
                let mut carets = Vec::new();
                text.engine.caret_positions(st, shown, &mut carets);
                let cx = (carets.iter().find(|e| e.0 >= shown_caret).map_or(0, |e| e.1) / 64) as i32;
                let ax = (carets.iter().find(|e| e.0 >= shown_anchor).map_or(0, |e| e.1) / 64) as i32;
                let shift = (cx - inner.w as i32 + 4).max(0);
                let lh = text.line_height(TextStyle::Body) as i32;
                if focused && ax != cx {
                    let (lo, hi) = (ax.min(cx), ax.max(cx));
                    let sel_col = (0x66 << 24) | (t.accent & 0x00FF_FFFF);
                    c.fill_rect(inner, Rect::new(r.x + pad + lo - shift, mid - lh / 2 + 1, (hi - lo).max(1) as u32, (lh - 2).max(2) as u32), sel_col);
                }
                if shown.is_empty() {
                    text.draw_str(c, inner, r.x + pad, mid, placeholder, TextStyle::Body, t.text_muted, inner.w);
                } else {
                    let m = text.metrics(TextStyle::Body);
                    text.engine.draw(
                        &mut dosfont::Target { px: &mut *c.pixels, w: c.width, h: c.height, stride: c.stride_px },
                        dosfont::Clip::new(inner.x, inner.y, inner.w, inner.h),
                        r.x + pad - shift,
                        mid + (m.ascent - m.descent) / 2,
                        st,
                        shown,
                        t.text_primary,
                        i32::MAX,
                    );
                }
                if focused {
                    c.fill_rect(inner, Rect::new(r.x + pad + cx - shift, mid - lh / 2 + 1, 2, (lh - 2).max(2) as u32), t.accent_ring);
                }
            }
            Kind::TextArea { value, placeholder, line_numbers, read_only, .. } => {
                let border = if focused { t.accent_ring } else { mix(t.border_inactive, t.border_active, hov) };
                c.fill_rounded_rect(clip, r, t.radius, t.input_bg, border);
                if focused && t.focus_ring > 1 {
                    c.fill_rounded_rect(clip, r.inset(1), t.radius.saturating_sub(1), 0, border);
                }
                let pad = s(8) as i32;
                let gutter = self.textarea_gutter_w(value, *line_numbers, text);
                let inner = Rect::new(r.x + pad, r.y + pad, r.w.saturating_sub(pad as u32 * 2), r.h.saturating_sub(pad as u32 * 2)).intersect(clip);
                let text_inner = Rect::new(r.x + pad + gutter, r.y + pad, r.w.saturating_sub((pad * 2 + gutter + 8).max(0) as u32), r.h.saturating_sub(pad as u32 * 2)).intersect(clip);
                let st = text.style(TextStyle::Mono);
                let lh = text.line_height(TextStyle::Mono).max(12) as i32;
                let asc = text.metrics(TextStyle::Mono).ascent;
                let caret = find(&self.carets, l.key).unwrap_or(value.len()).min(value.len());
                let anchor = find(&self.anchors, l.key).unwrap_or(caret).min(value.len());
                let (sel_lo, sel_hi) = if anchor < caret { (anchor, caret) } else { (caret, anchor) };
                let total_lines = value.bytes().filter(|&b| b == b'\n').count() as i32 + 1;
                let vis_h = (r.h as i32 - pad * 2).max(lh);
                let max_scroll = (total_lines * lh - vis_h).max(0);
                let scroll_y = find(&self.scrolls, l.key).unwrap_or(0).clamp(0, max_scroll);
                let first_line = (scroll_y / lh).max(0);
                let sub_y = scroll_y % lh;
                let vis_lines = (vis_h / lh) + 2;
                if *line_numbers && gutter > 4 {
                    let gx = r.x + pad + gutter - 5;
                    c.fill_rect(inner, Rect::new(gx, r.y + pad, 1, r.h.saturating_sub(pad as u32 * 2)), t.border_inactive);
                }
                if value.is_empty() && !placeholder.is_empty() {
                    text.draw_at(c, text_inner, r.x + pad + gutter, r.y + pad + asc, placeholder, st, t.text_muted, text_inner.w);
                } else {
                    let sel_col = (0x66 << 24) | (t.accent & 0x00FF_FFFF);
                    let mut off = 0usize;
                    let mut num_buf = [0u8; 12];
                    for (idx, line) in value.split('\n').enumerate() {
                        let li = idx as i32;
                        if li >= first_line && li <= first_line + vis_lines {
                            let y_top = r.y + pad + (li - first_line) * lh - sub_y;
                            if *line_numbers && gutter > 8 {
                                let num_s = fmt_u32_buf((idx + 1) as u32, &mut num_buf);
                                let nw = text.width(TextStyle::Mono, num_s);
                                let nx = r.x + pad + gutter - 9 - nw as i32;
                                text.draw_at(c, inner, nx, y_top + asc, num_s, st, t.text_muted, gutter as u32);
                            }
                            let line_end = off + line.len();
                            let need_carets = (focused && caret >= off && caret <= line_end)
                                || (focused && sel_lo != sel_hi && sel_hi > off && sel_lo <= line_end);
                            let mut carets = Vec::new();
                            if need_carets {
                                text.engine.caret_positions(st, line, &mut carets);
                            }
                            if focused && sel_lo != sel_hi && sel_hi > off && sel_lo <= line_end {
                                let a = sel_lo.saturating_sub(off).min(line.len());
                                let b = sel_hi.saturating_sub(off).min(line.len());
                                let x0 = (carets.iter().find(|e| e.0 >= a).map_or(0, |e| e.1) / 64) as i32;
                                let mut x1 = (carets.iter().find(|e| e.0 >= b).map_or(0, |e| e.1) / 64) as i32;
                                if sel_hi > line_end {
                                    x1 += 8;
                                }
                                if x1 > x0 {
                                    c.fill_rect(text_inner, Rect::new(r.x + pad + gutter + x0, y_top + 1, (x1 - x0) as u32, (lh - 1).max(2) as u32), sel_col);
                                }
                            }
                            text.draw_at(c, text_inner, r.x + pad + gutter, y_top + asc, line, st, t.text_primary, text_inner.w);
                            if focused && !*read_only && caret >= off && caret <= line_end {
                                let local_c = caret - off;
                                let cx = (carets.iter().find(|e| e.0 >= local_c).map_or(0, |e| e.1) / 64) as i32;
                                c.fill_rect(text_inner, Rect::new(r.x + pad + gutter + cx, y_top + 1, 2, (lh - 2).max(2) as u32), t.accent_ring);
                            }
                        }
                        off += line.len() + 1;
                    }
                }
                if max_scroll > 0 && r.h > 20 {
                    let track_h = r.h.saturating_sub(12);
                    let total_h = (total_lines * lh).max(1) as u32;
                    let min_thumb = u64::from(track_h).min(18);
                    let thumb_h = ((u64::from(track_h) * u64::from(vis_h as u32)) / u64::from(total_h)).clamp(min_thumb, u64::from(track_h)) as u32;
                    let travel = track_h.saturating_sub(thumb_h);
                    let ty = r.y + 6 + ((u64::from(travel) * scroll_y as u64) / (max_scroll as u64).max(1)) as i32;
                    c.fill_rounded_rect(clip, Rect::new(r.x + r.w as i32 - 7, ty, 4, thumb_h), 2, (0x88 << 24) | (t.text_muted & 0x00FF_FFFF), 0);
                }
            }
            Kind::Item { label, detail, selected, .. } => {
                let (fill, fg, muted) = if *selected {
                    (mix(t.accent, t.accent_hover, hov), t.text_on_accent, t.text_on_accent)
                } else {
                    (fade_alpha(t.btn_hover, hov), t.text_primary, t.text_muted)
                };
                c.fill_rounded_rect(clip, r, t.radius, fill, 0);
                let pad = s(12) as i32;
                let dw = text.width(TextStyle::Small, detail).min(r.w / 2);
                text.draw_str(c, clip, r.x + pad, mid, label, TextStyle::Body, fg, r.w.saturating_sub(pad as u32 * 2 + dw + 8));
                if dw > 0 {
                    text.draw_str(c, clip, r.x + r.w as i32 - pad - dw as i32, mid, detail, TextStyle::Small, muted, dw);
                }
            }
            Kind::Progress { permille } => {
                c.fill_rounded_rect(clip, r, r.h / 2, t.border_inactive, 0);
                let w = r.w * u32::from(*permille) / 1000;
                if w > 0 {
                    c.fill_rounded_rect(clip, Rect::new(r.x, r.y, w, r.h), r.h / 2, t.accent, 0);
                }
            }
            Kind::Image { width, height, pixels } => {
                let sw = (*width).max(1) as usize;
                let sh = (*height).max(1) as usize;
                if pixels.len() >= sw * sh && r.w > 0 && r.h > 0 {
                    let vis = r.intersect(clip);
                    if !vis.is_empty() {
                        let stride = c.stride_px as usize;
                        let x0 = (vis.x - r.x).max(0) as u32;
                        let y0 = (vis.y - r.y).max(0) as u32;
                        let x1 = (x0 + vis.w).min(r.w);
                        let y1 = (y0 + vis.h).min(r.h);
                        for dy in y0..y1 {
                            let sy = ((u64::from(dy) * sh as u64) / u64::from(r.h)).min((sh - 1) as u64) as usize;
                            let dst_row = ((r.y + dy as i32) as usize) * stride;
                            let src_row = sy * sw;
                            for dx in x0..x1 {
                                let sx = ((u64::from(dx) * sw as u64) / u64::from(r.w)).min((sw - 1) as u64) as usize;
                                let px = pixels[src_row + sx];
                                let a = (px >> 24) & 0xFF;
                                if a == 0 {
                                    continue;
                                }
                                let di = dst_row + (r.x + dx as i32) as usize;
                                if di < c.pixels.len() {
                                    if a >= 250 {
                                        c.pixels[di] = px | 0xFF00_0000;
                                    } else {
                                        let dst = c.pixels[di];
                                        let inv = 255 - a;
                                        let rb = (((px >> 16) & 0xFF) * a + ((dst >> 16) & 0xFF) * inv) / 255;
                                        let gb = (((px >> 8) & 0xFF) * a + ((dst >> 8) & 0xFF) * inv) / 255;
                                        let bb = ((px & 0xFF) * a + (dst & 0xFF) * inv) / 255;
                                        c.pixels[di] = 0xFF00_0000 | (rb << 16) | (gb << 8) | bb;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Kind::RichText { spans, bg, border } => {
                let p = s(u32::from(n.padding)) as i32;
                let box_pad = if bg.is_some() || border.is_some() { s(8) as i32 } else { 0 };
                let surface_bg = bg.unwrap_or(t.client_bg);
                if bg.is_some() || border.is_some() {
                    c.fill_rounded_rect(clip, r, t.radius, bg.unwrap_or(t.surface_raised), border.unwrap_or(t.border_inactive));
                }
                let pad = p + box_pad;
                let avail = r.w.saturating_sub(pad as u32 * 2).max(40);
                let (pieces, _, _) = layout_rich_spans(spans, avail, text);
                let lh = (text.line_height(TextStyle::Body) + s(2)) as i32;
                let asc = text.metrics(TextStyle::Body).ascent;
                for pc in &pieces {
                    let sp = &spans[pc.span_idx];
                    let st_kind = span_style(sp);
                    let st = text.style(st_kind);
                    let px_x = r.x + pad + pc.x as i32;
                    let px_y = r.y + pad + (pc.line as i32) * lh;
                    if px_y + lh < clip.y || i64::from(px_y) > clip.bottom() {
                        continue;
                    }
                    let cell_bg = sp.bg.unwrap_or(surface_bg);
                    if let Some(sbg) = sp.bg {
                        c.fill_rounded_rect(clip, Rect::new(px_x, px_y, pc.w, lh.max(1) as u32), 2, sbg, 0);
                    }
                    let fg = match sp.color {
                        Some(col) => readable_fg(col, cell_bg),
                        None if sp.on_click.is_some() => t.accent_ring,
                        None => t.text_primary,
                    };
                    let slice = &sp.text[pc.start..pc.end];
                    text.draw_at(c, clip, px_x, px_y + asc, slice, st, fg, pc.w + 4);
                    if sp.underline || sp.on_click.is_some() {
                        c.fill_rect(clip, Rect::new(px_x, px_y + asc + 2, pc.w, 1), fg);
                    }
                }
            }
            _ => {}
        }
        if ring && !matches!(n.kind, Kind::Input { .. } | Kind::TextArea { .. } | Kind::Slider { .. }) {
            let w = t.focus_ring.max(1);
            let out = w as i32 + 1;
            let o = Rect::new(r.x - out, r.y - out, r.w + 2 * out as u32, r.h + 2 * out as u32);
            for i in 0..w {
                c.fill_rounded_rect(clip, o.inset(i), t.radius + 3 - i.min(3), 0, t.accent_ring);
            }
        }
    }
}

fn fmt_u32_buf(mut v: u32, buf: &mut [u8; 12]) -> &str {
    if v == 0 {
        buf[11] = b'0';
        return core::str::from_utf8(&buf[11..]).unwrap_or("0");
    }
    let mut i = 12usize;
    while v > 0 && i > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    core::str::from_utf8(&buf[i..]).unwrap_or("")
}
