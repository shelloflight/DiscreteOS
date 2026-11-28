//! Safe, bounded `#![forbid(unsafe_code)]` CSS stylesheet and inline `style="..."` cascade engine
//! supporting box model, flexbox, typography, `@media screen`, descendant/child selectors, and
//! custom properties (`--var` / `var()`).

use alloc::string::String;
use alloc::vec::Vec;

const MAX_RULES: usize = 2048;
const MAX_VARS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum TextAlign {
    #[default]
    Left,
    Center,
    Right,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    Block,
    Inline,
    InlineBlock,
    Flex,
    Table,
    TableRow,
    TableCell,
    ListItem,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum FlexDir {
    #[default]
    Row,
    Column,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Justify {
    #[default]
    Start,
    Center,
    End,
    SpaceBetween,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum AlignItems {
    #[default]
    Stretch,
    Start,
    Center,
    End,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Edges {
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
    pub left: i32,
}

/// Cascaded visual and layout style for an HTML element or inline text span.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ComputedStyle {
    pub hidden: bool,
    pub display: Option<Display>,
    pub flex_dir: FlexDir,
    pub flex_wrap: bool,
    pub justify: Justify,
    pub align_items: AlignItems,
    pub gap: i32,
    pub bold: bool,
    pub italic: bool,
    pub underline: bool,
    pub mono: bool,
    pub font_size: Option<u16>,
    pub color: Option<u32>,
    pub bg: Option<u32>,
    pub border: Option<u32>,
    pub border_width: i32,
    pub border_radius: i32,
    pub width_px: Option<i32>,
    pub width_pct: Option<u16>,
    pub max_width_px: Option<i32>,
    pub min_height_px: Option<i32>,
    pub margin: Edges,
    pub margin_auto_x: bool,
    pub padding: Edges,
    pub align: TextAlign,
    pub cursor_pointer: bool,
}

impl ComputedStyle {
    /// Inherit text properties from parent while resetting box-level properties.
    pub fn inherit_from(parent: Self) -> Self {
        Self {
            hidden: parent.hidden,
            display: None,
            flex_dir: FlexDir::Row,
            flex_wrap: false,
            justify: Justify::Start,
            align_items: AlignItems::Stretch,
            gap: 0,
            bold: parent.bold,
            italic: parent.italic,
            underline: parent.underline,
            mono: parent.mono,
            font_size: parent.font_size,
            color: parent.color,
            bg: None,
            border: None,
            border_width: 0,
            border_radius: 0,
            width_px: None,
            width_pct: None,
            max_width_px: None,
            min_height_px: None,
            margin: Edges::default(),
            margin_auto_x: false,
            padding: Edges::default(),
            align: parent.align,
            cursor_pointer: parent.cursor_pointer,
        }
    }

    pub fn apply_decls(&mut self, decls: &str) {
        self.apply_decls_with_vars(decls, &[]);
    }

    pub fn apply_decls_with_vars(&mut self, decls: &str, vars: &[(String, String)]) {
        for part in decls.split(';') {
            let Some((raw_k, raw_v)) = part.split_once(':') else { continue };
            let k = raw_k.trim();
            if k.is_empty() || k.starts_with("--") {
                continue;
            }
            let raw_v = raw_v.trim().trim_end_matches("!important").trim();
            let resolved = resolve_css_var(raw_v, vars);
            let v = resolved.as_deref().unwrap_or(raw_v);

            if k.eq_ignore_ascii_case("display") {
                let low = v.to_ascii_lowercase();
                match low.as_str() {
                    "none" => {
                        self.display = Some(Display::None);
                        self.hidden = true;
                    }
                    "block" | "flow-root" | "grid" => {
                        self.display = Some(Display::Block);
                        self.hidden = false;
                    }
                    "inline" => {
                        self.display = Some(Display::Inline);
                        self.hidden = false;
                    }
                    "inline-block" => {
                        self.display = Some(Display::InlineBlock);
                        self.hidden = false;
                    }
                    "flex" | "inline-flex" => {
                        self.display = Some(Display::Flex);
                        self.hidden = false;
                    }
                    "table" => {
                        self.display = Some(Display::Table);
                        self.hidden = false;
                    }
                    "table-row" => {
                        self.display = Some(Display::TableRow);
                        self.hidden = false;
                    }
                    "table-cell" => {
                        self.display = Some(Display::TableCell);
                        self.hidden = false;
                    }
                    "list-item" => {
                        self.display = Some(Display::ListItem);
                        self.hidden = false;
                    }
                    _ => {}
                }
            } else if k.eq_ignore_ascii_case("visibility") {
                if v.eq_ignore_ascii_case("hidden") || v.eq_ignore_ascii_case("collapse") {
                    self.hidden = true;
                } else if v.eq_ignore_ascii_case("visible") {
                    self.hidden = false;
                }
            } else if k.eq_ignore_ascii_case("flex-direction") {
                if v.to_ascii_lowercase().starts_with("column") {
                    self.flex_dir = FlexDir::Column;
                } else {
                    self.flex_dir = FlexDir::Row;
                }
            } else if k.eq_ignore_ascii_case("flex-wrap") {
                self.flex_wrap = v.to_ascii_lowercase().starts_with("wrap");
            } else if k.eq_ignore_ascii_case("justify-content") {
                let low = v.to_ascii_lowercase();
                if low.contains("center") {
                    self.justify = Justify::Center;
                } else if low.contains("between") || low.contains("around") || low.contains("evenly") {
                    self.justify = Justify::SpaceBetween;
                } else if low.contains("end") || low == "right" {
                    self.justify = Justify::End;
                } else {
                    self.justify = Justify::Start;
                }
            } else if k.eq_ignore_ascii_case("align-items") {
                let low = v.to_ascii_lowercase();
                if low.contains("center") {
                    self.align_items = AlignItems::Center;
                } else if low.contains("start") {
                    self.align_items = AlignItems::Start;
                } else if low.contains("end") {
                    self.align_items = AlignItems::End;
                } else {
                    self.align_items = AlignItems::Stretch;
                }
            } else if k.eq_ignore_ascii_case("gap") || k.eq_ignore_ascii_case("column-gap") || k.eq_ignore_ascii_case("row-gap") {
                if let Some(px) = parse_px(v.split_whitespace().next().unwrap_or(v), self.font_size.unwrap_or(15)) {
                    self.gap = px.clamp(0, 64);
                }
            } else if k.eq_ignore_ascii_case("color") {
                if let Some(c) = parse_color(v) {
                    self.color = Some(c);
                }
            } else if k.eq_ignore_ascii_case("background-color") || k.eq_ignore_ascii_case("background") {
                if v.eq_ignore_ascii_case("transparent") || v.eq_ignore_ascii_case("none") {
                    self.bg = None;
                } else {
                    for tok in split_color_tokens(v) {
                        if let Some(c) = parse_color(tok) {
                            self.bg = Some(c);
                            break;
                        }
                    }
                }
            } else if k.eq_ignore_ascii_case("border-color") {
                if let Some(c) = parse_color(v) {
                    self.border = Some(c);
                    if self.border_width == 0 {
                        self.border_width = 1;
                    }
                }
            } else if k.eq_ignore_ascii_case("border")
                || k.eq_ignore_ascii_case("border-bottom")
                || k.eq_ignore_ascii_case("border-top")
            {
                if v.eq_ignore_ascii_case("none") || v == "0" {
                    self.border = None;
                    self.border_width = 0;
                } else {
                    let mut got_w = false;
                    for tok in split_color_tokens(v) {
                        if let Some(c) = parse_color(tok) {
                            self.border = Some(c);
                        } else if !got_w
                            && let Some(px) = parse_px(tok, 15)
                        {
                            self.border_width = px.clamp(0, 8);
                            got_w = true;
                        }
                    }
                    if self.border.is_some() && self.border_width == 0 {
                        self.border_width = 1;
                    }
                }
            } else if k.eq_ignore_ascii_case("border-radius") {
                if let Some(px) = parse_px(v.split_whitespace().next().unwrap_or(v), 15) {
                    self.border_radius = px.clamp(0, 24);
                }
            } else if k.eq_ignore_ascii_case("font-size") {
                let base = self.font_size.unwrap_or(15);
                if let Some(px) = parse_font_size(v, base) {
                    self.font_size = Some(px.clamp(10, 44));
                }
            } else if k.eq_ignore_ascii_case("font-weight") {
                let low = v.to_ascii_lowercase();
                if low == "bold" || low == "bolder" || low.parse::<u32>().is_ok_and(|w| w >= 600) {
                    self.bold = true;
                } else if low == "normal" || low.parse::<u32>().is_ok_and(|w| w < 500) {
                    self.bold = false;
                }
            } else if k.eq_ignore_ascii_case("font-style") {
                self.italic = v.eq_ignore_ascii_case("italic") || v.eq_ignore_ascii_case("oblique");
            } else if k.eq_ignore_ascii_case("text-decoration") {
                if v.to_ascii_lowercase().contains("underline") {
                    self.underline = true;
                } else if v.eq_ignore_ascii_case("none") {
                    self.underline = false;
                }
            } else if k.eq_ignore_ascii_case("text-align") {
                if v.eq_ignore_ascii_case("center") {
                    self.align = TextAlign::Center;
                } else if v.eq_ignore_ascii_case("right") {
                    self.align = TextAlign::Right;
                } else if v.eq_ignore_ascii_case("left") {
                    self.align = TextAlign::Left;
                }
            } else if k.eq_ignore_ascii_case("font-family") && v.to_ascii_lowercase().contains("mono") {
                self.mono = true;
            } else if k.eq_ignore_ascii_case("cursor") && v.eq_ignore_ascii_case("pointer") {
                self.cursor_pointer = true;
            } else if k.eq_ignore_ascii_case("width") {
                if let Some(pct) = parse_pct(v) {
                    self.width_pct = Some(pct);
                    self.width_px = None;
                } else if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.width_px = Some(px.clamp(0, 4096));
                    self.width_pct = None;
                }
            } else if k.eq_ignore_ascii_case("max-width") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.max_width_px = Some(px.clamp(64, 4096));
                }
            } else if k.eq_ignore_ascii_case("min-height") || k.eq_ignore_ascii_case("height") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.min_height_px = Some(px.clamp(0, 2048));
                }
            } else if k.eq_ignore_ascii_case("margin") {
                let (e, auto_x) = parse_edges(v, self.font_size.unwrap_or(15));
                self.margin = e;
                self.margin_auto_x = auto_x;
            } else if k.eq_ignore_ascii_case("margin-top") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.margin.top = px.clamp(0, 96);
                }
            } else if k.eq_ignore_ascii_case("margin-bottom") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.margin.bottom = px.clamp(0, 96);
                }
            } else if k.eq_ignore_ascii_case("margin-left") {
                if v.eq_ignore_ascii_case("auto") {
                    self.margin_auto_x = true;
                } else if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.margin.left = px.clamp(0, 128);
                }
            } else if k.eq_ignore_ascii_case("margin-right") {
                if v.eq_ignore_ascii_case("auto") {
                    self.margin_auto_x = true;
                } else if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.margin.right = px.clamp(0, 128);
                }
            } else if k.eq_ignore_ascii_case("padding") {
                let (e, _) = parse_edges(v, self.font_size.unwrap_or(15));
                self.padding = e;
            } else if k.eq_ignore_ascii_case("padding-top") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.padding.top = px.clamp(0, 96);
                }
            } else if k.eq_ignore_ascii_case("padding-bottom") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.padding.bottom = px.clamp(0, 96);
                }
            } else if k.eq_ignore_ascii_case("padding-left") {
                if let Some(px) = parse_px(v, self.font_size.unwrap_or(15)) {
                    self.padding.left = px.clamp(0, 128);
                }
            } else if k.eq_ignore_ascii_case("padding-right")
                && let Some(px) = parse_px(v, self.font_size.unwrap_or(15))
            {
                self.padding.right = px.clamp(0, 128);
            }
        }
    }
}

#[derive(Clone, Debug)]
struct SimpleSel {
    tag: Option<String>,
    id: Option<String>,
    classes: Vec<String>,
}

impl SimpleSel {
    fn matches(&self, tag: &str, id: Option<&str>, classes: &[&str]) -> bool {
        if let Some(ref rt) = self.tag
            && !rt.eq_ignore_ascii_case(tag)
        {
            return false;
        }
        if let Some(ref rid) = self.id
            && id != Some(rid.as_str())
        {
            return false;
        }
        for rc in &self.classes {
            if !classes.contains(&rc.as_str()) {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
struct CssRule {
    target: SimpleSel,
    /// Optional ancestor constraint (from `ancestor target` or `parent > target`).
    ancestor: Option<(SimpleSel, bool /* direct_child */)>,
    decls: String,
    specificity: u16,
}

#[derive(Clone, Debug, Default)]
pub struct Stylesheet {
    rules: Vec<CssRule>,
    vars: Vec<(String, String)>,
}

impl Stylesheet {
    pub fn parse_into(&mut self, css: &str) {
        let stripped = strip_css_comments(css);
        self.parse_block(&stripped);
    }

    fn parse_block(&mut self, stripped: &str) {
        let bytes = stripped.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() && self.rules.len() < MAX_RULES {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i] == b'@' {
                // Find the header up to `{` or `;`.
                let start = i;
                while i < bytes.len() && bytes[i] != b'{' && bytes[i] != b';' {
                    i += 1;
                }
                if i >= bytes.len() {
                    break;
                }
                if bytes[i] == b';' {
                    i += 1;
                    continue;
                }
                let at_head = stripped[start..i].trim().to_ascii_lowercase();
                let block_start = i + 1;
                let mut depth = 0usize;
                while i < bytes.len() {
                    if bytes[i] == b'{' {
                        depth += 1;
                    } else if bytes[i] == b'}' {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            let inner = &stripped[block_start..i];
                            i += 1;
                            // Unpack `@media` rules that apply to desktop screens (skip print/dark-only overrides).
                            if at_head.starts_with("@media")
                                && !at_head.contains("print")
                                && !at_head.contains("max-width: 4")
                                && !at_head.contains("max-width: 5")
                                && !at_head.contains("max-width: 6")
                                && !at_head.contains("prefers-color-scheme: dark")
                            {
                                self.parse_block(inner);
                            }
                            break;
                        }
                    }
                    i += 1;
                }
                continue;
            }
            let Some(open) = bytes[i..].iter().position(|&b| b == b'{') else { break };
            let sel_group = stripped[i..i + open].trim();
            i += open + 1;
            let Some(close) = bytes[i..].iter().position(|&b| b == b'}') else { break };
            let decls = stripped[i..i + close].trim();
            i += close + 1;
            if sel_group.is_empty() || decls.is_empty() {
                continue;
            }
            // Capture `:root` / `html` / `body` CSS custom properties (`--foo: bar`).
            if sel_group.contains(":root") || sel_group == "html" || sel_group == "body" {
                for part in decls.split(';') {
                    if let Some((k, v)) = part.split_once(':') {
                        let k = k.trim();
                        let v = v.trim().trim_end_matches("!important").trim();
                        if k.starts_with("--") && !v.is_empty() && self.vars.len() < MAX_VARS {
                            if let Some(ex) = self.vars.iter_mut().find(|(ek, _)| ek == k) {
                                ex.1 = String::from(v);
                            } else {
                                self.vars.push((String::from(k), String::from(v)));
                            }
                        }
                    }
                }
            }
            for raw_sel in sel_group.split(',') {
                if self.rules.len() >= MAX_RULES {
                    break;
                }
                if let Some(rule) = parse_selector_chain(raw_sel.trim(), decls) {
                    self.rules.push(rule);
                }
            }
        }
    }

    pub fn vars(&self) -> &[(String, String)] {
        &self.vars
    }

    pub fn apply(&self, tag: &str, id: Option<&str>, classes: &[&str], style: &mut ComputedStyle) {
        self.apply_with_ancestors(tag, id, classes, &[], style);
    }

    /// Apply matching rules considering an ancestor chain (outermost -> immediate parent).
    pub fn apply_with_ancestors(
        &self,
        tag: &str,
        id: Option<&str>,
        classes: &[&str],
        ancestors: &[(&str, Option<&str>, &[&str])],
        style: &mut ComputedStyle,
    ) {
        for pass in 0..3u16 {
            let (lo, hi) = match pass {
                0 => (0, 9),
                1 => (10, 99),
                _ => (100, 9999),
            };
            for r in &self.rules {
                if r.specificity < lo || r.specificity > hi {
                    continue;
                }
                if !r.target.matches(tag, id, classes) {
                    continue;
                }
                if let Some((ref anc_sel, direct)) = r.ancestor {
                    let matched = if direct {
                        ancestors
                            .last()
                            .is_some_and(|(at, ai, ac)| anc_sel.matches(at, *ai, ac))
                    } else {
                        ancestors
                            .iter()
                            .rev()
                            .any(|(at, ai, ac)| anc_sel.matches(at, *ai, ac))
                    };
                    if !matched {
                        continue;
                    }
                }
                style.apply_decls_with_vars(&r.decls, &self.vars);
            }
        }
    }
}

fn parse_selector_chain(raw: &str, decls: &str) -> Option<CssRule> {
    if raw.is_empty() || raw.contains('[') {
        return None;
    }
    // Split on combinators while remembering whether the last combinator was `>`.
    let mut parts: Vec<(&str, bool)> = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut next_direct = false;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'>' {
            next_direct = true;
            i += 1;
            continue;
        }
        if bytes[i] == b'+' || bytes[i] == b'~' {
            return None; // unsupported sibling combinator
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'>' | b'+' | b'~')
        {
            i += 1;
        }
        parts.push((&raw[start..i], next_direct));
        next_direct = false;
    }
    let (target_raw, target_direct) = *parts.last()?;
    if target_raw.contains(':') {
        return None; // skip pseudo-classes like `:hover`, `:before`, `:focus`
    }
    let (target, mut spec) = parse_simple(target_raw)?;
    let ancestor = if parts.len() >= 2 {
        let anc_raw = parts[parts.len() - 2].0;
        if anc_raw.contains(':') {
            return None;
        }
        let (anc_sel, anc_spec) = parse_simple(anc_raw)?;
        spec = spec.saturating_add(anc_spec);
        Some((anc_sel, target_direct))
    } else {
        None
    };
    Some(CssRule {
        target,
        ancestor,
        decls: String::from(decls),
        specificity: spec,
    })
}

fn parse_simple(s: &str) -> Option<(SimpleSel, u16)> {
    if s.is_empty() || s == "*" {
        return None;
    }
    let mut tag = None;
    let mut id = None;
    let mut classes = Vec::new();
    let mut spec = 0u16;

    let bytes = s.as_bytes();
    let mut i = 0usize;
    if bytes[0] != b'#' && bytes[0] != b'.' {
        let start = i;
        while i < bytes.len() && bytes[i] != b'#' && bytes[i] != b'.' {
            i += 1;
        }
        let t = &s[start..i];
        if !t.is_empty() && t != "*" {
            tag = Some(t.to_ascii_lowercase());
            spec += 1;
        }
    }
    while i < bytes.len() {
        let sigil = bytes[i];
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i] != b'#' && bytes[i] != b'.' {
            i += 1;
        }
        let tok = &s[start..i];
        if tok.is_empty() {
            continue;
        }
        if sigil == b'#' {
            id = Some(String::from(tok));
            spec += 100;
        } else if sigil == b'.' {
            classes.push(String::from(tok));
            spec += 10;
        }
    }
    if tag.is_none() && id.is_none() && classes.is_empty() {
        return None;
    }
    Some((SimpleSel { tag, id, classes }, spec))
}

fn resolve_css_var(raw: &str, vars: &[(String, String)]) -> Option<String> {
    let trimmed = raw.trim();
    let inner = trimmed.strip_prefix("var(")?.strip_suffix(')')?.trim();
    let (name, fallback) = match inner.split_once(',') {
        Some((n, f)) => (n.trim(), Some(f.trim())),
        None => (inner, None),
    };
    if let Some((_, val)) = vars.iter().find(|(k, _)| k == name) {
        return Some(val.clone());
    }
    fallback.map(String::from)
}

fn split_color_tokens(v: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let b = v.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let start = i;
        let mut paren = 0i32;
        while i < b.len() {
            if b[i] == b'(' {
                paren += 1;
            } else if b[i] == b')' {
                paren = (paren - 1).max(0);
            } else if b[i].is_ascii_whitespace() && paren == 0 {
                break;
            }
            i += 1;
        }
        out.push(&v[start..i]);
    }
    out
}

fn parse_px(raw: &str, base_font: u16) -> Option<i32> {
    let s = raw.trim().to_ascii_lowercase();
    if s == "0" {
        return Some(0);
    }
    if let Some(n) = s.strip_suffix("px") {
        return parse_f32_int(n);
    }
    if let Some(n) = s.strip_suffix("rem") {
        return parse_f32_scaled(n, 16);
    }
    if let Some(n) = s.strip_suffix("em") {
        return parse_f32_scaled(n, i32::from(base_font));
    }
    if let Some(n) = s.strip_suffix("pt") {
        return parse_f32_scaled(n, 4).map(|v| v / 3);
    }
    None
}

fn parse_pct(raw: &str) -> Option<u16> {
    let n = raw.trim().strip_suffix('%')?;
    let v = parse_f32_int(n)?;
    if (1..=100).contains(&v) { Some(v as u16) } else { None }
}

fn parse_font_size(raw: &str, base: u16) -> Option<u16> {
    let low = raw.trim().to_ascii_lowercase();
    match low.as_str() {
        "xx-small" => return Some(10),
        "x-small" | "smaller" => return Some(12),
        "small" => return Some(13),
        "medium" => return Some(15),
        "large" | "larger" => return Some(18),
        "x-large" => return Some(22),
        "xx-large" => return Some(28),
        _ => {}
    }
    if let Some(pct) = parse_pct(&low) {
        return Some(((u32::from(base) * u32::from(pct)) / 100).clamp(10, 44) as u16);
    }
    parse_px(&low, base).map(|p| p.clamp(10, 44) as u16)
}

fn parse_edges(raw: &str, base_font: u16) -> (Edges, bool) {
    let mut vals: [i32; 4] = [0; 4];
    let mut auto_flags: [bool; 4] = [false; 4];
    let mut count = 0usize;
    for tok in raw.split_whitespace().take(4) {
        if tok.eq_ignore_ascii_case("auto") {
            auto_flags[count] = true;
            vals[count] = 0;
            count += 1;
        } else if let Some(px) = parse_px(tok, base_font) {
            vals[count] = px.clamp(0, 96);
            count += 1;
        }
    }
    match count {
        1 => (
            Edges { top: vals[0], right: vals[0], bottom: vals[0], left: vals[0] },
            auto_flags[0],
        ),
        2 => (
            Edges { top: vals[0], right: vals[1], bottom: vals[0], left: vals[1] },
            auto_flags[1],
        ),
        3 => (
            Edges { top: vals[0], right: vals[1], bottom: vals[2], left: vals[1] },
            auto_flags[1],
        ),
        4 => (
            Edges { top: vals[0], right: vals[1], bottom: vals[2], left: vals[3] },
            auto_flags[1] && auto_flags[3],
        ),
        _ => (Edges::default(), false),
    }
}

fn parse_f32_int(s: &str) -> Option<i32> {
    parse_f32_scaled(s, 1)
}

fn parse_f32_scaled(s: &str, scale: i32) -> Option<i32> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };
    let (whole_s, frac_s) = match rest.split_once('.') {
        Some((w, f)) => (w, f),
        None => (rest, ""),
    };
    let whole: i32 = if whole_s.is_empty() { 0 } else { whole_s.parse().ok()? };
    let mut frac_num: i32 = 0;
    let mut frac_den: i32 = 1;
    for b in frac_s.bytes().take(3) {
        if !b.is_ascii_digit() {
            return None;
        }
        frac_num = frac_num * 10 + i32::from(b - b'0');
        frac_den *= 10;
    }
    let val = whole.saturating_mul(scale) + (frac_num.saturating_mul(scale) / frac_den);
    Some(if neg { -val } else { val })
}

fn strip_css_comments(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else {
            let ch = src[i..].chars().next().unwrap_or(' ');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Parse a CSS color (`#rgb`, `#rrggbb`, `rgb(r,g,b)`, `rgba(r,g,b,a)`, or named color) into `0xAARRGGBB`.
pub fn parse_color(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix('#') {
        let b = hex.as_bytes();
        return match b.len() {
            3 => {
                let r = hex_nibble(b[0])? * 17;
                let g = hex_nibble(b[1])? * 17;
                let bl = hex_nibble(b[2])? * 17;
                Some(0xFF00_0000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(bl))
            }
            6 => {
                let r = (hex_nibble(b[0])? << 4) | hex_nibble(b[1])?;
                let g = (hex_nibble(b[2])? << 4) | hex_nibble(b[3])?;
                let bl = (hex_nibble(b[4])? << 4) | hex_nibble(b[5])?;
                Some(0xFF00_0000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(bl))
            }
            8 => {
                let r = (hex_nibble(b[0])? << 4) | hex_nibble(b[1])?;
                let g = (hex_nibble(b[2])? << 4) | hex_nibble(b[3])?;
                let bl = (hex_nibble(b[4])? << 4) | hex_nibble(b[5])?;
                let a = (hex_nibble(b[6])? << 4) | hex_nibble(b[7])?;
                if a < 16 {
                    return None;
                }
                Some(0xFF00_0000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(bl))
            }
            _ => None,
        };
    }
    let low = s.to_ascii_lowercase();
    if let Some(inner) = low
        .strip_prefix("rgb(")
        .or_else(|| low.strip_prefix("rgba("))
        .and_then(|x| x.strip_suffix(')'))
    {
        let mut nums = inner.split([',', ' ', '/']).filter(|t| !t.is_empty());
        let r: u8 = parse_f32_int(nums.next()?)?.clamp(0, 255) as u8;
        let g: u8 = parse_f32_int(nums.next()?)?.clamp(0, 255) as u8;
        let b: u8 = parse_f32_int(nums.next()?)?.clamp(0, 255) as u8;
        if let Some(alpha_s) = nums.next()
            && (alpha_s == "0" || alpha_s == "0.0" || alpha_s == "0%")
        {
            return None;
        }
        return Some(0xFF00_0000 | (u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b));
    }
    match low.as_str() {
        "black" => Some(0xFF00_0000),
        "white" | "snow" | "ivory" => Some(0xFFFF_FFFF),
        "whitesmoke" | "ghostwhite" | "aliceblue" => Some(0xFFF6_F8FA),
        "gainsboro" => Some(0xFFDC_DCDC),
        "red" | "crimson" | "firebrick" => Some(0xFFE0_4040),
        "darkred" => Some(0xFF8B_0000),
        "green" | "forestgreen" | "seagreen" => Some(0xFF2E_8B57),
        "darkgreen" => Some(0xFF00_6400),
        "lime" | "lightgreen" | "mediumseagreen" => Some(0xFF4C_AF50),
        "blue" | "royalblue" | "mediumblue" => Some(0xFF25_63EB),
        "darkblue" => Some(0xFF1E_3A8A),
        "dodgerblue" | "deepskyblue" | "skyblue" | "cornflowerblue" => Some(0xFF38_BDF8),
        "cyan" | "aqua" | "teal" | "darkcyan" => Some(0xFF0D_9488),
        "yellow" | "gold" => Some(0xFFEAB308),
        "lightyellow" | "cornsilk" | "beige" => Some(0xFFFE_F9C3),
        "orange" | "darkorange" | "coral" | "tomato" => Some(0xFFEA_580C),
        "purple" | "violet" | "magenta" | "indigo" | "rebeccapurple" => Some(0xFF7C_3AED),
        "pink" | "hotpink" | "deeppink" => Some(0xFFEC_4899),
        "gray" | "grey" | "slategray" | "dimgray" => Some(0xFF6B_7280),
        "lightgray" | "lightgrey" | "silver" => Some(0xFFD1_D5DB),
        "darkgray" | "darkgrey" | "darkslategray" => Some(0xFF37_4151),
        "navy" | "midnightblue" => Some(0xFF1E_293B),
        "maroon" | "brown" | "sienna" => Some(0xFF99_1B1B),
        _ => None,
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
