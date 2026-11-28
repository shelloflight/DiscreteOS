//! Fast, `#![forbid(unsafe_code)]` 2D box, flexbox, inline-flow, table, and form layout engine.
//!
//! Converts a mutable [`DomTree`] + cascaded [`Stylesheet`] into a flat [`LayoutResult`] of
//! positioned [`PaintCmd`] drawing primitives and [`HitBox`] interactive regions ready for direct
//! `dosawmi::Canvas` rendering.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::css::{ComputedStyle, Display, FlexDir, Justify, Stylesheet, TextAlign};
use crate::dom::{DomTree, NodeKind};

const MAX_LAYOUT_DEPTH: usize = 48;
const MAX_CMDS: usize = 12_000;

#[derive(Clone, Debug)]
pub enum PaintCmd {
    FillRect {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        color: u32,
        radius: i32,
    },
    StrokeRect {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        color: u32,
        radius: i32,
    },
    HLine {
        x: i32,
        y: i32,
        w: i32,
        color: u32,
    },
    Text {
        x: i32,
        y: i32,
        text: String,
        size_px: u16,
        color: u32,
        bold: bool,
        mono: bool,
        underline: bool,
    },
    Image {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        src: String,
        alt: String,
    },
    InputBox {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        node_id: usize,
        value: String,
        placeholder: String,
        is_password: bool,
        is_checkbox: bool,
        checked: bool,
    },
    Button {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        node_id: usize,
        label: String,
        bg: u32,
        fg: u32,
        border: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HitKind {
    Link(String),
    Input,
    Checkbox,
    Submit(Option<usize>),
    Button,
    Clickable,
}

#[derive(Clone, Debug)]
pub struct HitBox {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub node_id: usize,
    pub kind: HitKind,
}

#[derive(Clone, Debug)]
pub struct LayoutResult {
    pub doc_height: i32,
    pub page_bg: u32,
    pub page_fg: u32,
    pub cmds: Vec<PaintCmd>,
    pub hits: Vec<HitBox>,
    /// Unique image `src` URLs encountered in the visible DOM (for lazy loading).
    pub image_srcs: Vec<String>,
}

#[derive(Clone, Copy)]
struct Palette {
    bg: u32,
    fg: u32,
    muted: u32,
    link: u32,
    surface: u32,
    surface_alt: u32,
    border: u32,
    accent: u32,
    btn_bg: u32,
    btn_fg: u32,
    code_bg: u32,
    code_fg: u32,
}

impl Palette {
    fn light() -> Self {
        Self {
            bg: 0xFFFF_FFFF,
            fg: 0xFF1A_202C,
            muted: 0xFF5A_6577,
            link: 0xFF1A_56DB,
            surface: 0xFFF7_F9FC,
            surface_alt: 0xFFEF_F3F8,
            border: 0xFFD8_DEE9,
            accent: 0xFF25_63EB,
            btn_bg: 0xFF25_63EB,
            btn_fg: 0xFFFF_FFFF,
            code_bg: 0xFFF1_F5F9,
            code_fg: 0xFF0F_172A,
        }
    }

    fn dark() -> Self {
        Self {
            bg: 0xFF13_171E,
            fg: 0xFFE6_EDF3,
            muted: 0xFF8B_949E,
            link: 0xFF60_A5FA,
            surface: 0xFF1B_212B,
            surface_alt: 0xFF22_2A36,
            border: 0xFF30_3947,
            accent: 0xFF3B_82F6,
            btn_bg: 0xFF25_63EB,
            btn_fg: 0xFFFF_FFFF,
            code_bg: 0xFF1C_232E,
            code_fg: 0xFF93_C5FD,
        }
    }
}

#[derive(Clone)]
struct InlineItem {
    kind: InlineItemKind,
    node_id: usize,
    href: Option<String>,
    clickable: bool,
}

#[derive(Clone)]
enum InlineItemKind {
    Word {
        text: String,
        size_px: u16,
        color: u32,
        bg: Option<u32>,
        bold: bool,
        mono: bool,
        underline: bool,
        leading_space: bool,
    },
    LineBreak,
    Input {
        w: i32,
        h: i32,
        value: String,
        placeholder: String,
        is_password: bool,
        is_checkbox: bool,
        checked: bool,
    },
    Button {
        w: i32,
        h: i32,
        label: String,
        bg: u32,
        fg: u32,
        border: u32,
        is_submit: bool,
        form_id: Option<usize>,
    },
    Image {
        w: i32,
        h: i32,
        src: String,
        alt: String,
    },
}

struct AncEntry {
    tag: String,
    id: Option<String>,
    classes: Vec<String>,
}

struct Layouter<'a, F> {
    dom: &'a DomTree,
    sheet: &'a Stylesheet,
    pal: Palette,
    dark_mode: bool,
    img_sizes: &'a [(String, u32, u32)],
    measure: F,
    cmds: Vec<PaintCmd>,
    hits: Vec<HitBox>,
    image_srcs: Vec<String>,
    ancestors: Vec<AncEntry>,
    visible_chars: usize,
}

/// Lay out `dom` with `sheet` for a viewport width `viewport_w` (in pixels).
///
/// `measure(text, size_px, bold, mono) -> width_px` measures text width using the active font.
pub fn layout_dom<F>(
    dom: &DomTree,
    sheet: &Stylesheet,
    viewport_w: i32,
    dark_mode: bool,
    img_sizes: &[(String, u32, u32)],
    measure: F,
) -> LayoutResult
where
    F: FnMut(&str, u16, bool, bool) -> i32,
{
    let mut pal = if dark_mode { Palette::dark() } else { Palette::light() };
    let body_id = dom.body_id();

    // Compute root & body style to determine page background/foreground.
    let mut base_style = ComputedStyle {
        font_size: Some(15),
        color: Some(pal.fg),
        ..ComputedStyle::default()
    };
    sheet.apply("html", None, &[], &mut base_style);
    if let Some(NodeKind::Element { tag, attrs, .. }) = dom.nodes.get(body_id).map(|n| &n.kind) {
        let id_attr = attrs.iter().find(|(k, _)| k == "id").map(|(_, v)| v.as_str());
        let cls_str = attrs.iter().find(|(k, _)| k == "class").map(|(_, v)| v.as_str()).unwrap_or("");
        let cls: Vec<&str> = cls_str.split_whitespace().collect();
        sheet.apply(tag, id_attr, &cls, &mut base_style);
        if let Some((_, inline)) = attrs.iter().find(|(k, _)| k == "style") {
            base_style.apply_decls_with_vars(inline, sheet.vars());
        }
    }
    if !dark_mode {
        if let Some(bg) = base_style.bg {
            pal.bg = bg;
        }
        if let Some(fg) = base_style.color {
            pal.fg = ensure_contrast(fg, pal.bg);
        }
    } else {
        // In dark reader mode keep comfortable dark surface unless the site itself is already dark.
        if let Some(bg) = base_style.bg
            && luma(bg) < 85
        {
            pal.bg = bg;
        }
    }
    base_style.color = Some(pal.fg);
    base_style.bg = None;

    let max_content_w = 820i32;
    let content_w = (viewport_w - 40).clamp(260, max_content_w);
    let content_x = ((viewport_w - content_w) / 2).max(16);

    let mut ctx = Layouter {
        dom,
        sheet,
        pal,
        dark_mode,
        img_sizes,
        measure,
        cmds: Vec::with_capacity(256),
        hits: Vec::with_capacity(128),
        image_srcs: Vec::new(),
        ancestors: Vec::with_capacity(32),
        visible_chars: 0,
    };

    let mut y = 18i32;
    let body_children: Vec<usize> = dom.nodes.get(body_id).map(|n| n.children.clone()).unwrap_or_default();
    y = ctx.layout_children_flow(&body_children, content_x, y, content_w, base_style, None, false, 0);

    // Smart fallback for pure-JS SPAs whose body still has almost no visible content.
    if ctx.visible_chars < 24 && (!dom.og_desc.is_empty() || !dom.json_ld_snippets.is_empty()) {
        y += 8;
        if !dom.title.is_empty() {
            ctx.cmds.push(PaintCmd::Text {
                x: content_x,
                y,
                text: dom.title.clone(),
                size_px: 22,
                color: ctx.pal.fg,
                bold: true,
                mono: false,
                underline: false,
            });
            y += 34;
        }
        if !dom.og_desc.is_empty() {
            y = ctx.emit_wrapped_plain(&dom.og_desc, content_x, y, content_w, 15, ctx.pal.fg, false);
            y += 10;
        }
        for s in &dom.json_ld_snippets {
            y = ctx.emit_wrapped_plain(s, content_x, y, content_w, 15, ctx.pal.muted, false);
            y += 8;
        }
    }

    LayoutResult {
        doc_height: (y + 36).max(200),
        page_bg: ctx.pal.bg,
        page_fg: ctx.pal.fg,
        cmds: ctx.cmds,
        hits: ctx.hits,
        image_srcs: ctx.image_srcs,
    }
}

impl<'a, F: FnMut(&str, u16, bool, bool) -> i32> Layouter<'a, F> {
    fn compute_style(&self, node_id: usize, parent: ComputedStyle) -> ComputedStyle {
        let mut st = ComputedStyle::inherit_from(parent);
        let Some(NodeKind::Element { tag, attrs, .. }) = self.dom.nodes.get(node_id).map(|n| &n.kind) else {
            return st;
        };

        // 1. Built-in UA stylesheet defaults for semantic HTML5 elements.
        match tag.as_str() {
            "head" | "script" | "style" | "meta" | "link" | "title" | "noscript" | "template" | "svg" => {
                st.hidden = true;
                st.display = Some(Display::None);
                return st;
            }
            "h1" => {
                st.display = Some(Display::Block);
                st.font_size = Some(26);
                st.bold = true;
                st.margin.top = 18;
                st.margin.bottom = 10;
            }
            "h2" => {
                st.display = Some(Display::Block);
                st.font_size = Some(21);
                st.bold = true;
                st.margin.top = 16;
                st.margin.bottom = 8;
            }
            "h3" => {
                st.display = Some(Display::Block);
                st.font_size = Some(18);
                st.bold = true;
                st.margin.top = 14;
                st.margin.bottom = 6;
            }
            "h4" | "h5" | "h6" => {
                st.display = Some(Display::Block);
                st.font_size = Some(16);
                st.bold = true;
                st.margin.top = 10;
                st.margin.bottom = 4;
            }
            "p" => {
                st.display = Some(Display::Block);
                st.margin.top = 6;
                st.margin.bottom = 10;
            }
            "div" | "section" | "article" | "main" | "header" | "footer" | "aside" | "form" | "figure" | "figcaption" | "dl" | "dt" | "dd" => {
                st.display = Some(Display::Block);
            }
            "nav" => {
                st.display = Some(Display::Block);
                st.margin.bottom = 8;
            }
            "ul" | "ol" => {
                st.display = Some(Display::Block);
                st.margin.top = 6;
                st.margin.bottom = 10;
                st.padding.left = 22;
            }
            "li" => {
                st.display = Some(Display::ListItem);
                st.margin.bottom = 4;
            }
            "blockquote" => {
                st.display = Some(Display::Block);
                st.margin.top = 8;
                st.margin.bottom = 10;
                st.margin.left = 8;
                st.padding.top = 8;
                st.padding.bottom = 8;
                st.padding.left = 14;
                st.padding.right = 12;
                st.bg = Some(self.pal.surface);
                st.border = Some(self.pal.accent);
                st.border_width = 1;
                st.border_radius = 6;
            }
            "pre" => {
                st.display = Some(Display::Block);
                st.mono = true;
                st.font_size = Some(13);
                st.color = Some(self.pal.code_fg);
                st.bg = Some(self.pal.code_bg);
                st.border = Some(self.pal.border);
                st.border_width = 1;
                st.border_radius = 6;
                st.padding.top = 10;
                st.padding.bottom = 10;
                st.padding.left = 12;
                st.padding.right = 12;
                st.margin.top = 8;
                st.margin.bottom = 10;
            }
            "code" | "kbd" | "samp" | "tt" => {
                st.display = Some(Display::Inline);
                st.mono = true;
                st.font_size = Some(13);
                st.bg = Some(self.pal.code_bg);
            }
            "b" | "strong" | "th" => {
                st.bold = true;
            }
            "i" | "em" => {
                st.italic = true;
            }
            "u" => {
                st.underline = true;
            }
            "small" | "sub" | "sup" => {
                st.font_size = Some(12);
                st.color = Some(self.pal.muted);
            }
            "a" => {
                st.display = Some(Display::Inline);
                st.color = Some(self.pal.link);
                st.cursor_pointer = true;
            }
            "table" => {
                st.display = Some(Display::Table);
                st.margin.top = 8;
                st.margin.bottom = 12;
            }
            "hr" => {
                st.display = Some(Display::Block);
                st.margin.top = 10;
                st.margin.bottom = 10;
            }
            _ => {
                st.display = Some(Display::Inline);
            }
        }

        // Hidden attribute
        if attrs.iter().any(|(k, _)| k == "hidden") {
            st.hidden = true;
            st.display = Some(Display::None);
            return st;
        }
        if tag == "input"
            && attrs
                .iter()
                .find(|(k, _)| k == "type")
                .is_some_and(|(_, v)| v.eq_ignore_ascii_case("hidden"))
        {
            st.hidden = true;
            st.display = Some(Display::None);
            return st;
        }

        // 2. Cascade author stylesheet rules with full ancestor chain.
        let id_attr = attrs.iter().find(|(k, _)| k == "id").map(|(_, v)| v.as_str());
        let cls_str = attrs.iter().find(|(k, _)| k == "class").map(|(_, v)| v.as_str()).unwrap_or("");
        let cls: Vec<&str> = cls_str.split_whitespace().collect();

        // Build borrowed slice of ancestors for `apply_with_ancestors`.
        let anc_cls_vecs: Vec<Vec<&str>> = self
            .ancestors
            .iter()
            .map(|a| a.classes.iter().map(String::as_str).collect())
            .collect();
        let anc_refs: Vec<(&str, Option<&str>, &[&str])> = self
            .ancestors
            .iter()
            .zip(anc_cls_vecs.iter())
            .map(|(a, cv)| (a.tag.as_str(), a.id.as_deref(), cv.as_slice()))
            .collect();
        self.sheet.apply_with_ancestors(tag, id_attr, &cls, &anc_refs, &mut st);

        // 3. Inline `style="..."` wins over stylesheet rules.
        if let Some((_, inline)) = attrs.iter().find(|(k, _)| k == "style") {
            st.apply_decls_with_vars(inline, self.sheet.vars());
        }

        // In dark mode, soften blindingly bright author backgrounds so pages look sleek & readable.
        if self.dark_mode {
            if let Some(bg) = st.bg
                && luma(bg) > 205
            {
                st.bg = Some(self.pal.surface);
            }
            if let Some(fg) = st.color {
                let effective_bg = st.bg.unwrap_or(self.pal.bg);
                st.color = Some(ensure_contrast(fg, effective_bg));
            }
        } else if let Some(fg) = st.color {
            let effective_bg = st.bg.unwrap_or(self.pal.bg);
            st.color = Some(ensure_contrast(fg, effective_bg));
        }

        st
    }

    fn push_ancestor(&mut self, node_id: usize) {
        if let Some(NodeKind::Element { tag, attrs, .. }) = self.dom.nodes.get(node_id).map(|n| &n.kind) {
            let id = attrs.iter().find(|(k, _)| k == "id").map(|(_, v)| v.clone());
            let classes = attrs
                .iter()
                .find(|(k, _)| k == "class")
                .map(|(_, v)| v.split_whitespace().map(String::from).collect())
                .unwrap_or_default();
            self.ancestors.push(AncEntry {
                tag: tag.clone(),
                id,
                classes,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn layout_children_flow(
        &mut self,
        children: &[usize],
        x: i32,
        mut y: i32,
        avail_w: i32,
        parent_style: ComputedStyle,
        href: Option<&str>,
        clickable: bool,
        depth: usize,
    ) -> i32 {
        if depth >= MAX_LAYOUT_DEPTH || self.cmds.len() >= MAX_CMDS {
            return y;
        }
        let mut inline_buf: Vec<InlineItem> = Vec::new();
        let mut ol_index: usize = 0;

        for &cid in children {
            if self.cmds.len() >= MAX_CMDS {
                break;
            }
            let Some(node) = self.dom.nodes.get(cid) else { continue };
            match &node.kind {
                NodeKind::Text(txt) => {
                    self.push_inline_text(txt, cid, parent_style, href, clickable, &mut inline_buf);
                }
                NodeKind::Element { tag, .. } => {
                    let st = self.compute_style(cid, parent_style);
                    if st.hidden || st.display == Some(Display::None) {
                        continue;
                    }
                    let is_block = matches!(
                        st.display.unwrap_or(Display::Inline),
                        Display::Block | Display::Flex | Display::Table | Display::ListItem
                    ) || tag == "hr"
                        || tag == "pre"
                        || tag == "table";

                    if !is_block {
                        self.collect_inline_element(cid, st, href, clickable, depth + 1, &mut inline_buf);
                    } else {
                        if !inline_buf.is_empty() {
                            y = self.flush_inline_run(&inline_buf, x, y, avail_w, parent_style.align);
                            inline_buf.clear();
                        }
                        if tag == "li" {
                            ol_index += 1;
                        }
                        y = self.layout_block(cid, st, x, y, avail_w, href, clickable, ol_index, depth + 1);
                    }
                }
                NodeKind::Document => {}
            }
        }

        if !inline_buf.is_empty() {
            y = self.flush_inline_run(&inline_buf, x, y, avail_w, parent_style.align);
        }
        y
    }

    #[allow(clippy::too_many_arguments)]
    fn layout_block(
        &mut self,
        node_id: usize,
        st: ComputedStyle,
        x: i32,
        mut y: i32,
        avail_w: i32,
        parent_href: Option<&str>,
        parent_click: bool,
        list_index: usize,
        depth: usize,
    ) -> i32 {
        if depth >= MAX_LAYOUT_DEPTH || self.cmds.len() >= MAX_CMDS {
            return y;
        }
        let Some(NodeKind::Element { tag, attrs, .. }) = self.dom.nodes.get(node_id).map(|n| &n.kind) else {
            return y;
        };
        let tag_s = tag.as_str();
        let own_href = attrs
            .iter()
            .find(|(k, _)| k == "href")
            .map(|(_, v)| v.as_str())
            .or(parent_href);
        let own_click = parent_click
            || st.cursor_pointer
            || attrs
                .iter()
                .any(|(k, v)| k == "onclick" || (k == "role" && v == "button"));

        y += st.margin.top;

        if tag_s == "hr" {
            self.cmds.push(PaintCmd::HLine {
                x,
                y: y + 4,
                w: avail_w,
                color: self.pal.border,
            });
            return y + 10 + st.margin.bottom;
        }

        // Compute box width & horizontal centering (`margin: 0 auto`, `width`, `max-width`).
        let mut box_w = (avail_w - st.margin.left - st.margin.right).max(80);
        if let Some(wp) = st.width_pct {
            box_w = ((avail_w as i64 * i64::from(wp)) / 100) as i32;
        } else if let Some(wpx) = st.width_px {
            box_w = wpx.min(avail_w);
        }
        if let Some(mw) = st.max_width_px {
            box_w = box_w.min(mw);
        }
        box_w = box_w.max(60).min(avail_w);

        let box_x = if st.margin_auto_x && box_w < avail_w {
            x + (avail_w - box_w) / 2
        } else {
            x + st.margin.left
        };

        // Reserve command slots for background/border so they paint BEHIND children.
        let bg_slot = if st.bg.is_some() {
            let idx = self.cmds.len();
            self.cmds.push(PaintCmd::FillRect {
                x: box_x,
                y,
                w: box_w,
                h: 0,
                color: st.bg.unwrap_or(0),
                radius: st.border_radius,
            });
            Some(idx)
        } else {
            None
        };
        let border_slot = if st.border.is_some() && st.border_width > 0 {
            let idx = self.cmds.len();
            self.cmds.push(PaintCmd::StrokeRect {
                x: box_x,
                y,
                w: box_w,
                h: 0,
                color: st.border.unwrap_or(self.pal.border),
                radius: st.border_radius,
            });
            Some(idx)
        } else {
            None
        };

        let box_top = y;
        let inner_x = box_x + st.padding.left;
        let inner_w = (box_w - st.padding.left - st.padding.right).max(40);
        let mut cur_y = y + st.padding.top;

        // List bullet / number marker
        if tag_s == "li" {
            let is_ordered = self.ancestors.last().is_some_and(|a| a.tag == "ol");
            let marker = if is_ordered {
                format!("{}.", list_index.max(1))
            } else {
                String::from("*")
            };
            self.cmds.push(PaintCmd::Text {
                x: (inner_x - 16).max(box_x - 16),
                y: cur_y,
                text: marker,
                size_px: st.font_size.unwrap_or(15),
                color: self.pal.muted,
                bold: true,
                mono: false,
                underline: false,
            });
        }

        self.push_ancestor(node_id);

        if tag_s == "pre" {
            let raw = self.dom.text_content(node_id);
            let sz = st.font_size.unwrap_or(13);
            let line_h = i32::from(sz) + 6;
            for line in raw.lines().take(120) {
                if self.cmds.len() >= MAX_CMDS {
                    break;
                }
                self.visible_chars += line.len();
                let mut rem = line;
                while !rem.is_empty() {
                    let take = self.fit_prefix(rem, inner_w, sz, false, true);
                    let piece = &rem[..take];
                    self.cmds.push(PaintCmd::Text {
                        x: inner_x,
                        y: cur_y,
                        text: String::from(piece),
                        size_px: sz,
                        color: st.color.unwrap_or(self.pal.code_fg),
                        bold: false,
                        mono: true,
                        underline: false,
                    });
                    cur_y += line_h;
                    rem = &rem[take..];
                    if take == 0 {
                        break;
                    }
                }
                if line.is_empty() {
                    cur_y += line_h;
                }
            }
        } else if tag_s == "table" || st.display == Some(Display::Table) {
            cur_y = self.layout_table(node_id, st, inner_x, cur_y, inner_w, depth + 1);
        } else if st.display == Some(Display::Flex) && st.flex_dir == FlexDir::Row {
            cur_y = self.layout_flex_row(node_id, st, inner_x, cur_y, inner_w, own_href, own_click, depth + 1);
        } else {
            let children: Vec<usize> = self.dom.nodes.get(node_id).map(|n| n.children.clone()).unwrap_or_default();
            cur_y = self.layout_children_flow(&children, inner_x, cur_y, inner_w, st, own_href, own_click, depth + 1);
        }

        self.ancestors.pop();

        let mut box_h = (cur_y - box_top) + st.padding.bottom;
        if let Some(mh) = st.min_height_px {
            box_h = box_h.max(mh);
        }

        // Patch deferred background/border heights.
        if let Some(idx) = bg_slot
            && let PaintCmd::FillRect { h, .. } = &mut self.cmds[idx]
        {
            *h = box_h;
        }
        if let Some(idx) = border_slot
            && let PaintCmd::StrokeRect { h, .. } = &mut self.cmds[idx]
        {
            *h = box_h;
        }

        // Register hit box for clickable block containers (links wrapping cards, `onclick` divs).
        if box_h > 0 {
            if let Some(h) = own_href
                && tag_s == "a"
            {
                self.hits.push(HitBox {
                    x: box_x,
                    y: box_top,
                    w: box_w,
                    h: box_h,
                    node_id,
                    kind: HitKind::Link(String::from(h)),
                });
            } else if own_click && attrs.iter().any(|(k, _)| k == "onclick") {
                self.hits.push(HitBox {
                    x: box_x,
                    y: box_top,
                    w: box_w,
                    h: box_h,
                    node_id,
                    kind: HitKind::Clickable,
                });
            }
        }

        box_top + box_h + st.margin.bottom
    }

    #[allow(clippy::too_many_arguments)]
    fn layout_flex_row(
        &mut self,
        node_id: usize,
        st: ComputedStyle,
        x: i32,
        y: i32,
        avail_w: i32,
        href: Option<&str>,
        clickable: bool,
        depth: usize,
    ) -> i32 {
        let el_children = self.dom.element_children(node_id);
        let visible: Vec<usize> = el_children
            .into_iter()
            .filter(|&cid| {
                let cst = self.compute_style(cid, st);
                !cst.hidden && cst.display != Some(Display::None)
            })
            .collect();
        if visible.is_empty() {
            let children: Vec<usize> = self.dom.nodes.get(node_id).map(|n| n.children.clone()).unwrap_or_default();
            return self.layout_children_flow(&children, x, y, avail_w, st, href, clickable, depth + 1);
        }

        let gap = st.gap.max(8);
        let n = visible.len() as i32;
        let max_cols = if avail_w >= 640 { n.min(6) } else { n.min(3) }.max(1);
        let col_w = ((avail_w - gap * (max_cols - 1)) / max_cols).max(72);

        let mut row_y = y;
        for chunk in visible.chunks(max_cols as usize) {
            let count = chunk.len() as i32;
            let row_total_w = count * col_w + (count - 1).max(0) * gap;
            let mut cx = match st.justify {
                Justify::Center => x + ((avail_w - row_total_w) / 2).max(0),
                Justify::End => x + (avail_w - row_total_w).max(0),
                _ => x,
            };
            let step_gap = if st.justify == Justify::SpaceBetween && count > 1 {
                ((avail_w - count * col_w) / (count - 1)).max(gap)
            } else {
                gap
            };
            let mut max_bottom = row_y;
            for &cid in chunk {
                let cst = self.compute_style(cid, st);
                let item_w = cst
                    .width_px
                    .map(|w| w.min(col_w))
                    .unwrap_or(col_w);
                let bottom = self.layout_block(cid, cst, cx, row_y, item_w, href, clickable, 0, depth + 1);
                if bottom > max_bottom {
                    max_bottom = bottom;
                }
                cx += item_w + step_gap;
            }
            row_y = max_bottom + gap / 2;
        }
        row_y
    }

    fn layout_table(
        &mut self,
        table_id: usize,
        table_st: ComputedStyle,
        x: i32,
        mut y: i32,
        avail_w: i32,
        depth: usize,
    ) -> i32 {
        // Gather all `<tr>` rows inside `<table>` (directly or under `<thead>`/`<tbody>`/`<tfoot>`).
        let mut rows: Vec<usize> = Vec::new();
        let mut stack = alloc::vec![table_id];
        while let Some(id) = stack.pop() {
            if rows.len() >= 96 {
                break;
            }
            if id != table_id
                && let Some(NodeKind::Element { tag, .. }) = self.dom.nodes.get(id).map(|n| &n.kind)
            {
                if tag == "tr" {
                    rows.push(id);
                    continue;
                }
                if tag == "table" {
                    continue; // don't flatten nested tables into outer rows
                }
            }
            if let Some(n) = self.dom.nodes.get(id) {
                for &c in n.children.iter().rev() {
                    stack.push(c);
                }
            }
        }
        if rows.is_empty() {
            return y;
        }

        let mut max_cols = 1usize;
        let mut row_cells: Vec<Vec<usize>> = Vec::with_capacity(rows.len());
        for &rid in &rows {
            let cells: Vec<usize> = self
                .dom
                .element_children(rid)
                .into_iter()
                .filter(|&c| matches!(self.dom.tag_of(c), Some("td" | "th")))
                .take(10)
                .collect();
            if cells.len() > max_cols {
                max_cols = cells.len();
            }
            row_cells.push(cells);
        }

        // Compute content-weighted proportional column widths so narrow index/gutter columns
        // (such as DuckDuckGo Lite's "1." column) stay compact (~32-44 px) instead of taking
        // 50% of the page width and pushing search results off-center.
        let mut col_nat_w = alloc::vec![0i32; max_cols];
        for cells in &row_cells {
            if cells.len() <= 1 {
                continue;
            }
            for (c_idx, &cid) in cells.iter().enumerate() {
                if c_idx >= max_cols {
                    break;
                }
                let txt = self.dom.text_content(cid);
                let trimmed = txt.trim();
                if !trimmed.is_empty() {
                    let sample: String = trimmed.chars().take(64).collect();
                    let w = (self.measure)(&sample, 15, false, false) + 16;
                    if w > col_nat_w[c_idx] {
                        col_nat_w[c_idx] = w;
                    }
                }
            }
        }
        let mut col_widths = alloc::vec![0i32; max_cols];
        let mut col_xs = alloc::vec![0i32; max_cols];
        if max_cols == 1 {
            col_widths[0] = avail_w;
        } else {
            // Identify compact gutter columns (max natural width <= 56 px) vs flexible content columns.
            let mut fixed_sum = 0i32;
            let mut flex_weight_sum = 0i64;
            for c in 0..max_cols {
                if col_nat_w[c] <= 56 {
                    let w = if col_nat_w[c] == 0 { 24 } else { col_nat_w[c].clamp(28, 56) };
                    col_widths[c] = w;
                    fixed_sum += w;
                } else {
                    flex_weight_sum += i64::from(col_nat_w[c].clamp(80, 600));
                }
            }
            let rem_w = (avail_w - fixed_sum).max(80);
            if flex_weight_sum > 0 {
                for c in 0..max_cols {
                    if col_widths[c] == 0 {
                        let w = i64::from(col_nat_w[c].clamp(80, 600));
                        col_widths[c] = ((i64::from(rem_w) * w) / flex_weight_sum).max(72) as i32;
                    }
                }
            } else {
                let eq = (avail_w / max_cols as i32).max(40);
                col_widths.fill(eq);
            }
            // Normalize sum to fit `avail_w` cleanly.
            let total: i32 = col_widths.iter().sum();
            if total > avail_w && total > 0 {
                for w in &mut col_widths {
                    *w = ((*w as i64 * avail_w as i64) / total as i64).max(24) as i32;
                }
            }
        }
        let mut acc_x = x;
        for c in 0..max_cols {
            col_xs[c] = acc_x;
            acc_x += col_widths[c];
        }

        // Single-column / layout tables shouldn't draw heavy grid chrome; data tables with `<th>` do.
        let is_data_grid = max_cols >= 2 && row_cells.iter().any(|r| r.iter().any(|&c| self.dom.tag_of(c) == Some("th")));

        for (r_idx, cells) in row_cells.iter().enumerate() {
            if cells.is_empty() || self.cmds.len() >= MAX_CMDS {
                continue;
            }
            let row_top = y;
            let bg_slot = if is_data_grid && (r_idx == 0 || r_idx % 2 == 1) {
                let idx = self.cmds.len();
                self.cmds.push(PaintCmd::FillRect {
                    x,
                    y: row_top,
                    w: avail_w,
                    h: 0,
                    color: if r_idx == 0 { self.pal.surface_alt } else { self.pal.surface },
                    radius: 0,
                });
                Some(idx)
            } else {
                None
            };

            let single_cell = cells.len() == 1;
            let mut max_bottom = row_top + 3;
            for (c_idx, &cid) in cells.iter().enumerate() {
                if c_idx >= max_cols {
                    break;
                }
                let mut cst = self.compute_style(cid, table_st);
                if self.dom.tag_of(cid) == Some("th") {
                    cst.bold = true;
                }
                let (cx, cw) = if single_cell {
                    (x + 4, (avail_w - 8).max(40))
                } else {
                    (col_xs[c_idx] + 4, (col_widths[c_idx] - 8).max(20))
                };
                let children: Vec<usize> = self.dom.nodes.get(cid).map(|n| n.children.clone()).unwrap_or_default();
                let b = self.layout_children_flow(&children, cx, row_top + 4, cw, cst, None, false, depth + 1);
                if b > max_bottom {
                    max_bottom = b;
                }
            }
            let row_h = (max_bottom - row_top) + 4;
            if let Some(idx) = bg_slot
                && let PaintCmd::FillRect { h, .. } = &mut self.cmds[idx]
            {
                *h = row_h;
            }
            if is_data_grid {
                self.cmds.push(PaintCmd::HLine {
                    x,
                    y: row_top + row_h,
                    w: avail_w,
                    color: self.pal.border,
                });
            }
            y = row_top + row_h + 2;
        }
        y
    }

    fn collect_inline_element(
        &mut self,
        node_id: usize,
        st: ComputedStyle,
        parent_href: Option<&str>,
        parent_click: bool,
        depth: usize,
        out: &mut Vec<InlineItem>,
    ) {
        if depth >= MAX_LAYOUT_DEPTH {
            return;
        }
        let Some(NodeKind::Element { tag, attrs, .. }) = self.dom.nodes.get(node_id).map(|n| &n.kind) else {
            return;
        };
        let tag_s = tag.as_str();
        let own_href = attrs
            .iter()
            .find(|(k, _)| k == "href")
            .map(|(_, v)| v.as_str())
            .or(parent_href);
        let own_click = parent_click
            || st.cursor_pointer
            || attrs
                .iter()
                .any(|(k, v)| k == "onclick" || (k == "role" && v == "button"));

        match tag_s {
            "br" => {
                out.push(InlineItem {
                    kind: InlineItemKind::LineBreak,
                    node_id,
                    href: None,
                    clickable: false,
                });
                return;
            }
            "img" => {
                let src = attrs
                    .iter()
                    .find(|(k, _)| k == "src")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let alt = attrs
                    .iter()
                    .find(|(k, _)| k == "alt")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                if !src.is_empty() && !src.starts_with("data:") && !self.image_srcs.contains(&src) && self.image_srcs.len() < 24 {
                    self.image_srcs.push(src.clone());
                }
                let (mut iw, mut ih) = if let Some((_, rw, rh)) = self.img_sizes.iter().find(|(u, _, _)| u == &src) {
                    (*rw as i32, *rh as i32)
                } else {
                    let aw = attrs.iter().find(|(k, _)| k == "width").and_then(|(_, v)| v.parse::<i32>().ok());
                    let ah = attrs.iter().find(|(k, _)| k == "height").and_then(|(_, v)| v.parse::<i32>().ok());
                    match (aw, ah) {
                        (Some(w), Some(h)) if w > 0 && h > 0 => (w.min(640), h.min(420)),
                        _ if !alt.is_empty() => ((alt.len() as i32 * 8 + 16).clamp(60, 280), 26),
                        _ => return,
                    }
                };
                if iw > 640 {
                    ih = (ih * 640) / iw.max(1);
                    iw = 640;
                }
                if ih > 420 {
                    iw = (iw * 420) / ih.max(1);
                    ih = 420;
                }
                if iw > 0 && ih > 0 {
                    out.push(InlineItem {
                        kind: InlineItemKind::Image { w: iw, h: ih, src, alt },
                        node_id,
                        href: own_href.map(String::from),
                        clickable: own_click,
                    });
                }
                return;
            }
            "input" => {
                let ty = attrs
                    .iter()
                    .find(|(k, _)| k == "type")
                    .map(|(_, v)| v.to_ascii_lowercase())
                    .unwrap_or_else(|| String::from("text"));
                match ty.as_str() {
                    "hidden" => return,
                    "submit" | "button" | "reset" => {
                        let label = {
                            let v = self.dom.get_value(node_id);
                            if v.is_empty() { String::from("Submit") } else { v }
                        };
                        let tw = (self.measure)(&label, 14, true, false);
                        out.push(InlineItem {
                            kind: InlineItemKind::Button {
                                w: (tw + 28).clamp(72, 260),
                                h: 32,
                                label,
                                bg: st.bg.unwrap_or(self.pal.btn_bg),
                                fg: st.color.map(|c| ensure_contrast(c, st.bg.unwrap_or(self.pal.btn_bg))).unwrap_or(self.pal.btn_fg),
                                border: st.border.unwrap_or(self.pal.accent),
                                is_submit: ty == "submit",
                                form_id: self.dom.find_form(node_id),
                            },
                            node_id,
                            href: None,
                            clickable: true,
                        });
                    }
                    "checkbox" | "radio" => {
                        out.push(InlineItem {
                            kind: InlineItemKind::Input {
                                w: 18,
                                h: 18,
                                value: String::new(),
                                placeholder: String::new(),
                                is_password: false,
                                is_checkbox: true,
                                checked: self.dom.get_checked(node_id),
                            },
                            node_id,
                            href: None,
                            clickable: true,
                        });
                    }
                    _ => {
                        let placeholder = attrs
                            .iter()
                            .find(|(k, _)| k == "placeholder")
                            .map(|(_, v)| v.clone())
                            .unwrap_or_default();
                        let val = self.dom.get_value(node_id);
                        let w = st.width_px.unwrap_or(300).clamp(120, 480);
                        out.push(InlineItem {
                            kind: InlineItemKind::Input {
                                w,
                                h: 32,
                                value: val,
                                placeholder,
                                is_password: ty == "password",
                                is_checkbox: false,
                                checked: false,
                            },
                            node_id,
                            href: None,
                            clickable: true,
                        });
                    }
                }
                return;
            }
            "textarea" => {
                let placeholder = attrs
                    .iter()
                    .find(|(k, _)| k == "placeholder")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default();
                let val = self.dom.get_value(node_id);
                out.push(InlineItem {
                    kind: InlineItemKind::Input {
                        w: st.width_px.unwrap_or(380).clamp(160, 520),
                        h: 36,
                        value: val,
                        placeholder,
                        is_password: false,
                        is_checkbox: false,
                        checked: false,
                    },
                    node_id,
                    href: None,
                    clickable: true,
                });
                return;
            }
            "button" => {
                let mut label = self.dom.text_content(node_id).trim().into();
                if String::is_empty(&label) {
                    label = String::from("Button");
                }
                let ty = attrs
                    .iter()
                    .find(|(k, _)| k == "type")
                    .map(|(_, v)| v.to_ascii_lowercase())
                    .unwrap_or_else(|| String::from("submit"));
                let tw = (self.measure)(&label, 14, true, false);
                let bg = st.bg.unwrap_or(self.pal.btn_bg);
                out.push(InlineItem {
                    kind: InlineItemKind::Button {
                        w: (tw + 28).clamp(68, 280),
                        h: 32,
                        label,
                        bg,
                        fg: ensure_contrast(st.color.unwrap_or(self.pal.btn_fg), bg),
                        border: st.border.unwrap_or(self.pal.accent),
                        is_submit: ty != "button",
                        form_id: self.dom.find_form(node_id),
                    },
                    node_id,
                    href: None,
                    clickable: true,
                });
                return;
            }
            _ => {}
        }

        // Recurse into inline element's children.
        self.push_ancestor(node_id);
        let children: Vec<usize> = self.dom.nodes.get(node_id).map(|n| n.children.clone()).unwrap_or_default();
        for cid in children {
            let Some(cn) = self.dom.nodes.get(cid) else { continue };
            match &cn.kind {
                NodeKind::Text(t) => {
                    self.push_inline_text(t, node_id, st, own_href, own_click, out);
                }
                NodeKind::Element { .. } => {
                    let cst = self.compute_style(cid, st);
                    if !cst.hidden && cst.display != Some(Display::None) {
                        self.collect_inline_element(cid, cst, own_href, own_click, depth + 1, out);
                    }
                }
                NodeKind::Document => {}
            }
        }
        self.ancestors.pop();
    }

    fn push_inline_text(
        &mut self,
        raw: &str,
        node_id: usize,
        st: ComputedStyle,
        href: Option<&str>,
        clickable: bool,
        out: &mut Vec<InlineItem>,
    ) {
        let mut prev_ws = raw.starts_with(|c: char| c.is_ascii_whitespace());
        let size_px = st.font_size.unwrap_or(15);
        let color = st.color.unwrap_or(self.pal.fg);
        for word in raw.split_whitespace() {
            if word.is_empty() {
                continue;
            }
            self.visible_chars += word.len();
            let leading_space = prev_ws || !out.is_empty();
            out.push(InlineItem {
                kind: InlineItemKind::Word {
                    text: String::from(word),
                    size_px,
                    color,
                    bg: st.bg,
                    bold: st.bold,
                    mono: st.mono,
                    underline: st.underline || href.is_some(),
                    leading_space,
                },
                node_id,
                href: href.map(String::from),
                clickable,
            });
            prev_ws = true;
        }
    }

    fn flush_inline_run(
        &mut self,
        items: &[InlineItem],
        x: i32,
        mut y: i32,
        avail_w: i32,
        align: TextAlign,
    ) -> i32 {
        struct LineEntry<'b> {
            item: &'b InlineItem,
            x_off: i32,
            w: i32,
            h: i32,
            text_override: Option<String>,
        }

        let mut lines: Vec<(Vec<LineEntry<'_>>, i32, i32)> = Vec::new();
        let mut cur_line: Vec<LineEntry<'_>> = Vec::new();
        let mut cx = 0i32;
        let mut line_h = 22i32;

        for item in items {
            match &item.kind {
                InlineItemKind::LineBreak => {
                    lines.push((core::mem::take(&mut cur_line), cx, line_h));
                    cx = 0;
                    line_h = 22;
                }
                InlineItemKind::Word { text, size_px, bold, mono, leading_space, .. } => {
                    let sp = if !cur_line.is_empty() && *leading_space {
                        (self.measure)(" ", *size_px, *bold, *mono).max(4)
                    } else {
                        0
                    };
                    let ww = (self.measure)(text, *size_px, *bold, *mono);
                    let ih = i32::from(*size_px) + 7;
                    if cx > 0 && cx + sp + ww > avail_w {
                        lines.push((core::mem::take(&mut cur_line), cx, line_h));
                        line_h = ih;
                        cur_line.push(LineEntry {
                            item,
                            x_off: 0,
                            w: ww,
                            h: ih,
                            text_override: None,
                        });
                        cx = ww;
                    } else {
                        cx += sp;
                        cur_line.push(LineEntry {
                            item,
                            x_off: cx,
                            w: ww,
                            h: ih,
                            text_override: None,
                        });
                        cx += ww;
                        if ih > line_h {
                            line_h = ih;
                        }
                    }
                }
                InlineItemKind::Input { w, h, .. }
                | InlineItemKind::Button { w, h, .. }
                | InlineItemKind::Image { w, h, .. } => {
                    let eff_w = (*w).min(avail_w);
                    let eff_h = *h;
                    let pad = if cur_line.is_empty() { 0 } else { 8 };
                    if cx > 0 && cx + pad + eff_w > avail_w {
                        lines.push((core::mem::take(&mut cur_line), cx, line_h));
                        cx = 0;
                        line_h = eff_h + 6;
                    } else {
                        cx += pad;
                        if eff_h + 6 > line_h {
                            line_h = eff_h + 6;
                        }
                    }
                    cur_line.push(LineEntry {
                        item,
                        x_off: cx,
                        w: eff_w,
                        h: eff_h,
                        text_override: None,
                    });
                    cx += eff_w;
                }
            }
        }
        if !cur_line.is_empty() {
            lines.push((cur_line, cx, line_h));
        }

        // Emit coalesced text spans & widgets per line for maximum rendering speed!
        for (entries, line_w, lh) in lines {
            let base_x = match align {
                TextAlign::Center => x + ((avail_w - line_w) / 2).max(0),
                TextAlign::Right => x + (avail_w - line_w).max(0),
                TextAlign::Left => x,
            };

            let mut i = 0usize;
            while i < entries.len() && self.cmds.len() < MAX_CMDS {
                let e = &entries[i];
                match &e.item.kind {
                    InlineItemKind::Word { text, size_px, color, bg, bold, mono, underline, .. } => {
                        // Coalesce adjacent words sharing the exact same style, href, and node_id.
                        let mut run_text = e.text_override.clone().unwrap_or_else(|| text.clone());
                        let start_x = base_x + e.x_off;
                        let mut end_x = start_x + e.w;
                        let mut j = i + 1;
                        while j < entries.len() {
                            let ne = &entries[j];
                            if ne.item.href == e.item.href
                                && ne.item.node_id == e.item.node_id
                                && let InlineItemKind::Word {
                                    text: nt,
                                    size_px: nsz,
                                    color: nc,
                                    bg: nbg,
                                    bold: nb,
                                    mono: nm,
                                    underline: nu,
                                    ..
                                } = &ne.item.kind
                                && nsz == size_px
                                && nc == color
                                && nbg == bg
                                && nb == bold
                                && nm == mono
                                && nu == underline
                            {
                                run_text.push(' ');
                                run_text.push_str(nt);
                                end_x = base_x + ne.x_off + ne.w;
                                j += 1;
                            } else {
                                break;
                            }
                        }
                        let ty = y + ((lh - i32::from(*size_px)) / 2).max(0);
                        let rw = (end_x - start_x).max(1);
                        if let Some(bgc) = bg {
                            self.cmds.push(PaintCmd::FillRect {
                                x: start_x - 3,
                                y: ty - 2,
                                w: rw + 6,
                                h: i32::from(*size_px) + 5,
                                color: *bgc,
                                radius: 4,
                            });
                        }
                        self.cmds.push(PaintCmd::Text {
                            x: start_x,
                            y: ty,
                            text: run_text,
                            size_px: *size_px,
                            color: *color,
                            bold: *bold,
                            mono: *mono,
                            underline: *underline,
                        });
                        if let Some(ref href) = e.item.href {
                            self.hits.push(HitBox {
                                x: start_x,
                                y: ty - 2,
                                w: rw,
                                h: i32::from(*size_px) + 6,
                                node_id: e.item.node_id,
                                kind: HitKind::Link(href.clone()),
                            });
                        } else if e.item.clickable {
                            self.hits.push(HitBox {
                                x: start_x,
                                y: ty - 2,
                                w: rw,
                                h: i32::from(*size_px) + 6,
                                node_id: e.item.node_id,
                                kind: HitKind::Clickable,
                            });
                        }
                        i = j;
                    }
                    InlineItemKind::Input { value, placeholder, is_password, is_checkbox, checked, .. } => {
                        let ix = base_x + e.x_off;
                        let iy = y + ((lh - e.h) / 2).max(0);
                        self.cmds.push(PaintCmd::InputBox {
                            x: ix,
                            y: iy,
                            w: e.w,
                            h: e.h,
                            node_id: e.item.node_id,
                            value: value.clone(),
                            placeholder: placeholder.clone(),
                            is_password: *is_password,
                            is_checkbox: *is_checkbox,
                            checked: *checked,
                        });
                        self.hits.push(HitBox {
                            x: ix,
                            y: iy,
                            w: e.w,
                            h: e.h,
                            node_id: e.item.node_id,
                            kind: if *is_checkbox { HitKind::Checkbox } else { HitKind::Input },
                        });
                        i += 1;
                    }
                    InlineItemKind::Button { label, bg, fg, border, is_submit, form_id, .. } => {
                        let bx = base_x + e.x_off;
                        let by = y + ((lh - e.h) / 2).max(0);
                        self.cmds.push(PaintCmd::Button {
                            x: bx,
                            y: by,
                            w: e.w,
                            h: e.h,
                            node_id: e.item.node_id,
                            label: label.clone(),
                            bg: *bg,
                            fg: *fg,
                            border: *border,
                        });
                        self.hits.push(HitBox {
                            x: bx,
                            y: by,
                            w: e.w,
                            h: e.h,
                            node_id: e.item.node_id,
                            kind: if *is_submit {
                                HitKind::Submit(*form_id)
                            } else {
                                HitKind::Button
                            },
                        });
                        i += 1;
                    }
                    InlineItemKind::Image { src, alt, .. } => {
                        let ix = base_x + e.x_off;
                        let iy = y + ((lh - e.h) / 2).max(0);
                        self.cmds.push(PaintCmd::Image {
                            x: ix,
                            y: iy,
                            w: e.w,
                            h: e.h,
                            src: src.clone(),
                            alt: alt.clone(),
                        });
                        if let Some(ref href) = e.item.href {
                            self.hits.push(HitBox {
                                x: ix,
                                y: iy,
                                w: e.w,
                                h: e.h,
                                node_id: e.item.node_id,
                                kind: HitKind::Link(href.clone()),
                            });
                        }
                        i += 1;
                    }
                    InlineItemKind::LineBreak => {
                        i += 1;
                    }
                }
            }
            y += lh;
        }
        y
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_wrapped_plain(
        &mut self,
        text: &str,
        x: i32,
        mut y: i32,
        avail_w: i32,
        size_px: u16,
        color: u32,
        bold: bool,
    ) -> i32 {
        let mut line = String::new();
        let lh = i32::from(size_px) + 7;
        for w in text.split_whitespace() {
            let cand = if line.is_empty() {
                String::from(w)
            } else {
                format!("{line} {w}")
            };
            if !line.is_empty() && (self.measure)(&cand, size_px, bold, false) > avail_w {
                self.cmds.push(PaintCmd::Text {
                    x,
                    y,
                    text: core::mem::take(&mut line),
                    size_px,
                    color,
                    bold,
                    mono: false,
                    underline: false,
                });
                y += lh;
                line.push_str(w);
            } else {
                line = cand;
            }
        }
        if !line.is_empty() {
            self.cmds.push(PaintCmd::Text {
                x,
                y,
                text: line,
                size_px,
                color,
                bold,
                mono: false,
                underline: false,
            });
            y += lh;
        }
        y
    }

    fn fit_prefix(&mut self, s: &str, max_w: i32, size_px: u16, bold: bool, mono: bool) -> usize {
        if (self.measure)(s, size_px, bold, mono) <= max_w {
            return s.len();
        }
        let mut best = 0usize;
        for (idx, ch) in s.char_indices() {
            let next = idx + ch.len_utf8();
            if (self.measure)(&s[..next], size_px, bold, mono) > max_w {
                break;
            }
            best = next;
        }
        if best == 0 {
            s.chars().next().map(char::len_utf8).unwrap_or(0)
        } else {
            best
        }
    }
}

fn luma(argb: u32) -> u32 {
    let r = (argb >> 16) & 0xFF;
    let g = (argb >> 8) & 0xFF;
    let b = argb & 0xFF;
    (r * 299 + g * 587 + b * 114) / 1000
}

fn ensure_contrast(fg: u32, bg: u32) -> u32 {
    let lf = luma(fg);
    let lb = luma(bg);
    if lf.abs_diff(lb) < 62 {
        if lb >= 128 { 0xFF1A_202C } else { 0xFFE6_EDF3 }
    } else {
        fg
    }
}
