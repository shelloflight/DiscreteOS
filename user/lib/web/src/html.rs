//! Safe, tolerant HTML5 + CSS document parser (`#![forbid(unsafe_code)]`).
//!
//! - Parses `<style>` rules and inline `style="..."` into cascaded [`ComputedStyle`].
//! - Preserves rich inline formatting (`<b>`/`<strong>`, `<i>`/`<em>`, `<code>`, `<span>` colors,
//!   and inline `<a href>` clickable links) within flowing paragraphs and list items.
//! - Extracts `<img>` images, `<table>` grids, `<blockquote>`, `<pre>`, `<form>` (GET & POST with
//!   text/search/password/hidden/checkbox inputs), and `<meta http-equiv="refresh">`.
//! - Automatically extracts readable fallback content on JS-heavy SPA pages from `<noscript>`,
//!   OpenGraph `<meta>`, JSON-LD (`application/ld+json`), and Next.js `__NEXT_DATA__`.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::css::{ComputedStyle, Stylesheet};
use crate::http::Method;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InlineSpan {
    pub text: String,
    pub href: Option<String>,
    pub bold: bool,
    pub italic: bool,
    pub mono: bool,
    pub underline: bool,
    pub color: Option<u32>,
    pub bg: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    Password,
    Checkbox,
    Hidden,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FormField {
    pub name: String,
    pub kind: FieldKind,
    pub value: String,
    pub placeholder: String,
    pub checked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Block {
    Heading {
        level: u8,
        text: String,
        color: Option<u32>,
    },
    Paragraph {
        spans: Vec<InlineSpan>,
        bg: Option<u32>,
        border: Option<u32>,
    },
    ListItem {
        spans: Vec<InlineSpan>,
    },
    Quote {
        spans: Vec<InlineSpan>,
    },
    Code {
        text: String,
    },
    Image {
        src: String,
        alt: String,
        width: Option<u32>,
        height: Option<u32>,
    },
    Table {
        rows: Vec<Vec<Vec<InlineSpan>>>,
    },
    Rule,
    Form {
        action: String,
        method: Method,
        fields: Vec<FormField>,
        submit_label: String,
    },
}

#[derive(Clone, Debug, Default)]
pub struct Document {
    pub title: String,
    pub page_bg: Option<u32>,
    pub page_fg: Option<u32>,
    pub meta_refresh: Option<String>,
    pub blocks: Vec<Block>,
}

const MAX_BLOCKS: usize = 600;
const MAX_TABLE_ROWS: usize = 48;
const MAX_TABLE_COLS: usize = 8;

/// Parse an HTML5 + CSS document into structured rich blocks.
pub fn parse_html(src: &str) -> Document {
    let mut doc = Document::default();
    let mut sheet = Stylesheet::default();

    // Pass 1: collect `<style>` sheets, `<meta>` refresh/OpenGraph, JSON-LD, and `__NEXT_DATA__`.
    let mut og_title = String::new();
    let mut og_desc = String::new();
    let mut json_ld_snippets: Vec<String> = Vec::new();
    let mut next_data_snippets: Vec<String> = Vec::new();
    let mut noscript_html = String::new();
    scan_head_and_metadata(
        src,
        &mut sheet,
        &mut doc.meta_refresh,
        &mut og_title,
        &mut og_desc,
        &mut json_ld_snippets,
        &mut next_data_snippets,
        &mut noscript_html,
    );

    // Pass 2: stream body tokens with CSS style stack and rich inline span accumulation.
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_title = false;
    let mut skip_tag: Option<&'static str> = None;
    let mut in_pre = false;
    let mut in_li = false;
    let mut in_quote = false;
    let mut heading_level: u8 = 0;
    let mut cur_link_href: Option<String> = None;
    let mut style_stack: Vec<(String, ComputedStyle)> = vec![(String::from("root"), ComputedStyle::default())];
    let mut cur_spans: Vec<InlineSpan> = Vec::new();
    let mut cur_pre_text = String::new();

    // Active form accumulation
    struct ActiveForm {
        action: String,
        method: Method,
        fields: Vec<FormField>,
        submit_label: String,
    }
    let mut active_form: Option<ActiveForm> = None;

    // Active table accumulation
    let mut in_table = false;
    let mut table_rows: Vec<Vec<Vec<InlineSpan>>> = Vec::new();
    let mut cur_row: Vec<Vec<InlineSpan>> = Vec::new();
    let mut in_cell = false;

    let flush_spans = |doc: &mut Document,
                       cur_spans: &mut Vec<InlineSpan>,
                       cur_pre_text: &mut String,
                       heading_level: u8,
                       in_pre: bool,
                       in_li: bool,
                       in_quote: bool,
                       cur_style: ComputedStyle| {
        if doc.blocks.len() >= MAX_BLOCKS {
            cur_spans.clear();
            cur_pre_text.clear();
            return;
        }
        if in_pre {
            let t = cur_pre_text.trim_matches('\n');
            if !t.is_empty() {
                doc.blocks.push(Block::Code { text: String::from(t) });
            }
            cur_pre_text.clear();
            cur_spans.clear();
            return;
        }
        normalize_spans(cur_spans);
        if cur_spans.is_empty() {
            return;
        }
        let spans = core::mem::take(cur_spans);
        if heading_level > 0 {
            let mut combined = String::new();
            let mut color = cur_style.color;
            for sp in &spans {
                if !combined.is_empty() && !combined.ends_with(' ') && !sp.text.starts_with(' ') {
                    combined.push(' ');
                }
                combined.push_str(&sp.text);
                if color.is_none() {
                    color = sp.color;
                }
            }
            if !combined.is_empty() {
                doc.blocks.push(Block::Heading { level: heading_level, text: combined, color });
            }
        } else if in_li {
            doc.blocks.push(Block::ListItem { spans });
        } else if in_quote {
            doc.blocks.push(Block::Quote { spans });
        } else {
            doc.blocks.push(Block::Paragraph {
                spans,
                bg: cur_style.bg,
                border: cur_style.border,
            });
        }
    };

    while i < bytes.len() && doc.blocks.len() < MAX_BLOCKS {
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<!--") {
                if let Some(end) = find_subslice(&bytes[i + 4..], b"-->") {
                    i += 4 + end + 3;
                } else {
                    break;
                }
                continue;
            }
            let Some(gt) = bytes[i + 1..].iter().position(|&b| b == b'>') else {
                break;
            };
            let tag_raw = &src[i + 1..i + 1 + gt];
            i += gt + 2;

            let trimmed = tag_raw.trim();
            if trimmed.starts_with('!') || trimmed.starts_with('?') {
                continue;
            }
            let closing = trimmed.starts_with('/');
            let self_closing = trimmed.ends_with('/');
            let body = if closing { trimmed[1..].trim_start() } else { trimmed };
            let name_end = body
                .find(|c: char| c.is_ascii_whitespace() || c == '/')
                .unwrap_or(body.len());
            let tag = body[..name_end].to_ascii_lowercase();
            let attrs = &body[name_end..];

            if let Some(st) = skip_tag {
                if closing && tag == st {
                    skip_tag = None;
                }
                continue;
            }

            if !closing {
                match tag.as_str() {
                    "script" => {
                        skip_tag = Some("script");
                        continue;
                    }
                    "style" => {
                        skip_tag = Some("style");
                        continue;
                    }
                    "svg" => {
                        skip_tag = Some("svg");
                        continue;
                    }
                    "noscript" => {
                        skip_tag = Some("noscript");
                        continue;
                    }
                    "template" => {
                        skip_tag = Some("template");
                        continue;
                    }
                    _ => {}
                }
            }

            let cur_style = style_stack.last().map_or(ComputedStyle::default(), |(_, s)| *s);

            if !closing && !self_closing && !is_void_tag(&tag) {
                let mut next_style = ComputedStyle::inherit_from(cur_style);
                apply_tag_defaults(&tag, &mut next_style);
                if has_attr(attrs, "hidden") {
                    next_style.hidden = true;
                }
                let id = get_attr(attrs, "id");
                let class_attr = get_attr(attrs, "class").unwrap_or_default();
                let classes: Vec<&str> = class_attr.split_whitespace().collect();
                sheet.apply(&tag, id.as_deref(), &classes, &mut next_style);
                if let Some(inline) = get_attr(attrs, "style") {
                    next_style.apply_decls(&inline);
                }
                if tag == "body" {
                    doc.page_bg = next_style.bg;
                    doc.page_fg = next_style.color;
                }
                if style_stack.len() < 64 {
                    style_stack.push((tag.clone(), next_style));
                }
            }

            let top_style = style_stack.last().map_or(ComputedStyle::default(), |(_, s)| *s);

            match tag.as_str() {
                "title" => in_title = !closing,
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    if !in_cell {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                    }
                    heading_level = if closing { 0 } else { tag.as_bytes()[1] - b'0' };
                }
                "p" | "div" | "section" | "article" | "main" | "header" | "footer" | "nav" | "aside" | "br" | "dd" | "dt" => {
                    if !in_cell {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                    } else if tag == "br" {
                        push_span(&mut cur_spans, " ", &cur_link_href, top_style);
                    }
                }
                "blockquote" => {
                    if !in_cell {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                    }
                    in_quote = !closing;
                }
                "hr" => {
                    if !in_cell {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                        if doc.blocks.len() < MAX_BLOCKS {
                            doc.blocks.push(Block::Rule);
                        }
                    }
                }
                "pre" => {
                    if !in_cell {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                    }
                    in_pre = !closing;
                }
                "li" => {
                    if !in_cell {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                    }
                    in_li = !closing;
                }
                "a" => {
                    if closing {
                        cur_link_href = None;
                    } else if !top_style.hidden {
                        cur_link_href = get_attr(attrs, "href");
                    }
                }
                "img" if !closing && !top_style.hidden => {
                    if let Some(src_attr) = get_attr(attrs, "src")
                        && !src_attr.starts_with("data:")
                        && !src_attr.is_empty()
                    {
                        let alt = get_attr(attrs, "alt").unwrap_or_default();
                        let width = get_attr(attrs, "width").and_then(|s| s.trim_end_matches("px").parse::<u32>().ok());
                        let height = get_attr(attrs, "height").and_then(|s| s.trim_end_matches("px").parse::<u32>().ok());
                        if !in_cell {
                            flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                            if doc.blocks.len() < MAX_BLOCKS {
                                doc.blocks.push(Block::Image { src: src_attr, alt, width, height });
                            }
                        } else if !alt.is_empty() {
                            push_span(&mut cur_spans, &format!("[{}]", alt), &cur_link_href, top_style);
                        }
                    }
                }
                "table" => {
                    if closing && in_table {
                        if in_cell {
                            normalize_spans(&mut cur_spans);
                            cur_row.push(core::mem::take(&mut cur_spans));
                            in_cell = false;
                        }
                        if !cur_row.is_empty() && table_rows.len() < MAX_TABLE_ROWS {
                            table_rows.push(core::mem::take(&mut cur_row));
                        }
                        if !table_rows.is_empty() && doc.blocks.len() < MAX_BLOCKS {
                            doc.blocks.push(Block::Table { rows: core::mem::take(&mut table_rows) });
                        }
                        in_table = false;
                    } else if !closing && !top_style.hidden {
                        flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, cur_style);
                        in_table = true;
                        table_rows.clear();
                        cur_row.clear();
                        in_cell = false;
                    }
                }
                "tr" if in_table => {
                    if in_cell {
                        normalize_spans(&mut cur_spans);
                        cur_row.push(core::mem::take(&mut cur_spans));
                        in_cell = false;
                    }
                    if !cur_row.is_empty() && table_rows.len() < MAX_TABLE_ROWS {
                        table_rows.push(core::mem::take(&mut cur_row));
                    }
                }
                "td" | "th" if in_table => {
                    if closing {
                        if in_cell && cur_row.len() < MAX_TABLE_COLS {
                            normalize_spans(&mut cur_spans);
                            cur_row.push(core::mem::take(&mut cur_spans));
                        }
                        in_cell = false;
                    } else {
                        if in_cell && cur_row.len() < MAX_TABLE_COLS {
                            normalize_spans(&mut cur_spans);
                            cur_row.push(core::mem::take(&mut cur_spans));
                        }
                        in_cell = true;
                    }
                }
                "form" => {
                    if closing {
                        if let Some(af) = active_form.take()
                            && !af.fields.is_empty()
                            && doc.blocks.len() < MAX_BLOCKS
                        {
                            doc.blocks.push(Block::Form {
                                action: af.action,
                                method: af.method,
                                fields: af.fields,
                                submit_label: af.submit_label,
                            });
                        }
                    } else if !top_style.hidden {
                        let action = get_attr(attrs, "action").unwrap_or_default();
                        let method = if get_attr(attrs, "method")
                            .is_some_and(|m| m.eq_ignore_ascii_case("post"))
                        {
                            Method::Post
                        } else {
                            Method::Get
                        };
                        active_form = Some(ActiveForm {
                            action,
                            method,
                            fields: Vec::new(),
                            submit_label: String::from("Submit"),
                        });
                    }
                }
                "input" if !closing && !top_style.hidden => {
                    let ty = get_attr(attrs, "type").unwrap_or_else(|| String::from("text")).to_ascii_lowercase();
                    if ty == "submit" {
                        if let Some(ref mut af) = active_form
                            && let Some(v) = get_attr(attrs, "value")
                            && !v.is_empty()
                        {
                            af.submit_label = v;
                        }
                    } else if let Some(name) = get_attr(attrs, "name") {
                        let value = get_attr(attrs, "value").unwrap_or_default();
                        let placeholder = get_attr(attrs, "placeholder").unwrap_or_else(|| String::from("Enter text..."));
                        let checked = has_attr(attrs, "checked");
                        let kind = match ty.as_str() {
                            "password" => Some(FieldKind::Password),
                            "checkbox" => Some(FieldKind::Checkbox),
                            "hidden" => Some(FieldKind::Hidden),
                            "text" | "search" | "email" | "url" | "" => Some(FieldKind::Text),
                            _ => None,
                        };
                        if let Some(fk) = kind {
                            if let Some(ref mut af) = active_form {
                                if af.fields.len() < 16 {
                                    af.fields.push(FormField { name, kind: fk, value, placeholder, checked });
                                }
                            } else if fk == FieldKind::Text && doc.blocks.len() < MAX_BLOCKS {
                                doc.blocks.push(Block::Form {
                                    action: String::new(),
                                    method: Method::Get,
                                    fields: vec![FormField { name, kind: fk, value, placeholder, checked }],
                                    submit_label: String::from("Search"),
                                });
                            }
                        }
                    }
                }
                _ => {}
            }

            if closing
                && style_stack.len() > 1
                && let Some(pos) = style_stack.iter().rposition(|(t, _)| t == &tag)
                && pos > 0
            {
                style_stack.truncate(pos);
            }
        } else {
            let next_lt = bytes[i..].iter().position(|&b| b == b'<').unwrap_or(bytes.len() - i);
            let chunk = &src[i..i + next_lt];
            i += next_lt;
            if skip_tag.is_some() {
                continue;
            }
            let top_style = style_stack.last().map_or(ComputedStyle::default(), |(_, s)| *s);
            if top_style.hidden && !in_title {
                continue;
            }
            let decoded = decode_entities(chunk);
            if in_title {
                doc.title.push_str(&decoded);
            } else if in_pre {
                cur_pre_text.push_str(&decoded);
            } else {
                push_span(&mut cur_spans, &decoded, &cur_link_href, top_style);
            }
        }
    }

    if let Some(af) = active_form.take()
        && !af.fields.is_empty()
        && doc.blocks.len() < MAX_BLOCKS
    {
        doc.blocks.push(Block::Form {
            action: af.action,
            method: af.method,
            fields: af.fields,
            submit_label: af.submit_label,
        });
    }

    let final_style = style_stack.last().map_or(ComputedStyle::default(), |(_, s)| *s);
    flush_spans(&mut doc, &mut cur_spans, &mut cur_pre_text, heading_level, in_pre, in_li, in_quote, final_style);
    doc.title = collapse_ws(&doc.title);
    if doc.title.is_empty() && !og_title.is_empty() {
        doc.title = collapse_ws(&og_title);
    }

    // SPA / JS-heavy site fallback: if visible body text is nearly empty, surface `<noscript>`,
    // OpenGraph metadata, JSON-LD article data, or `__NEXT_DATA__` strings cleanly!
    let visible_chars: usize = doc.blocks.iter().map(block_text_len).sum();
    if visible_chars < 120 {
        if !noscript_html.is_empty() {
            let ns_doc = parse_html_fragment(&noscript_html);
            for b in ns_doc.blocks {
                if doc.blocks.len() < MAX_BLOCKS {
                    doc.blocks.push(b);
                }
            }
        }
        if !og_desc.is_empty() && doc.blocks.len() < MAX_BLOCKS {
            doc.blocks.push(Block::Paragraph {
                spans: vec![plain_span(collapse_ws(&og_desc))],
                bg: None,
                border: None,
            });
        }
        for s in json_ld_snippets.into_iter().chain(next_data_snippets).take(12) {
            if doc.blocks.len() < MAX_BLOCKS {
                doc.blocks.push(Block::Paragraph {
                    spans: vec![plain_span(s)],
                    bg: None,
                    border: None,
                });
            }
        }
    }

    doc
}

fn parse_html_fragment(src: &str) -> Document {
    // Strip any nested `<noscript>` to avoid recursion.
    let cleaned = src.replace("<noscript", "<div").replace("</noscript", "</div");
    parse_html(&cleaned)
}

fn block_text_len(b: &Block) -> usize {
    match b {
        Block::Heading { text, .. } | Block::Code { text } => text.len(),
        Block::Paragraph { spans, .. } | Block::ListItem { spans } | Block::Quote { spans } => {
            spans.iter().map(|s| s.text.len()).sum()
        }
        Block::Table { rows } => rows.iter().flatten().flatten().map(|s| s.text.len()).sum(),
        Block::Image { alt, .. } => alt.len(),
        Block::Form { .. } | Block::Rule => 0,
    }
}

pub fn plain_span(text: String) -> InlineSpan {
    InlineSpan {
        text,
        href: None,
        bold: false,
        italic: false,
        mono: false,
        underline: false,
        color: None,
        bg: None,
    }
}

pub fn link_span(text: String, href: String) -> InlineSpan {
    InlineSpan {
        text,
        href: Some(href),
        bold: false,
        italic: false,
        mono: false,
        underline: true,
        color: None,
        bg: None,
    }
}

fn push_span(spans: &mut Vec<InlineSpan>, text: &str, href: &Option<String>, style: ComputedStyle) {
    let clean = collapse_ws_keep_edges(text);
    if clean.is_empty() {
        return;
    }
    if let Some(last) = spans.last_mut()
        && last.href == *href
        && last.bold == style.bold
        && last.italic == style.italic
        && last.mono == style.mono
        && last.underline == (style.underline || href.is_some())
        && last.color == style.color
        && last.bg == style.bg
    {
        if last.text.ends_with(' ') && clean.starts_with(' ') {
            last.text.push_str(clean.trim_start());
        } else {
            last.text.push_str(&clean);
        }
        return;
    }
    spans.push(InlineSpan {
        text: clean,
        href: href.clone(),
        bold: style.bold,
        italic: style.italic,
        mono: style.mono,
        underline: style.underline || href.is_some(),
        color: style.color,
        bg: style.bg,
    });
}

fn normalize_spans(spans: &mut Vec<InlineSpan>) {
    while let Some(first) = spans.first_mut() {
        let t = first.text.trim_start();
        if t.is_empty() {
            spans.remove(0);
        } else {
            if t.len() != first.text.len() {
                first.text = String::from(t);
            }
            break;
        }
    }
    while let Some(last) = spans.last_mut() {
        let t = last.text.trim_end();
        if t.is_empty() {
            spans.pop();
        } else {
            if t.len() != last.text.len() {
                last.text = String::from(t);
            }
            break;
        }
    }
}

fn apply_tag_defaults(tag: &str, style: &mut ComputedStyle) {
    match tag {
        "b" | "strong" | "th" | "dt" => style.bold = true,
        "i" | "em" | "cite" => style.italic = true,
        "u" | "a" => style.underline = true,
        "code" | "kbd" | "samp" | "tt" => style.mono = true,
        _ => {}
    }
}

fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta" | "param" | "source" | "track" | "wbr"
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_head_and_metadata(
    src: &str,
    sheet: &mut Stylesheet,
    meta_refresh: &mut Option<String>,
    og_title: &mut String,
    og_desc: &mut String,
    json_ld: &mut Vec<String>,
    next_data: &mut Vec<String>,
    noscript_html: &mut String,
) {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let Some(rel_lt) = bytes[i..].iter().position(|&b| b == b'<') else { break };
        i += rel_lt;
        let Some(rel_gt) = bytes[i + 1..].iter().position(|&b| b == b'>') else { break };
        let tag_raw = &src[i + 1..i + 1 + rel_gt];
        let tag_end = i + 2 + rel_gt;
        let trimmed = tag_raw.trim();
        let name_end = trimmed.find(|c: char| c.is_ascii_whitespace() || c == '/').unwrap_or(trimmed.len());
        let tag = trimmed[..name_end].to_ascii_lowercase();
        let attrs = &trimmed[name_end..];

        match tag.as_str() {
            "style" => {
                if let Some(close) = find_ascii_ci(&src[tag_end..], "</style") {
                    sheet.parse_into(&src[tag_end..tag_end + close]);
                    i = tag_end + close;
                    continue;
                }
            }
            "noscript" => {
                if let Some(close) = find_ascii_ci(&src[tag_end..], "</noscript") {
                    if noscript_html.len() < 16_384 {
                        noscript_html.push_str(&src[tag_end..tag_end + close]);
                    }
                    i = tag_end + close;
                    continue;
                }
            }
            "meta" => {
                if let Some(he) = get_attr(attrs, "http-equiv")
                    && he.eq_ignore_ascii_case("refresh")
                    && let Some(content) = get_attr(attrs, "content")
                    && let Some(idx) = find_ascii_ci(&content, "url=")
                {
                    let target = content[idx + 4..].trim().trim_matches(['"', '\'']);
                    if !target.is_empty() && meta_refresh.is_none() {
                        *meta_refresh = Some(String::from(target));
                    }
                }
                let prop = get_attr(attrs, "property")
                    .or_else(|| get_attr(attrs, "name"))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if let Some(content) = get_attr(attrs, "content") {
                    if (prop == "og:title" || prop == "twitter:title") && og_title.is_empty() {
                        *og_title = content;
                    } else if (prop == "og:description" || prop == "description" || prop == "twitter:description")
                        && og_desc.is_empty()
                    {
                        *og_desc = content;
                    }
                }
            }
            "script" => {
                if let Some(close) = find_ascii_ci(&src[tag_end..], "</script") {
                    let body = &src[tag_end..tag_end + close];
                    let ty = get_attr(attrs, "type").unwrap_or_default().to_ascii_lowercase();
                    let id = get_attr(attrs, "id").unwrap_or_default();
                    if ty.contains("ld+json") {
                        extract_json_strings(body, &["headline", "name", "description", "articleBody"], json_ld, 8);
                    } else if id == "__NEXT_DATA__" {
                        extract_json_strings(body, &["title", "headline", "description", "summary", "body"], next_data, 8);
                    }
                    i = tag_end + close;
                    continue;
                }
            }
            _ => {}
        }
        i = tag_end;
    }
}

fn extract_json_strings(json: &str, keys: &[&str], out: &mut Vec<String>, limit: usize) {
    for &k in keys {
        if out.len() >= limit {
            break;
        }
        let needle = format!("\"{}\"", k);
        let mut search = json;
        while out.len() < limit {
            let Some(pos) = search.find(&needle) else { break };
            search = &search[pos + needle.len()..];
            let rest = search.trim_start();
            let Some(after_colon) = rest.strip_prefix(':') else { continue };
            let after_colon = after_colon.trim_start();
            let Some(mut s) = after_colon.strip_prefix('"') else { continue };
            let mut val = String::new();
            let mut esc = false;
            while let Some(ch) = s.chars().next() {
                s = &s[ch.len_utf8()..];
                if esc {
                    match ch {
                        'n' => val.push(' '),
                        '"' => val.push('"'),
                        '\\' => val.push('\\'),
                        _ => val.push(ch),
                    }
                    esc = false;
                } else if ch == '\\' {
                    esc = true;
                } else if ch == '"' {
                    break;
                } else {
                    val.push(ch);
                }
                if val.len() >= 400 {
                    break;
                }
            }
            let clean = collapse_ws(&decode_entities(&val));
            if clean.len() >= 16 && !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
}

fn find_ascii_ci(hay: &str, needle_lower: &str) -> Option<usize> {
    let hb = hay.as_bytes();
    let nb = needle_lower.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=(hb.len() - nb.len()) {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

/// Convert plain text into display blocks.
pub fn from_plain_text(title: &str, text: &str) -> Document {
    let mut blocks = Vec::new();
    for line in text.lines().take(MAX_BLOCKS) {
        blocks.push(Block::Code { text: String::from(line) });
    }
    Document {
        title: String::from(title),
        page_bg: None,
        page_fg: None,
        meta_refresh: None,
        blocks,
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = true;
    for c in s.chars() {
        if c.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(c);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn collapse_ws_keep_edges(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_ws = false;
    for c in s.chars() {
        if c.is_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(c);
            prev_ws = false;
        }
    }
    out
}

fn has_attr(attrs: &str, key: &str) -> bool {
    for tok in attrs.split(|c: char| c.is_ascii_whitespace() || c == '/') {
        let name = tok.split('=').next().unwrap_or("");
        if name.eq_ignore_ascii_case(key) {
            return true;
        }
    }
    false
}

fn get_attr(attrs: &str, key: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'=' && bytes[i] != b'/' {
            i += 1;
        }
        let name = &attrs[start..i];
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            let val = if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let q = bytes[i];
                i += 1;
                let vs = i;
                while i < bytes.len() && bytes[i] != q {
                    i += 1;
                }
                let v = &attrs[vs..i];
                if i < bytes.len() {
                    i += 1;
                }
                v
            } else {
                let vs = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'/' {
                    i += 1;
                }
                &attrs[vs..i]
            };
            if name.eq_ignore_ascii_case(key) {
                return Some(decode_entities(val));
            }
        } else if i < bytes.len() && bytes[i] == b'/' {
            i += 1;
        }
    }
    None
}

pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') {
        return String::from(s);
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'&'
            && let Some(semi) = b[i + 1..].iter().take(12).position(|&c| c == b';')
        {
            let ent = &s[i + 1..i + 1 + semi];
            let decoded = match ent {
                "amp" => Some("&"),
                "lt" => Some("<"),
                "gt" => Some(">"),
                "quot" => Some("\""),
                "apos" | "#39" => Some("'"),
                "nbsp" => Some(" "),
                "mdash" => Some("--"),
                "ndash" => Some("-"),
                "copy" => Some("(c)"),
                "raquo" => Some(">>"),
                "laquo" => Some("<<"),
                "bull" => Some("*"),
                "hellip" => Some("..."),
                _ => None,
            };
            if let Some(d) = decoded {
                out.push_str(d);
                i += semi + 2;
                continue;
            }
            if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X"))
                && let Ok(cp) = u32::from_str_radix(hex, 16)
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += semi + 2;
                continue;
            }
            if let Some(dec) = ent.strip_prefix('#')
                && let Ok(cp) = dec.parse::<u32>()
                && let Some(ch) = char::from_u32(cp)
            {
                out.push(ch);
                i += semi + 2;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
