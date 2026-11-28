//! Safe, bounded `#![forbid(unsafe_code)]` mutable DOM arena tree and tolerant HTML5 parser.
//!
//! Designed for both the 2D box/flex layout engine (`dosweb::layout`) and the sandboxed C17
//! JavaScript runtime (`vendor/dosjs`) via integer node IDs.

use alloc::string::String;
use alloc::vec::Vec;

use crate::http::Method;

pub const MAX_DOM_NODES: usize = 12_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Document,
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
        /// Live form input state (overrides initial `value` attribute).
        input_value: Option<String>,
        checked: bool,
    },
    Text(String),
}

#[derive(Clone, Debug)]
pub struct DomNode {
    pub kind: NodeKind,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
}

#[derive(Clone, Debug)]
pub enum ScriptEntry {
    Inline(String),
    External(String),
}

#[derive(Clone, Debug)]
pub struct DomTree {
    pub nodes: Vec<DomNode>,
    pub title: String,
    pub meta_refresh: Option<String>,
    pub inline_styles: Vec<String>,
    pub external_css: Vec<String>,
    pub scripts: Vec<ScriptEntry>,
    pub og_title: String,
    pub og_desc: String,
    pub json_ld_snippets: Vec<String>,
    pub dirty: bool,
}

impl Default for DomTree {
    fn default() -> Self {
        Self::new()
    }
}

impl DomTree {
    pub fn new() -> Self {
        Self {
            nodes: alloc::vec![DomNode {
                kind: NodeKind::Document,
                parent: None,
                children: Vec::new(),
            }],
            title: String::new(),
            meta_refresh: None,
            inline_styles: Vec::new(),
            external_css: Vec::new(),
            scripts: Vec::new(),
            og_title: String::new(),
            og_desc: String::new(),
            json_ld_snippets: Vec::new(),
            dirty: true,
        }
    }

    pub fn parse(src: &str) -> Self {
        let mut dom = Self::new();
        dom.parse_fragment_into(0, src, true);
        if dom.title.is_empty() && !dom.og_title.is_empty() {
            dom.title = dom.og_title.clone();
        }
        dom.dirty = true;
        dom
    }

    pub fn from_plain_text(title: &str, text: &str) -> Self {
        let mut dom = Self::new();
        dom.title = String::from(title);
        let html_id = dom.create_element("html");
        let body_id = dom.create_element("body");
        let pre_id = dom.create_element("pre");
        let t_id = dom.create_text(text);
        dom.append_child(0, html_id);
        dom.append_child(html_id, body_id);
        dom.append_child(body_id, pre_id);
        dom.append_child(pre_id, t_id);
        dom.dirty = true;
        dom
    }

    pub fn root_id(&self) -> usize {
        self.find_first_tag(0, "html").unwrap_or(0)
    }

    pub fn head_id(&self) -> Option<usize> {
        self.find_first_tag(0, "head")
    }

    pub fn body_id(&self) -> usize {
        self.find_first_tag(0, "body").unwrap_or_else(|| self.root_id())
    }

    pub fn create_element(&mut self, tag: &str) -> usize {
        if self.nodes.len() >= MAX_DOM_NODES {
            return 0;
        }
        let id = self.nodes.len();
        self.nodes.push(DomNode {
            kind: NodeKind::Element {
                tag: tag.to_ascii_lowercase(),
                attrs: Vec::new(),
                input_value: None,
                checked: false,
            },
            parent: None,
            children: Vec::new(),
        });
        self.dirty = true;
        id
    }

    pub fn create_text(&mut self, text: &str) -> usize {
        if self.nodes.len() >= MAX_DOM_NODES {
            return 0;
        }
        let id = self.nodes.len();
        self.nodes.push(DomNode {
            kind: NodeKind::Text(String::from(text)),
            parent: None,
            children: Vec::new(),
        });
        self.dirty = true;
        id
    }

    pub fn append_child(&mut self, parent: usize, child: usize) -> bool {
        if parent >= self.nodes.len() || child >= self.nodes.len() || child == 0 || parent == child {
            return false;
        }
        if self.is_ancestor(child, parent) {
            return false;
        }
        self.detach(child);
        self.nodes[child].parent = Some(parent);
        self.nodes[parent].children.push(child);
        self.dirty = true;
        true
    }

    pub fn insert_before(&mut self, parent: usize, new_child: usize, ref_child: Option<usize>) -> bool {
        let Some(rc) = ref_child else {
            return self.append_child(parent, new_child);
        };
        if parent >= self.nodes.len()
            || new_child >= self.nodes.len()
            || new_child == 0
            || parent == new_child
            || self.is_ancestor(new_child, parent)
        {
            return false;
        }
        self.detach(new_child);
        self.nodes[new_child].parent = Some(parent);
        if let Some(pos) = self.nodes[parent].children.iter().position(|&c| c == rc) {
            self.nodes[parent].children.insert(pos, new_child);
        } else {
            self.nodes[parent].children.push(new_child);
        }
        self.dirty = true;
        true
    }

    pub fn remove_child(&mut self, parent: usize, child: usize) -> bool {
        if parent >= self.nodes.len() || child >= self.nodes.len() {
            return false;
        }
        if let Some(pos) = self.nodes[parent].children.iter().position(|&c| c == child) {
            self.nodes[parent].children.remove(pos);
            self.nodes[child].parent = None;
            self.dirty = true;
            return true;
        }
        false
    }

    fn detach(&mut self, child: usize) {
        if let Some(old_p) = self.nodes[child].parent.take()
            && old_p < self.nodes.len()
            && let Some(pos) = self.nodes[old_p].children.iter().position(|&c| c == child)
        {
            self.nodes[old_p].children.remove(pos);
        }
    }

    fn is_ancestor(&self, cand: usize, mut node: usize) -> bool {
        let mut hops = 0usize;
        while let Some(p) = self.nodes.get(node).and_then(|n| n.parent) {
            if p == cand {
                return true;
            }
            node = p;
            hops += 1;
            if hops > 512 {
                break;
            }
        }
        false
    }

    pub fn parent_of(&self, id: usize) -> Option<usize> {
        self.nodes.get(id).and_then(|n| n.parent)
    }

    pub fn tag_of(&self, id: usize) -> Option<&str> {
        match &self.nodes.get(id)?.kind {
            NodeKind::Element { tag, .. } => Some(tag.as_str()),
            _ => None,
        }
    }

    pub fn element_children(&self, id: usize) -> Vec<usize> {
        let Some(n) = self.nodes.get(id) else { return Vec::new() };
        n.children
            .iter()
            .copied()
            .filter(|&c| matches!(self.nodes.get(c).map(|cn| &cn.kind), Some(NodeKind::Element { .. })))
            .collect()
    }

    pub fn get_attr(&self, id: usize, name: &str) -> Option<&str> {
        let NodeKind::Element { attrs, .. } = &self.nodes.get(id)?.kind else {
            return None;
        };
        attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn set_attr(&mut self, id: usize, name: &str, val: &str) {
        let Some(node) = self.nodes.get_mut(id) else { return };
        let NodeKind::Element { attrs, input_value, checked, .. } = &mut node.kind else { return };
        if name.eq_ignore_ascii_case("value") {
            *input_value = Some(String::from(val));
        } else if name.eq_ignore_ascii_case("checked") {
            *checked = !val.eq_ignore_ascii_case("false");
        }
        if let Some(ex) = attrs.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(name)) {
            ex.1 = String::from(val);
        } else if attrs.len() < 48 {
            attrs.push((name.to_ascii_lowercase(), String::from(val)));
        }
        self.dirty = true;
    }

    pub fn remove_attr(&mut self, id: usize, name: &str) {
        let Some(node) = self.nodes.get_mut(id) else { return };
        let NodeKind::Element { attrs, checked, .. } = &mut node.kind else { return };
        if name.eq_ignore_ascii_case("checked") {
            *checked = false;
        }
        attrs.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        self.dirty = true;
    }

    pub fn class_op(&mut self, id: usize, op: &str, cls: &str) -> bool {
        let cls = cls.trim();
        if cls.is_empty() {
            return false;
        }
        let cur = self.get_attr(id, "class").map(String::from).unwrap_or_default();
        let mut list: Vec<&str> = cur.split_whitespace().collect();
        let has = list.contains(&cls);
        match op {
            "contains" => has,
            "add" => {
                if !has {
                    list.push(cls);
                    let joined = list.join(" ");
                    self.set_attr(id, "class", &joined);
                }
                true
            }
            "remove" => {
                if has {
                    list.retain(|&c| c != cls);
                    let joined = list.join(" ");
                    self.set_attr(id, "class", &joined);
                }
                false
            }
            "toggle" => {
                if has {
                    list.retain(|&c| c != cls);
                    let joined = list.join(" ");
                    self.set_attr(id, "class", &joined);
                    false
                } else {
                    list.push(cls);
                    let joined = list.join(" ");
                    self.set_attr(id, "class", &joined);
                    true
                }
            }
            _ => false,
        }
    }

    pub fn get_style_prop(&self, id: usize, prop: &str) -> String {
        let kebab = camel_to_kebab(prop);
        let Some(style) = self.get_attr(id, "style") else {
            return String::new();
        };
        for part in style.split(';') {
            if let Some((k, v)) = part.split_once(':')
                && k.trim().eq_ignore_ascii_case(&kebab)
            {
                return String::from(v.trim());
            }
        }
        String::new()
    }

    pub fn set_style_prop(&mut self, id: usize, prop: &str, val: &str) {
        let kebab = camel_to_kebab(prop);
        let cur = self.get_attr(id, "style").map(String::from).unwrap_or_default();
        let mut out = String::new();
        let mut replaced = false;
        for part in cur.split(';') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some((k, _)) = p.split_once(':')
                && k.trim().eq_ignore_ascii_case(&kebab)
            {
                if !val.is_empty() {
                    out.push_str(&kebab);
                    out.push(':');
                    out.push_str(val);
                    out.push(';');
                }
                replaced = true;
                continue;
            }
            out.push_str(p);
            out.push(';');
        }
        if !replaced && !val.is_empty() {
            out.push_str(&kebab);
            out.push(':');
            out.push_str(val);
            out.push(';');
        }
        self.set_attr(id, "style", &out);
    }

    pub fn get_value(&self, id: usize) -> String {
        let Some(node) = self.nodes.get(id) else { return String::new() };
        match &node.kind {
            NodeKind::Element { tag, input_value, attrs, .. } => {
                if let Some(v) = input_value {
                    return v.clone();
                }
                if tag == "textarea" {
                    return self.text_content(id);
                }
                attrs
                    .iter()
                    .find(|(k, _)| k == "value")
                    .map(|(_, v)| v.clone())
                    .unwrap_or_default()
            }
            _ => String::new(),
        }
    }

    pub fn set_value(&mut self, id: usize, val: &str) {
        let Some(node) = self.nodes.get_mut(id) else { return };
        if let NodeKind::Element { input_value, .. } = &mut node.kind {
            *input_value = Some(String::from(val));
            self.dirty = true;
        }
    }

    pub fn get_checked(&self, id: usize) -> bool {
        match self.nodes.get(id).map(|n| &n.kind) {
            Some(NodeKind::Element { checked, .. }) => *checked,
            _ => false,
        }
    }

    pub fn set_checked(&mut self, id: usize, val: bool) {
        if let Some(NodeKind::Element { checked, .. }) = self.nodes.get_mut(id).map(|n| &mut n.kind) {
            *checked = val;
            self.dirty = true;
        }
    }

    pub fn text_content(&self, id: usize) -> String {
        let mut out = String::new();
        self.collect_text(id, &mut out, 0);
        out
    }

    fn collect_text(&self, id: usize, out: &mut String, depth: usize) {
        if depth > 64 || out.len() > 64 * 1024 {
            return;
        }
        let Some(node) = self.nodes.get(id) else { return };
        match &node.kind {
            NodeKind::Text(t) => out.push_str(t),
            NodeKind::Element { tag, .. } if matches!(tag.as_str(), "script" | "style") => {}
            _ => {
                for &c in &node.children {
                    self.collect_text(c, out, depth + 1);
                }
            }
        }
    }

    pub fn set_text_content(&mut self, id: usize, text: &str) {
        if id >= self.nodes.len() {
            return;
        }
        let old = core::mem::take(&mut self.nodes[id].children);
        for c in old {
            if let Some(cn) = self.nodes.get_mut(c) {
                cn.parent = None;
            }
        }
        if !text.is_empty() {
            let tid = self.create_text(text);
            self.append_child(id, tid);
        }
        self.dirty = true;
    }

    pub fn inner_html(&self, id: usize) -> String {
        let mut out = String::new();
        if let Some(node) = self.nodes.get(id) {
            for &c in &node.children {
                self.serialize_node(c, &mut out, 0);
            }
        }
        out
    }

    fn serialize_node(&self, id: usize, out: &mut String, depth: usize) {
        if depth > 48 || out.len() > 64 * 1024 {
            return;
        }
        let Some(node) = self.nodes.get(id) else { return };
        match &node.kind {
            NodeKind::Text(t) => out.push_str(t),
            NodeKind::Element { tag, attrs, .. } => {
                out.push('<');
                out.push_str(tag);
                for (k, v) in attrs {
                    out.push(' ');
                    out.push_str(k);
                    out.push_str("=\"");
                    out.push_str(v);
                    out.push('"');
                }
                out.push('>');
                if !is_void_tag(tag) {
                    for &c in &node.children {
                        self.serialize_node(c, out, depth + 1);
                    }
                    out.push_str("</");
                    out.push_str(tag);
                    out.push('>');
                }
            }
            NodeKind::Document => {
                for &c in &node.children {
                    self.serialize_node(c, out, depth + 1);
                }
            }
        }
    }

    pub fn set_inner_html(&mut self, id: usize, html: &str) {
        if id >= self.nodes.len() {
            return;
        }
        let old = core::mem::take(&mut self.nodes[id].children);
        for c in old {
            if let Some(cn) = self.nodes.get_mut(c) {
                cn.parent = None;
            }
        }
        self.parse_fragment_into(id, html, false);
        self.dirty = true;
    }

    pub fn doc_write(&mut self, html: &str) {
        let body = self.body_id();
        self.parse_fragment_into(body, html, false);
        self.dirty = true;
    }

    pub fn get_by_id(&self, target_id: &str) -> Option<usize> {
        for (idx, n) in self.nodes.iter().enumerate() {
            if let NodeKind::Element { attrs, .. } = &n.kind
                && attrs.iter().any(|(k, v)| k == "id" && v == target_id)
                && self.is_attached(idx)
            {
                return Some(idx);
            }
        }
        None
    }

    pub fn query_selector(&self, root: usize, selector: &str) -> Option<usize> {
        let mut out = Vec::new();
        self.query_all_into(root, selector, 1, &mut out);
        out.first().copied()
    }

    pub fn query_selector_all(&self, root: usize, selector: &str) -> Vec<usize> {
        let mut out = Vec::new();
        self.query_all_into(root, selector, 128, &mut out);
        out
    }

    fn query_all_into(&self, root: usize, selector: &str, limit: usize, out: &mut Vec<usize>) {
        let parts: Vec<&str> = selector.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        if parts.is_empty() {
            return;
        }
        let mut stack = alloc::vec![root];
        let mut visited = 0usize;
        while let Some(id) = stack.pop() {
            if out.len() >= limit || visited > MAX_DOM_NODES {
                break;
            }
            visited += 1;
            if id != root
                && matches!(self.nodes.get(id).map(|n| &n.kind), Some(NodeKind::Element { .. }))
                && parts.iter().any(|sel| self.matches_selector(id, sel))
            {
                out.push(id);
                if out.len() >= limit {
                    break;
                }
            }
            if let Some(n) = self.nodes.get(id) {
                for &c in n.children.iter().rev() {
                    stack.push(c);
                }
            }
        }
    }

    fn matches_selector(&self, id: usize, selector: &str) -> bool {
        let mut segs: Vec<(&str, bool)> = Vec::new();
        let b = selector.as_bytes();
        let mut i = 0usize;
        let mut direct = false;
        while i < b.len() {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= b.len() {
                break;
            }
            if b[i] == b'>' {
                direct = true;
                i += 1;
                continue;
            }
            let start = i;
            let mut in_br = false;
            while i < b.len() {
                if b[i] == b'[' {
                    in_br = true;
                } else if b[i] == b']' {
                    in_br = false;
                } else if !in_br && (b[i].is_ascii_whitespace() || b[i] == b'>') {
                    break;
                }
                i += 1;
            }
            segs.push((&selector[start..i], direct));
            direct = false;
        }
        if segs.is_empty() {
            return false;
        }
        let mut cur = id;
        let mut idx = segs.len() - 1;
        if !self.matches_simple_dom_sel(cur, segs[idx].0) {
            return false;
        }
        while idx > 0 {
            let need_direct = segs[idx].1;
            idx -= 1;
            let want = segs[idx].0;
            if need_direct {
                let Some(p) = self.parent_of(cur) else { return false };
                if !self.matches_simple_dom_sel(p, want) {
                    return false;
                }
                cur = p;
            } else {
                let mut found = None;
                let mut p = self.parent_of(cur);
                while let Some(anc) = p {
                    if self.matches_simple_dom_sel(anc, want) {
                        found = Some(anc);
                        break;
                    }
                    p = self.parent_of(anc);
                }
                let Some(anc) = found else { return false };
                cur = anc;
            }
        }
        true
    }

    fn matches_simple_dom_sel(&self, id: usize, raw: &str) -> bool {
        let Some(NodeKind::Element { tag, attrs, .. }) = self.nodes.get(id).map(|n| &n.kind) else {
            return false;
        };
        if raw == "*" {
            return true;
        }
        // Strip optional `[attr]` or `[attr="val"]`.
        let (base, attr_cond) = match raw.find('[') {
            Some(i) => (&raw[..i], raw[i + 1..].strip_suffix(']')),
            None => (raw, None),
        };
        if let Some(cond) = attr_cond {
            if let Some((ak, av)) = cond.split_once('=') {
                let ak = ak.trim();
                let av = av.trim().trim_matches('"').trim_matches('\'');
                if !attrs.iter().any(|(k, v)| k.eq_ignore_ascii_case(ak) && v == av) {
                    return false;
                }
            } else if !attrs.iter().any(|(k, _)| k.eq_ignore_ascii_case(cond.trim())) {
                return false;
            }
        }
        if base.is_empty() || base == "*" {
            return true;
        }
        let b = base.as_bytes();
        let mut i = 0usize;
        if b[0] != b'#' && b[0] != b'.' {
            let start = i;
            while i < b.len() && b[i] != b'#' && b[i] != b'.' {
                i += 1;
            }
            let want_tag = &base[start..i];
            if !want_tag.is_empty() && want_tag != "*" && !tag.eq_ignore_ascii_case(want_tag) {
                return false;
            }
        }
        while i < b.len() {
            let sig = b[i];
            i += 1;
            let start = i;
            while i < b.len() && b[i] != b'#' && b[i] != b'.' {
                i += 1;
            }
            let tok = &base[start..i];
            if sig == b'#' {
                if !attrs.iter().any(|(k, v)| k == "id" && v == tok) {
                    return false;
                }
            } else if sig == b'.' {
                let has_cls = attrs
                    .iter()
                    .find(|(k, _)| k == "class")
                    .is_some_and(|(_, v)| v.split_whitespace().any(|c| c == tok));
                if !has_cls {
                    return false;
                }
            }
        }
        true
    }

    fn is_attached(&self, mut id: usize) -> bool {
        let mut hops = 0usize;
        while id != 0 {
            let Some(p) = self.nodes.get(id).and_then(|n| n.parent) else {
                return false;
            };
            id = p;
            hops += 1;
            if hops > 512 {
                return false;
            }
        }
        true
    }

    fn find_first_tag(&self, root: usize, target: &str) -> Option<usize> {
        let mut stack = alloc::vec![root];
        let mut visited = 0usize;
        while let Some(id) = stack.pop() {
            if visited > MAX_DOM_NODES {
                break;
            }
            visited += 1;
            if let Some(NodeKind::Element { tag, .. }) = self.nodes.get(id).map(|n| &n.kind)
                && tag.eq_ignore_ascii_case(target)
            {
                return Some(id);
            }
            if let Some(n) = self.nodes.get(id) {
                for &c in n.children.iter().rev() {
                    stack.push(c);
                }
            }
        }
        None
    }

    /// Find enclosing `<form>` for `node_id` (or `node_id` itself if it's a form).
    pub fn find_form(&self, mut node_id: usize) -> Option<usize> {
        let mut hops = 0usize;
        loop {
            if self.tag_of(node_id) == Some("form") {
                return Some(node_id);
            }
            node_id = self.parent_of(node_id)?;
            hops += 1;
            if hops > 64 {
                return None;
            }
        }
    }

    /// Collect `(action, Method, fields)` for a `<form>` element.
    #[allow(clippy::type_complexity)]
    pub fn collect_form_data(&self, form_id: usize) -> Option<(String, Method, Vec<(String, String)>)> {
        if self.tag_of(form_id) != Some("form") {
            return None;
        }
        let action = self.get_attr(form_id, "action").map(String::from).unwrap_or_default();
        let method = if self
            .get_attr(form_id, "method")
            .is_some_and(|m| m.eq_ignore_ascii_case("post"))
        {
            Method::Post
        } else {
            Method::Get
        };
        let mut pairs = Vec::new();
        let mut stack = alloc::vec![form_id];
        while let Some(id) = stack.pop() {
            if let Some(NodeKind::Element { tag, .. }) = self.nodes.get(id).map(|n| &n.kind)
                && matches!(tag.as_str(), "input" | "textarea" | "select")
                && let Some(name) = self.get_attr(id, "name")
                && !name.is_empty()
            {
                let ty = self.get_attr(id, "type").unwrap_or("text").to_ascii_lowercase();
                if matches!(ty.as_str(), "submit" | "button" | "reset" | "image") {
                    // skip buttons unless clicked
                } else if ty == "checkbox" || ty == "radio" {
                    if self.get_checked(id) {
                        let v = self.get_value(id);
                        pairs.push((String::from(name), if v.is_empty() { String::from("on") } else { v }));
                    }
                } else {
                    pairs.push((String::from(name), self.get_value(id)));
                }
            }
            if let Some(n) = self.nodes.get(id) {
                for &c in n.children.iter().rev() {
                    stack.push(c);
                }
            }
        }
        Some((action, method, pairs))
    }

    fn parse_fragment_into(&mut self, root_parent: usize, src: &str, collect_head: bool) {
        let bytes = src.as_bytes();
        let mut i = 0usize;
        let mut open_stack: Vec<(usize, String)> = alloc::vec![(root_parent, String::new())];

        while i < bytes.len() && self.nodes.len() < MAX_DOM_NODES {
            let Some(lt_rel) = bytes[i..].iter().position(|&b| b == b'<') else {
                let text = decode_entities(&src[i..]);
                if !text.is_empty() {
                    let cur = open_stack.last().map(|x| x.0).unwrap_or(root_parent);
                    let tid = self.create_text(&text);
                    self.append_child(cur, tid);
                }
                break;
            };
            if lt_rel > 0 {
                let text = decode_entities(&src[i..i + lt_rel]);
                if !text.is_empty() {
                    let cur = open_stack.last().map(|x| x.0).unwrap_or(root_parent);
                    let tid = self.create_text(&text);
                    self.append_child(cur, tid);
                }
                i += lt_rel;
            }

            // Comment `<!-- ... -->`
            if bytes[i..].starts_with(b"<!--") {
                if let Some(end) = find_bytes(&bytes[i + 4..], b"-->") {
                    i += 4 + end + 3;
                } else {
                    break;
                }
                continue;
            }
            // DOCTYPE / XML PI
            if bytes[i..].starts_with(b"<!") || bytes[i..].starts_with(b"<?") {
                if let Some(gt) = bytes[i..].iter().position(|&b| b == b'>') {
                    i += gt + 1;
                } else {
                    break;
                }
                continue;
            }

            let Some(gt_rel) = find_tag_close(&bytes[i..]) else {
                break;
            };
            let raw_tag = src[i + 1..i + gt_rel].trim();
            i += gt_rel + 1;
            if raw_tag.is_empty() {
                continue;
            }

            // Closing tag
            if let Some(close_name) = raw_tag.strip_prefix('/') {
                let cname = close_name
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if let Some(pos) = open_stack.iter().rposition(|(_, t)| *t == cname)
                    && pos > 0
                {
                    open_stack.truncate(pos);
                }
                continue;
            }

            let self_closing = raw_tag.ends_with('/');
            let inner = raw_tag.trim_end_matches('/').trim();
            let (name_raw, attrs_raw) = match inner.find(|c: char| c.is_ascii_whitespace()) {
                Some(p) => (&inner[..p], &inner[p..]),
                None => (inner, ""),
            };
            let tag = name_raw.to_ascii_lowercase();
            if tag.is_empty() || !tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b':') {
                continue;
            }

            // Implicit HTML5 auto-closing rules for clean trees.
            if (tag == "p" || is_block_tag(&tag))
                && open_stack.last().is_some_and(|(_, t)| t == "p")
            {
                open_stack.pop();
            }
            if tag == "li" && open_stack.last().is_some_and(|(_, t)| t == "li") {
                open_stack.pop();
            }
            if matches!(tag.as_str(), "td" | "th")
                && open_stack.last().is_some_and(|(_, t)| t == "td" || t == "th")
            {
                open_stack.pop();
            }
            if tag == "tr" {
                while open_stack.last().is_some_and(|(_, t)| matches!(t.as_str(), "td" | "th" | "tr")) {
                    open_stack.pop();
                }
            }

            let attrs = parse_attrs(attrs_raw);

            // Handle `<meta>` and `<link>` metadata when parsing full document.
            if collect_head {
                if tag == "meta" {
                    let he = attr_val(&attrs, "http-equiv");
                    let content = attr_val(&attrs, "content");
                    let prop = attr_val(&attrs, "property").or_else(|| attr_val(&attrs, "name"));
                    if he.is_some_and(|v| v.eq_ignore_ascii_case("refresh"))
                        && let Some(c) = content
                        && let Some(u) = parse_meta_refresh_url(c)
                    {
                        self.meta_refresh = Some(u);
                    }
                    if let (Some(p), Some(c)) = (prop, content) {
                        if p.eq_ignore_ascii_case("og:title") && self.og_title.is_empty() {
                            self.og_title = String::from(c);
                        } else if (p.eq_ignore_ascii_case("og:description")
                            || p.eq_ignore_ascii_case("description"))
                            && self.og_desc.is_empty()
                        {
                            self.og_desc = String::from(c);
                        }
                    }
                } else if tag == "link" {
                    let rel = attr_val(&attrs, "rel").unwrap_or("");
                    if rel.to_ascii_lowercase().contains("stylesheet")
                        && let Some(href) = attr_val(&attrs, "href")
                        && !href.is_empty()
                        && self.external_css.len() < 12
                    {
                        self.external_css.push(String::from(href));
                    }
                }
            }

            // Raw-text elements: `<script>`, `<style>`, `<title>`, `<textarea>`.
            if matches!(tag.as_str(), "script" | "style" | "title" | "textarea") && !self_closing {
                let end_needle = alloc::format!("</{tag}");
                let raw_content = if let Some(rel_end) = find_ascii_ci(&src[i..], &end_needle) {
                    let content = &src[i..i + rel_end];
                    i += rel_end;
                    if let Some(gt) = bytes[i..].iter().position(|&b| b == b'>') {
                        i += gt + 1;
                    }
                    content
                } else {
                    let content = &src[i..];
                    i = bytes.len();
                    content
                };

                if tag == "title" {
                    if self.title.is_empty() {
                        self.title = decode_entities(raw_content).trim().into();
                    }
                    continue;
                }
                if tag == "style" {
                    if self.inline_styles.len() < 32 {
                        self.inline_styles.push(String::from(raw_content));
                    }
                    continue;
                }
                if tag == "script" {
                    let ty = attr_val(&attrs, "type").unwrap_or("").to_ascii_lowercase();
                    if ty == "application/ld+json" {
                        extract_json_ld_strings(raw_content, &mut self.json_ld_snippets);
                    } else if ty.is_empty()
                        || ty.contains("javascript")
                        || ty == "module"
                        || ty == "application/ecmascript"
                    {
                        if let Some(src_url) = attr_val(&attrs, "src")
                            && !src_url.is_empty()
                        {
                            if self.scripts.len() < 24 {
                                self.scripts.push(ScriptEntry::External(String::from(src_url)));
                            }
                        } else if !raw_content.trim().is_empty() && self.scripts.len() < 48 {
                            self.scripts.push(ScriptEntry::Inline(String::from(raw_content)));
                        }
                    }
                    continue;
                }
                // `<textarea>` becomes a normal element with its decoded text content.
                let el_id = self.create_element_with_attrs(&tag, attrs);
                let cur = open_stack.last().map(|x| x.0).unwrap_or(root_parent);
                self.append_child(cur, el_id);
                let decoded = decode_entities(raw_content);
                self.set_value(el_id, &decoded);
                continue;
            }

            let el_id = self.create_element_with_attrs(&tag, attrs);
            let cur = open_stack.last().map(|x| x.0).unwrap_or(root_parent);
            self.append_child(cur, el_id);

            if !self_closing && !is_void_tag(&tag) && open_stack.len() < 96 {
                open_stack.push((el_id, tag));
            }
        }
    }

    fn create_element_with_attrs(&mut self, tag: &str, attrs: Vec<(String, String)>) -> usize {
        if self.nodes.len() >= MAX_DOM_NODES {
            return 0;
        }
        let checked = attrs.iter().any(|(k, _)| k == "checked");
        let input_value = attrs
            .iter()
            .find(|(k, _)| k == "value")
            .map(|(_, v)| v.clone());
        let id = self.nodes.len();
        self.nodes.push(DomNode {
            kind: NodeKind::Element {
                tag: String::from(tag),
                attrs,
                input_value,
                checked,
            },
            parent: None,
            children: Vec::new(),
        });
        id
    }
}

fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta"
            | "param" | "source" | "track" | "wbr"
    )
}

fn is_block_tag(tag: &str) -> bool {
    matches!(
        tag,
        "div" | "p" | "section" | "article" | "header" | "footer" | "main" | "nav" | "aside"
            | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "li" | "table" | "tr"
            | "form" | "pre" | "blockquote" | "hr" | "figure" | "figcaption" | "dl" | "dt" | "dd"
    )
}

fn find_tag_close(b: &[u8]) -> Option<usize> {
    let mut i = 1usize;
    let mut quote = 0u8;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == quote {
                quote = 0;
            }
        } else if c == b'"' || c == b'\'' {
            quote = c;
        } else if c == b'>' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_attrs(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = raw.as_bytes();
    let mut i = 0usize;
    while i < b.len() && out.len() < 48 {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let kstart = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && b[i] != b'=' {
            i += 1;
        }
        let key = raw[kstart..i].to_ascii_lowercase();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < b.len() && b[i] == b'=' {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                let q = b[i];
                i += 1;
                let vstart = i;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                let v = decode_entities(&raw[vstart..i]);
                if i < b.len() {
                    i += 1;
                }
                v
            } else {
                let vstart = i;
                while i < b.len() && !b[i].is_ascii_whitespace() {
                    i += 1;
                }
                decode_entities(&raw[vstart..i])
            }
        } else {
            String::new()
        };
        if !key.is_empty() {
            out.push((key, val));
        }
    }
    out
}

fn attr_val<'a>(attrs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.as_str())
}

fn find_bytes(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn find_ascii_ci(hay: &str, needle: &str) -> Option<usize> {
    let hb = hay.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return None;
    }
    for i in 0..=hb.len() - nb.len() {
        if hb[i..i + nb.len()].eq_ignore_ascii_case(nb) {
            return Some(i);
        }
    }
    None
}

fn camel_to_kebab(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            out.push('-');
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_meta_refresh_url(content: &str) -> Option<String> {
    let low = content.to_ascii_lowercase();
    let pos = low.find("url=")?;
    let url = content[pos + 4..].trim().trim_matches('"').trim_matches('\'');
    if url.is_empty() { None } else { Some(String::from(url)) }
}

fn extract_json_ld_strings(raw: &str, out: &mut Vec<String>) {
    for key in ["\"headline\"", "\"description\"", "\"articleBody\""] {
        if out.len() >= 12 {
            break;
        }
        let Some(pos) = raw.find(key) else { continue };
        let rest = &raw[pos + key.len()..];
        let Some(colon) = rest.find(':') else { continue };
        let after = rest[colon + 1..].trim_start();
        let Some(quoted) = after.strip_prefix('"') else { continue };
        let mut s = String::new();
        let mut esc = false;
        for ch in quoted.chars() {
            if esc {
                match ch {
                    'n' => s.push(' '),
                    't' => s.push(' '),
                    '"' | '\\' | '/' => s.push(ch),
                    _ => s.push(ch),
                }
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                break;
            } else {
                s.push(ch);
            }
            if s.len() >= 400 {
                break;
            }
        }
        if !s.is_empty() {
            out.push(s);
        }
    }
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
            if let Some(ch) = decode_entity(ent) {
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

fn decode_entity(ent: &str) -> Option<char> {
    if let Some(hex) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
        return u32::from_str_radix(hex, 16).ok().and_then(char::from_u32);
    }
    if let Some(dec) = ent.strip_prefix('#') {
        return dec.parse::<u32>().ok().and_then(char::from_u32);
    }
    match ent {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        "mdash" => Some('-'),
        "ndash" => Some('-'),
        "hellip" => Some('.'),
        "copy" => Some('c'),
        "middot" | "bull" => Some('*'),
        "rarr" => Some('>'),
        "larr" => Some('<'),
        "laquo" => Some('<'),
        "raquo" => Some('>'),
        _ => None,
    }
}
