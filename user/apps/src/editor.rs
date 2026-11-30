//! D-OS Native Text Editor (`editor.dapp`).
//!
//! Features:
//! - Multi-tab editing (up to 6 documents) with per-tab dirty indicator and dynamic window title
//! - Line-number gutter, live `Ln X, Col Y` cursor readout, and text selection + system clipboard
//! - Bounded Undo/Redo stack (`Ctrl+Z` / `Ctrl+Y`), Save (`Ctrl+S`), Open (`Ctrl+O`), New (`Ctrl+N`), Close (`Ctrl+W`)
//! - Inline Find & Replace bar (`Ctrl+F`) with Next, Replace, and Replace All
//! - Data-loss protection: detects binary or oversized (> 256 KiB) files and opens them read-only,
//!   checks per-path namespace writability, verifies complete writes, and prompts before discarding
//!   unsaved changes.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use dosui::{
    FontText, Length, Node, Tone, Ui, badge, button, caption, column, divider, input, row, spacer,
    textarea,
};
use libd::fs::{self as fp, Namespace, Node as FsNode};
use libd::proto::key as pkey;
use libd::Startup;

use crate::common::{App, run_app};

const MAX_TABS: usize = 6;
const MAX_EDIT_BYTES: usize = 256 * 1024;
const MAX_UNDO: usize = 64;
const KEY_PATH_INPUT: u64 = 0xED17_0001;
const KEY_FIND_INPUT: u64 = 0xED17_0002;
const KEY_EDITOR_BASE: u64 = 0xED17_1000;

struct DocTab {
    id: u64,
    path: String,
    content: String,
    dirty: bool,
    read_only: bool,
    read_only_reason: Option<String>,
    undo: Vec<String>,
    redo: Vec<String>,
    cursor_lc: (usize, usize),
}

impl DocTab {
    fn new(id: u64, path: String) -> Self {
        let writable = path_is_writable(&path);
        Self {
            id,
            path,
            content: String::new(),
            dirty: false,
            read_only: !writable,
            read_only_reason: if writable { None } else { Some(String::from("Read-only volume")) },
            undo: Vec::new(),
            redo: Vec::new(),
            cursor_lc: (1, 1),
        }
    }

    fn short_name(&self) -> &str {
        self.path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("Untitled")
    }

    fn editor_key(&self) -> u64 {
        KEY_EDITOR_BASE + self.id
    }

    fn push_undo(&mut self, prev: String) {
        if self.undo.last().is_some_and(|last| last == &prev) {
            return;
        }
        if self.undo.len() >= MAX_UNDO {
            self.undo.remove(0);
        }
        self.undo.push(prev);
        self.redo.clear();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingDiscard {
    None,
    CloseTab(usize),
    OpenPath,
}

#[derive(Clone)]
enum Msg {
    SelectTab(usize),
    NewTab,
    CloseTab(usize),
    PathChanged(String),
    ContentChanged(String),
    Open,
    Save,
    Undo,
    Redo,
    ToggleFind,
    FindChanged(String),
    ReplaceChanged(String),
    FindNext,
    ReplaceOne,
    ReplaceAll,
    ConfirmDiscard,
    CancelDiscard,
}

struct EditorApp {
    tabs: Vec<DocTab>,
    active: usize,
    next_tab_id: u64,
    find_open: bool,
    find_query: String,
    replace_query: String,
    last_find_pos: usize,
    pending_discard: PendingDiscard,
    status: String,
    status_tone: Tone,
    title_buf: String,
    pending_focus: Option<u64>,
    /// `(editor_key, caret, anchor)` to jump to after `set_view`.
    pending_caret: Option<(u64, usize, Option<usize>)>,
}

fn path_is_writable(path: &str) -> bool {
    let ns = Namespace::get();
    ns.resolve(path.as_bytes()).is_some_and(|(h, _)| {
        ManuallyDrop::new(FsNode::from(h))
            .stat()
            .is_ok_and(|st| st.rights & fp::R_WRITE != 0)
    })
}

impl EditorApp {
    fn new() -> Self {
        let initial_path = core::str::from_utf8(libd::args())
            .ok()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from);
        let first_path = initial_path.clone().unwrap_or_else(|| String::from("/home/notes.txt"));
        let first = DocTab::new(1, first_path);
        let (status, tone) = if first.read_only {
            (String::from("Read-only mode (files:write not granted or volume read-only)"), Tone::Muted)
        } else {
            (String::from("Ready — Ctrl+S save • Ctrl+F find • Ctrl+Z undo • Ctrl+N new tab"), Tone::Muted)
        };
        let mut app = Self {
            tabs: alloc::vec![first],
            active: 0,
            next_tab_id: 2,
            find_open: false,
            find_query: String::new(),
            replace_query: String::new(),
            last_find_pos: 0,
            pending_discard: PendingDiscard::None,
            status,
            status_tone: tone,
            title_buf: String::from("Text Editor"),
            pending_focus: None,
            pending_caret: None,
        };
        if initial_path.is_some() {
            app.open_file_force();
        }
        app.update_title();
        app
    }

    fn doc(&self) -> &DocTab {
        &self.tabs[self.active]
    }

    fn doc_mut(&mut self) -> &mut DocTab {
        &mut self.tabs[self.active]
    }

    fn set_status(&mut self, msg: String, tone: Tone) {
        self.status = msg;
        self.status_tone = tone;
    }

    fn update_title(&mut self) {
        let d = &self.tabs[self.active];
        let star = if d.dirty { "*" } else { "" };
        self.title_buf = format!("{}{} — Text Editor", star, d.short_name());
    }

    fn new_tab(&mut self) {
        if self.tabs.len() >= MAX_TABS {
            self.set_status(format!("Maximum of {} tabs open", MAX_TABS), Tone::Muted);
            return;
        }
        let id = self.next_tab_id;
        self.next_tab_id += 1;
        let path = format!("/home/untitled-{}.txt", id);
        self.tabs.push(DocTab::new(id, path));
        self.active = self.tabs.len() - 1;
        self.pending_discard = PendingDiscard::None;
        self.last_find_pos = 0;
        self.pending_focus = Some(self.tabs[self.active].editor_key());
        self.update_title();
        self.set_status(String::from("Opened new tab"), Tone::Muted);
    }

    fn close_tab_force(&mut self, idx: usize) {
        if idx >= self.tabs.len() {
            return;
        }
        if self.tabs.len() == 1 {
            let id = self.next_tab_id;
            self.next_tab_id += 1;
            self.tabs[0] = DocTab::new(id, String::from("/home/notes.txt"));
            self.active = 0;
            self.set_status(String::from("Cleared document"), Tone::Muted);
        } else {
            self.tabs.remove(idx);
            if self.active >= self.tabs.len() {
                self.active = self.tabs.len() - 1;
            }
            self.set_status(String::from("Closed tab"), Tone::Muted);
        }
        self.pending_discard = PendingDiscard::None;
        self.last_find_pos = 0;
        self.update_title();
    }

    fn request_open(&mut self) {
        if self.doc().dirty {
            self.pending_discard = PendingDiscard::OpenPath;
            self.set_status(String::from("Unsaved changes — confirm discard or save first."), Tone::Danger);
            return;
        }
        self.open_file_force();
    }

    fn open_file_force(&mut self) {
        self.pending_discard = PendingDiscard::None;
        let path = self.doc().path.trim().to_string();
        self.doc_mut().path = path.clone();
        let ns = Namespace::get();
        let Some((dir_h, rest)) = ns.resolve(path.as_bytes()) else {
            self.set_status(format!("Path '{}' is outside your granted namespace.", path), Tone::Danger);
            return;
        };
        if rest.is_empty() {
            self.set_status(String::from("Enter a file path inside a granted folder."), Tone::Danger);
            return;
        }
        let dir = ManuallyDrop::new(FsNode::from(dir_h));
        let vol_writable = dir.stat().is_ok_and(|st| st.rights & fp::R_WRITE != 0);
        match dir.open(rest, 0, fp::R_READ) {
            Ok((f, kind, sz)) => {
                if kind == fp::KIND_DIR {
                    self.set_status(String::from("Selected path is a directory."), Tone::Danger);
                    return;
                }
                let truncated = (sz as usize) > MAX_EDIT_BYTES;
                let len = (sz as usize).min(MAX_EDIT_BYTES);
                let mut buf = alloc::vec![0u8; len];
                match f.read(0, &mut buf) {
                    Ok(n) => {
                        let slice = &buf[..n];
                        let is_binary = slice.contains(&0);
                        let content = String::from_utf8_lossy(slice).into_owned();
                        let doc = self.doc_mut();
                        doc.content = content;
                        doc.dirty = false;
                        doc.undo.clear();
                        doc.redo.clear();
                        doc.cursor_lc = (1, 1);
                        if is_binary {
                            doc.read_only = true;
                            doc.read_only_reason = Some(String::from("Binary file (read-only)"));
                            self.set_status(format!("Opened {} as read-only (binary content detected)", path), Tone::Danger);
                        } else if truncated {
                            doc.read_only = true;
                            doc.read_only_reason = Some(String::from("File > 256 KiB (read-only)"));
                            self.set_status(
                                format!("Opened first 256 KiB of {} ({} B total) in read-only mode to prevent data loss", path, sz),
                                Tone::Danger,
                            );
                        } else if !vol_writable {
                            doc.read_only = true;
                            doc.read_only_reason = Some(String::from("Read-only volume"));
                            self.set_status(format!("Opened {} ({} B, read-only)", path, n), Tone::Muted);
                        } else {
                            doc.read_only = false;
                            doc.read_only_reason = None;
                            self.set_status(format!("Opened {} ({} B)", path, n), Tone::Ok);
                        }
                        self.last_find_pos = 0;
                        let key = self.doc().editor_key();
                        self.pending_caret = Some((key, 0, None));
                        self.update_title();
                    }
                    Err(e) => self.set_status(format!("Read error: {}", fp::message(e)), Tone::Danger),
                }
            }
            Err(e) => self.set_status(format!("Cannot open {}: {}", path, fp::message(e)), Tone::Danger),
        }
    }

    fn save_file(&mut self) {
        if self.doc().read_only {
            let reason = self.doc().read_only_reason.clone().unwrap_or_else(|| String::from("Read-only"));
            self.set_status(format!("Save blocked: {}", reason), Tone::Danger);
            return;
        }
        let path = self.doc().path.trim().to_string();
        let ns = Namespace::get();
        let Some((dir_h, rest)) = ns.resolve(path.as_bytes()) else {
            self.set_status(format!("Path '{}' is outside your granted namespace.", path), Tone::Danger);
            return;
        };
        if rest.is_empty() {
            self.set_status(String::from("Enter a file path to save."), Tone::Danger);
            return;
        }
        let dir = ManuallyDrop::new(FsNode::from(dir_h));
        let bytes = self.doc().content.as_bytes();
        match dir.open(rest, fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE) {
            Ok((f, _, _)) => match f.write(0, bytes) {
                Ok(n) if n == bytes.len() => {
                    let _ = f.sync();
                    let _ = dir.sync();
                    self.doc_mut().dirty = false;
                    self.pending_discard = PendingDiscard::None;
                    self.update_title();
                    self.set_status(format!("Saved {} ({} B)", path, n), Tone::Ok);
                }
                Ok(n) => self.set_status(
                    format!("Partial write ({} of {} B) — volume may be full", n, bytes.len()),
                    Tone::Danger,
                ),
                Err(e) => self.set_status(format!("Write failed: {}", fp::message(e)), Tone::Danger),
            },
            Err(e) => self.set_status(format!("Save refused: {}", fp::message(e)), Tone::Danger),
        }
    }

    fn do_undo(&mut self) {
        let doc = self.doc_mut();
        if doc.read_only {
            return;
        }
        let Some(prev) = doc.undo.pop() else {
            self.set_status(String::from("Nothing to undo"), Tone::Muted);
            return;
        };
        let cur = core::mem::replace(&mut doc.content, prev);
        doc.redo.push(cur);
        doc.dirty = true;
        self.update_title();
        self.set_status(String::from("Undone"), Tone::Muted);
    }

    fn do_redo(&mut self) {
        let doc = self.doc_mut();
        if doc.read_only {
            return;
        }
        let Some(next) = doc.redo.pop() else {
            self.set_status(String::from("Nothing to redo"), Tone::Muted);
            return;
        };
        let cur = core::mem::replace(&mut doc.content, next);
        doc.undo.push(cur);
        doc.dirty = true;
        self.update_title();
        self.set_status(String::from("Redone"), Tone::Muted);
    }

    fn find_next(&mut self) {
        if self.find_query.is_empty() {
            self.set_status(String::from("Enter text to find."), Tone::Muted);
            return;
        }
        let text = self.doc().content.clone();
        let q = self.find_query.clone();
        let start = self.last_find_pos.min(text.len());
        let start = (0..=start).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
        let found = text[start..]
            .find(&q)
            .map(|off| start + off)
            .or_else(|| text.find(&q));
        if let Some(pos) = found {
            let end = pos + q.len();
            self.last_find_pos = end;
            let key = self.doc().editor_key();
            self.pending_caret = Some((key, end, Some(pos)));
            self.pending_focus = Some(key);
            let line = text[..pos].bytes().filter(|&b| b == b'\n').count() + 1;
            self.set_status(format!("Match at line {}", line), Tone::Ok);
        } else {
            self.set_status(format!("'{}' not found", q), Tone::Muted);
        }
    }

    fn replace_one(&mut self) {
        if self.doc().read_only || self.find_query.is_empty() {
            return;
        }
        let text = self.doc().content.clone();
        let q = self.find_query.clone();
        let start = self.last_find_pos.saturating_sub(q.len()).min(text.len());
        let start = (0..=start).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
        let found = text[start..]
            .find(&q)
            .map(|off| start + off)
            .or_else(|| text.find(&q));
        if let Some(pos) = found {
            let mut next = String::with_capacity(text.len() + self.replace_query.len());
            next.push_str(&text[..pos]);
            next.push_str(&self.replace_query);
            next.push_str(&text[pos + q.len()..]);
            let end = pos + self.replace_query.len();
            let doc = self.doc_mut();
            doc.push_undo(text);
            doc.content = next;
            doc.dirty = true;
            let key = doc.editor_key();
            self.last_find_pos = end;
            self.pending_caret = Some((key, end, Some(pos)));
            self.update_title();
            self.set_status(String::from("Replaced 1 occurrence"), Tone::Ok);
        } else {
            self.set_status(format!("'{}' not found", q), Tone::Muted);
        }
    }

    fn replace_all(&mut self) {
        if self.doc().read_only || self.find_query.is_empty() {
            return;
        }
        let text = self.doc().content.clone();
        let count = text.matches(&self.find_query).count();
        if count == 0 {
            self.set_status(format!("'{}' not found", self.find_query), Tone::Muted);
            return;
        }
        let replaced = text.replace(&self.find_query, &self.replace_query);
        let doc = self.doc_mut();
        doc.push_undo(text);
        doc.content = replaced;
        doc.dirty = true;
        self.last_find_pos = 0;
        self.update_title();
        self.set_status(format!("Replaced {} occurrence(s)", count), Tone::Ok);
    }
}

impl App for EditorApp {
    type Msg = Msg;

    fn title(&self) -> &str {
        &self.title_buf
    }

    fn size(&self) -> (u32, u32) {
        (820, 560)
    }

    fn on_key(&mut self, key: u32) -> bool {
        let ctrl = key & pkey::CTRL != 0;
        let base = key & pkey::MASK;
        let is_ctrl = |ch: u8, ctl: u32| base == ctl || (ctrl && (base == u32::from(ch) || base == u32::from(ch.to_ascii_uppercase())));
        if is_ctrl(b's', 0x13) {
            self.save_file();
            return true;
        }
        if is_ctrl(b'f', 0x06) {
            self.find_open = !self.find_open;
            if self.find_open {
                self.pending_focus = Some(KEY_FIND_INPUT);
            }
            return true;
        }
        if is_ctrl(b'o', 0x0F) {
            self.pending_focus = Some(KEY_PATH_INPUT);
            return true;
        }
        if is_ctrl(b'n', 0x0E) {
            self.new_tab();
            return true;
        }
        if is_ctrl(b'w', 0x17) {
            let idx = self.active;
            self.update(Msg::CloseTab(idx));
            return true;
        }
        if is_ctrl(b'z', 0x1A) {
            self.do_undo();
            return true;
        }
        if is_ctrl(b'y', 0x19) {
            self.do_redo();
            return true;
        }
        if base == 0x1B && (self.find_open || self.pending_discard != PendingDiscard::None) {
            self.find_open = false;
            self.pending_discard = PendingDiscard::None;
            return true;
        }
        false
    }

    fn sync_ui(&mut self, ui: &mut Ui<Msg>, text: &FontText<'_>) -> bool {
        let mut changed = false;
        if let Some((ek, caret, anchor)) = self.pending_caret.take() {
            let val = self.doc().content.clone();
            ui.set_textarea_caret(ek, caret, anchor, &val, text);
        }
        if let Some(k) = self.pending_focus.take() {
            ui.set_focus_key(k, text);
        }
        if let Some(lc) = ui.active_line_col()
            && self.tabs[self.active].cursor_lc != lc
        {
            self.tabs[self.active].cursor_lc = lc;
            changed = true;
        }
        changed
    }

    fn view(&self) -> Node<Msg> {
        let doc = self.doc();
        let lines = doc.content.bytes().filter(|&b| b == b'\n').count() + 1;
        let bytes = doc.content.len();

        // ---- Tab Strip ----
        let mut tab_nodes: Vec<Node<Msg>> = Vec::new();
        for (i, t) in self.tabs.iter().enumerate() {
            let lbl = if t.dirty {
                format!("● {}", t.short_name())
            } else {
                String::from(t.short_name())
            };
            tab_nodes.push(button(lbl).ghost().active(i == self.active).on_press(Msg::SelectTab(i)));
            if self.tabs.len() > 1 || t.dirty || !t.content.is_empty() {
                tab_nodes.push(button("×").ghost().on_press(Msg::CloseTab(i)));
            }
        }
        if self.tabs.len() < MAX_TABS {
            tab_nodes.push(button("+").ghost().on_press(Msg::NewTab));
        }
        tab_nodes.push(spacer());
        if doc.read_only {
            tab_nodes.push(badge(doc.read_only_reason.as_deref().unwrap_or("Read-only"), Tone::Danger));
        } else if doc.dirty {
            tab_nodes.push(badge("Modified", Tone::Accent));
        } else {
            tab_nodes.push(badge("Saved", Tone::Ok));
        }
        let tab_bar = row(tab_nodes).gap(4);

        // ---- File Path & Action Toolbar ----
        let undo_btn = if doc.undo.is_empty() || doc.read_only {
            button("Undo").ghost()
        } else {
            button("Undo").ghost().on_press(Msg::Undo)
        };
        let redo_btn = if doc.redo.is_empty() || doc.read_only {
            button("Redo").ghost()
        } else {
            button("Redo").ghost().on_press(Msg::Redo)
        };
        let save_btn = if doc.read_only {
            button("Save")
        } else {
            button("Save").primary().on_press(Msg::Save)
        };
        let toolbar = row([
            input(&doc.path)
                .placeholder("/home/notes.txt")
                .width(Length::Fill)
                .key(KEY_PATH_INPUT)
                .on_change(Msg::PathChanged)
                .on_submit(Msg::Open),
            button("Open").on_press(Msg::Open),
            button("Find").ghost().active(self.find_open).on_press(Msg::ToggleFind),
            undo_btn,
            redo_btn,
            save_btn,
        ])
        .gap(6);

        let mut top_rows: Vec<Node<Msg>> = alloc::vec![tab_bar, toolbar];

        if self.find_open {
            let find_bar = row([
                input(&self.find_query)
                    .placeholder("Find...")
                    .width(Length::Px(190))
                    .key(KEY_FIND_INPUT)
                    .on_change(Msg::FindChanged)
                    .on_submit(Msg::FindNext),
                input(&self.replace_query)
                    .placeholder("Replace...")
                    .width(Length::Px(170))
                    .on_change(Msg::ReplaceChanged)
                    .on_submit(Msg::ReplaceOne),
                button("Next").on_press(Msg::FindNext),
                button("Replace").on_press(Msg::ReplaceOne),
                button("All").ghost().on_press(Msg::ReplaceAll),
                spacer(),
                button("×").ghost().on_press(Msg::ToggleFind),
            ])
            .gap(6);
            top_rows.push(find_bar);
        }

        if self.pending_discard != PendingDiscard::None {
            let prompt = match self.pending_discard {
                PendingDiscard::CloseTab(_) => "This tab has unsaved changes. Discard and close?",
                PendingDiscard::OpenPath => "Current document has unsaved changes. Discard and open?",
                PendingDiscard::None => "",
            };
            top_rows.push(
                row([
                    caption(prompt).tone(Tone::Danger),
                    spacer(),
                    button("Discard Changes").danger().on_press(Msg::ConfirmDiscard),
                    button("Keep Editing").ghost().on_press(Msg::CancelDiscard),
                ])
                .gap(8),
            );
        }

        let mut editor = textarea(&doc.content)
            .placeholder("Type text here...")
            .line_numbers()
            .key(doc.editor_key())
            .on_change(Msg::ContentChanged);
        if doc.read_only {
            editor = editor.read_only();
        }

        let (ln, col) = doc.cursor_lc;
        let footer = row([
            caption(&self.status).tone(self.status_tone),
            spacer(),
            caption(format!("Ln {}, Col {}  •  {} line(s)  •  {} B", ln, col, lines, bytes)),
        ])
        .gap(12);

        top_rows.push(divider());
        top_rows.push(editor);
        top_rows.push(divider());
        top_rows.push(footer);

        column(top_rows).padding(10).gap(8).fill()
    }

    fn update(&mut self, msg: Msg) {
        match msg {
            Msg::SelectTab(i) => {
                if i < self.tabs.len() {
                    self.active = i;
                    self.pending_discard = PendingDiscard::None;
                    self.last_find_pos = 0;
                    self.update_title();
                }
            }
            Msg::NewTab => self.new_tab(),
            Msg::CloseTab(i) => {
                if i >= self.tabs.len() {
                    return;
                }
                if self.tabs[i].dirty {
                    self.active = i;
                    self.pending_discard = PendingDiscard::CloseTab(i);
                    self.update_title();
                    self.set_status(String::from("Unsaved changes — confirm discard or press Ctrl+S to save."), Tone::Danger);
                } else {
                    self.close_tab_force(i);
                }
            }
            Msg::PathChanged(p) => {
                let writable = path_is_writable(&p);
                let doc = self.doc_mut();
                doc.path = p;
                if doc.read_only_reason.as_deref() == Some("Read-only volume") && writable {
                    doc.read_only = false;
                    doc.read_only_reason = None;
                } else if !writable && !doc.read_only {
                    doc.read_only = true;
                    doc.read_only_reason = Some(String::from("Read-only volume"));
                }
                self.update_title();
            }
            Msg::ContentChanged(s) => {
                let doc = self.doc_mut();
                if doc.read_only {
                    return;
                }
                let prev = core::mem::replace(&mut doc.content, s);
                doc.push_undo(prev);
                doc.dirty = true;
                self.pending_discard = PendingDiscard::None;
                self.update_title();
            }
            Msg::Open => self.request_open(),
            Msg::Save => self.save_file(),
            Msg::Undo => self.do_undo(),
            Msg::Redo => self.do_redo(),
            Msg::ToggleFind => {
                self.find_open = !self.find_open;
                if self.find_open {
                    self.pending_focus = Some(KEY_FIND_INPUT);
                }
            }
            Msg::FindChanged(s) => {
                self.find_query = s;
                self.last_find_pos = 0;
            }
            Msg::ReplaceChanged(s) => self.replace_query = s,
            Msg::FindNext => self.find_next(),
            Msg::ReplaceOne => self.replace_one(),
            Msg::ReplaceAll => self.replace_all(),
            Msg::ConfirmDiscard => match self.pending_discard {
                PendingDiscard::CloseTab(i) => self.close_tab_force(i),
                PendingDiscard::OpenPath => self.open_file_force(),
                PendingDiscard::None => {}
            },
            Msg::CancelDiscard => {
                self.pending_discard = PendingDiscard::None;
                self.set_status(String::from("Cancelled"), Tone::Muted);
            }
        }
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "editor") } {
        return 1;
    }
    run_app("editor", EditorApp::new(), 0)
}
