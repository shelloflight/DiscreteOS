//! D-OS File Manager (`files.dapp`).
//!
//! Operates strictly inside the identity's granted namespace (`/home`, optional `/data` for
//! Operators, read-only `/system` and `/sys`). Shows a clear status message if `files:read` or
//! `files:write` has been revoked.
//!
//! Features:
//! - Places sidebar with volume capacity bars (`FsNode::volinfo`) and `rw`/`ro` badges
//! - Clickable path breadcrumbs, Back/Forward navigation history, live search filter (`Ctrl+F`)
//! - Column sort controls (`Name`, `Size`, `Type`) with ascending/descending toggle
//! - Inline image preview (PNG/JPEG/BMP/GIF via `dosweb::img`) and binary hex summary in Inspector
//! - Double-click (or button) to open text/code files in Text Editor (`appmgr::launch_with_arg`)
//! - Inline Rename (`F2`), two-step Delete confirmation, and `on_submit` file/folder creation

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use dosui::{
    FontText, Length, Node, Tone, Ui, badge, button, caption, column, divider, image, input, item,
    label, mono, panel, progress, row, scroll, spacer, text,
};
use libd::appmgr;
use libd::fs::{self as fp, Namespace, Node as FsNode};
use libd::proto::key as pkey;
use libd::sys::{self, Handle};
use libd::{Startup, println};

use crate::common::{App, run_app};

const KEY_FILTER_INPUT: u64 = 0xF11E_0001;
const KEY_RENAME_INPUT: u64 = 0xF11E_0002;
const MAX_ENTRIES: usize = 1024;
const EAGER_SIZE_LIMIT: usize = 96;
const MAX_IMAGE_BYTES: usize = 2 * 1024 * 1024;

struct Place {
    path: String,
    h: Handle,
    writable: bool,
    total: u64,
    free: u64,
}

#[derive(Clone)]
struct Entry {
    name: String,
    is_dir: bool,
    /// `None` if size was deferred for a large directory (> `EAGER_SIZE_LIMIT` entries).
    size: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ForeignKind {
    None,
    WindowsPe,
    LinuxElf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SortBy {
    Name,
    Size,
    Type,
}

enum PreviewData {
    Empty,
    Text(String),
    Image { width: u32, height: u32, orig_w: u32, orig_h: u32, pixels: Arc<Vec<u32>> },
    Binary { label: &'static str, hex: String },
}

#[derive(Clone)]
enum Msg {
    SelectPlace(usize),
    NavigateBreadcrumb(usize),
    Back,
    Forward,
    Up,
    Refresh,
    Sort(SortBy),
    FilterChanged(String),
    ClearFilter,
    SelectEntry(usize),
    OpenEntry(usize),
    OpenSelected,
    OpenInEditor,
    RunForeignSelected,
    KeepForeignSelected,
    BeginRename,
    RenameChanged(String),
    ConfirmRename,
    CancelRename,
    NewNameChanged(String),
    CreateFile,
    CreateFolder,
    DeleteSelected,
    CancelDelete,
}

struct FilesApp {
    appmgr_ep: Handle,
    places: Vec<Place>,
    place_idx: usize,
    rel: String,
    history_back: Vec<(usize, String)>,
    history_fwd: Vec<(usize, String)>,
    entries: Vec<Entry>,
    sort_by: SortBy,
    sort_asc: bool,
    filter: String,
    selected: Option<usize>,
    selected_dir_count: Option<usize>,
    selected_foreign: ForeignKind,
    preview: PreviewData,
    renaming: bool,
    rename_text: String,
    confirm_delete: bool,
    new_name: String,
    status: String,
    status_tone: Tone,
    title_buf: String,
    pending_focus: Option<u64>,
}

fn entry_key(path: &str, name: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in path.as_bytes().iter().chain(b"/").chain(name.as_bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn borrow(h: Handle) -> ManuallyDrop<FsNode> {
    ManuallyDrop::new(FsNode::from(h))
}

fn fmt_size(sz: u64) -> String {
    if sz >= 1u64 << 40 {
        let whole = sz >> 40;
        let tenth = ((sz & ((1u64 << 40) - 1)) * 10) >> 40;
        format!("{}.{} TiB", whole, tenth)
    } else if sz >= 1 << 30 {
        let whole = sz >> 30;
        let tenth = ((sz & ((1 << 30) - 1)) * 10) >> 30;
        format!("{}.{} GiB", whole, tenth)
    } else if sz >= 1 << 20 {
        let whole = sz >> 20;
        let tenth = ((sz & ((1 << 20) - 1)) * 10) >> 20;
        format!("{}.{} MiB", whole, tenth)
    } else if sz >= 1024 {
        let whole = sz >> 10;
        let tenth = ((sz & 1023) * 10) >> 10;
        format!("{}.{} KiB", whole, tenth)
    } else {
        format!("{} B", sz)
    }
}

fn file_ext(name: &str) -> &str {
    name.rsplit_once('.').map_or("", |(_, e)| e)
}

fn is_image_name(name: &str) -> bool {
    let ext = file_ext(name);
    ext.eq_ignore_ascii_case("png")
        || ext.eq_ignore_ascii_case("jpg")
        || ext.eq_ignore_ascii_case("jpeg")
        || ext.eq_ignore_ascii_case("bmp")
        || ext.eq_ignore_ascii_case("gif")
}

fn is_image_magic(b: &[u8]) -> bool {
    (b.len() >= 8 && &b[..8] == b"\x89PNG\r\n\x1A\n")
        || (b.len() >= 2 && &b[..2] == b"BM")
        || (b.len() >= 6 && (&b[..6] == b"GIF87a" || &b[..6] == b"GIF89a"))
        || (b.len() >= 4 && b[0] == 0xFF && b[1] == 0xD8)
}

fn detect_binary_label(b: &[u8]) -> &'static str {
    if b.len() >= 4 && &b[..4] == b"DAPP" {
        "DiscreteOS App Bundle (.dapp)"
    } else if b.len() >= 4 && &b[..4] == b"DRES" {
        "DiscreteOS Resource Pack"
    } else if b.len() >= 4 && &b[..4] == b"DX64" {
        "DiscreteOS Native Executable"
    } else if b.len() >= 4 && &b[..4] == b"\x00\x01\x00\x00" {
        "TrueType Font"
    } else if b.len() >= 4 && &b[..4] == b"OTTO" {
        "OpenType Font"
    } else if b.len() >= 4 && &b[..4] == b"PK\x03\x04" {
        "ZIP Archive"
    } else if b.len() >= 2 && &b[..2] == b"\x1F\x8B" {
        "Gzip Compressed Data"
    } else if b.len() >= 4 && &b[..4] == b"%PDF" {
        "PDF Document"
    } else {
        "Binary File"
    }
}

fn format_hex_preview(b: &[u8]) -> String {
    let mut out = String::new();
    for (row_idx, chunk) in b.iter().take(64).collect::<Vec<_>>().chunks(8).enumerate() {
        if row_idx > 0 {
            out.push('\n');
        }
        out.push_str(&format!("{:04X}: ", row_idx * 8));
        for &byte in chunk {
            out.push_str(&format!("{:02X} ", byte));
        }
    }
    out
}

fn place_icon(path: &str) -> &'static str {
    match path {
        "/home" => "\u{F015}",
        "/data" => "\u{F0A0}",
        "/system" => "\u{F013}",
        "/sys" => "\u{F1C0}",
        _ => "\u{F07B}",
    }
}

fn entry_icon(e: &Entry) -> &'static str {
    if e.is_dir {
        return "\u{F07B}";
    }
    let ext = file_ext(&e.name);
    if is_image_name(&e.name) {
        "\u{F1C5}"
    } else if ext.eq_ignore_ascii_case("rs")
        || ext.eq_ignore_ascii_case("c")
        || ext.eq_ignore_ascii_case("h")
        || ext.eq_ignore_ascii_case("toml")
        || ext.eq_ignore_ascii_case("json")
        || ext.eq_ignore_ascii_case("html")
        || ext.eq_ignore_ascii_case("css")
        || ext.eq_ignore_ascii_case("js")
    {
        "\u{F1C9}"
    } else if ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("log") {
        "\u{F15C}"
    } else if ext.eq_ignore_ascii_case("dapp") || ext.eq_ignore_ascii_case("dx") || ext.eq_ignore_ascii_case("exe") {
        "\u{F1B2}"
    } else {
        "\u{F15B}"
    }
}

impl FilesApp {
    fn new() -> Self {
        let mut places: Vec<Place> = Namespace::get()
            .entries()
            .map(|(p, h)| {
                let node = borrow(h);
                let writable = node.stat().is_ok_and(|st| st.rights & fp::R_WRITE != 0);
                let (total, free) = node.volinfo().map_or((0, 0), |v| {
                    let blk = v.block.max(1);
                    (v.total.saturating_mul(blk), v.free.saturating_mul(blk))
                });
                Place { path: String::from_utf8_lossy(p).into_owned(), h, writable, total, free }
            })
            .collect();
        places.sort_by(|a, b| {
            let rank = |p: &str| match p {
                "/home" => 0,
                "/data" => 1,
                "/system" => 2,
                "/sys" => 3,
                _ => 4,
            };
            rank(&a.path).cmp(&rank(&b.path)).then_with(|| a.path.cmp(&b.path))
        });
        let names: Vec<&str> = places.iter().map(|p| p.path.as_str()).collect();
        println!("files: namespace places: {}", if names.is_empty() { "none".to_string() } else { names.join(", ") });
        let mut app = Self {
            appmgr_ep: appmgr::admin_endpoint(),
            places,
            place_idx: 0,
            rel: String::new(),
            history_back: Vec::new(),
            history_fwd: Vec::new(),
            entries: Vec::new(),
            sort_by: SortBy::Name,
            sort_asc: true,
            filter: String::new(),
            selected: None,
            selected_dir_count: None,
            selected_foreign: ForeignKind::None,
            preview: PreviewData::Empty,
            renaming: false,
            rename_text: String::new(),
            confirm_delete: false,
            new_name: String::new(),
            status: String::new(),
            status_tone: Tone::Muted,
            title_buf: String::from("Files"),
            pending_focus: None,
        };
        if let Ok(arg) = core::str::from_utf8(libd::args()) {
            let target = arg.trim().trim_end_matches('/');
            if !target.is_empty() {
                let mut best: Option<(usize, usize, &str)> = None;
                for (i, p) in app.places.iter().enumerate() {
                    let root = p.path.trim_end_matches('/');
                    if target == root {
                        if best.is_none_or(|(_, bl, _)| root.len() > bl) {
                            best = Some((i, root.len(), ""));
                        }
                    } else if let Some(rest) = target.strip_prefix(root)
                        && let Some(sub) = rest.strip_prefix('/')
                        && best.is_none_or(|(_, bl, _)| root.len() > bl)
                    {
                        best = Some((i, root.len(), sub));
                    }
                }
                if let Some((idx, _, sub)) = best {
                    app.place_idx = idx;
                    app.rel = String::from(sub);
                }
            }
        }
        app.reload();
        app
    }

    fn current_place(&self) -> Option<&Place> {
        self.places.get(self.place_idx)
    }

    fn current_path(&self) -> String {
        let Some(p) = self.current_place() else {
            return String::from("(none)");
        };
        if self.rel.is_empty() {
            p.path.clone()
        } else {
            format!("{}/{}", p.path, self.rel)
        }
    }

    fn update_title(&mut self) {
        let cur = self.current_path();
        self.title_buf = if cur == "(none)" {
            String::from("Files")
        } else {
            format!("Files — {}", cur)
        };
    }

    fn push_history(&mut self) {
        self.history_back.push((self.place_idx, self.rel.clone()));
        if self.history_back.len() > 48 {
            self.history_back.remove(0);
        }
        self.history_fwd.clear();
    }

    fn navigate_to(&mut self, place_idx: usize, rel: String, record_history: bool) {
        if place_idx == self.place_idx && rel == self.rel {
            return;
        }
        if record_history {
            self.push_history();
        }
        self.place_idx = place_idx;
        self.rel = rel;
        self.filter.clear();
        self.reload();
    }

    fn open_current_dir(&self, rights: u64) -> Result<FsNode, i64> {
        let Some(p) = self.current_place() else {
            return Err(libd::sys::ERR_ACCESS_DENIED);
        };
        let root = borrow(p.h);
        if self.rel.is_empty() {
            root.clone_with(rights)
        } else {
            root.open(self.rel.as_bytes(), fp::O_DIRECTORY, rights).map(|(n, _, _)| n)
        }
    }

    fn refresh_volinfo(&mut self) {
        if let Some(p) = self.places.get_mut(self.place_idx)
            && let Ok(v) = borrow(p.h).volinfo()
        {
            let blk = v.block.max(1);
            p.total = v.total.saturating_mul(blk);
            p.free = v.free.saturating_mul(blk);
        }
    }

    fn sort_entries(&mut self) {
        let by = self.sort_by;
        let asc = self.sort_asc;
        self.entries.sort_by(|a, b| {
            // Folders always stay grouped ahead of files.
            let folder_ord = b.is_dir.cmp(&a.is_dir);
            if folder_ord != core::cmp::Ordering::Equal {
                return folder_ord;
            }
            let ord = match by {
                SortBy::Name => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()).then_with(|| a.name.cmp(&b.name)),
                SortBy::Size => a.size.unwrap_or(0).cmp(&b.size.unwrap_or(0)).then_with(|| a.name.cmp(&b.name)),
                SortBy::Type => file_ext(&a.name)
                    .to_ascii_lowercase()
                    .cmp(&file_ext(&b.name).to_ascii_lowercase())
                    .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase())),
            };
            if asc { ord } else { ord.reverse() }
        });
    }

    fn reload(&mut self) {
        self.entries.clear();
        self.selected = None;
        self.selected_dir_count = None;
        self.selected_foreign = ForeignKind::None;
        self.preview = PreviewData::Empty;
        self.renaming = false;
        self.confirm_delete = false;
        self.update_title();
        if self.current_place().is_none() {
            self.status = String::from("No filesystem places granted (files:read is revoked).");
            self.status_tone = Tone::Danger;
            return;
        }
        self.refresh_volinfo();
        let dir = match self.open_current_dir(fp::R_READ) {
            Ok(d) => d,
            Err(e) => {
                self.status = format!("Cannot open directory: {}", fp::message(e));
                self.status_tone = Tone::Danger;
                return;
            }
        };
        let mut raw: Vec<(String, bool)> = Vec::new();
        if let Err(e) = dir.list(|n, k| {
            if raw.len() < MAX_ENTRIES {
                raw.push((String::from_utf8_lossy(n).into_owned(), k == fp::KIND_DIR));
            }
        }) {
            self.status = format!("Cannot list directory: {}", fp::message(e));
            self.status_tone = Tone::Danger;
            return;
        }
        let eager_sizes = raw.len() <= EAGER_SIZE_LIMIT;
        for (name, is_dir) in raw {
            let size = if is_dir {
                Some(0)
            } else if eager_sizes {
                dir.open(name.as_bytes(), 0, fp::R_READ).ok().map(|(_, _, sz)| sz)
            } else {
                None
            };
            self.entries.push(Entry { name, is_dir, size });
        }
        self.sort_entries();
        self.status = format!("{} item(s) in {}", self.entries.len(), self.current_path());
        self.status_tone = Tone::Muted;
    }

    fn set_status(&mut self, msg: String, tone: Tone) {
        self.status = msg;
        self.status_tone = tone;
    }

    fn enter_entry(&mut self, idx: usize) {
        let Some(ent) = self.entries.get(idx).cloned() else { return };
        if ent.is_dir {
            let next_rel = if self.rel.is_empty() {
                ent.name
            } else {
                format!("{}/{}", self.rel, ent.name)
            };
            self.navigate_to(self.place_idx, next_rel, true);
        } else {
            self.selected = Some(idx);
            self.confirm_delete = false;
            self.renaming = false;
            self.load_preview();
            if self.selected_foreign != ForeignKind::None {
                self.run_selected_foreign();
            } else if matches!(self.preview, PreviewData::Text(_) | PreviewData::Empty) {
                self.open_selected_in_editor();
            }
        }
    }

    fn selected_full_path(&self) -> Option<(String, String)> {
        let idx = self.selected?;
        let ent = self.entries.get(idx)?;
        if ent.is_dir {
            return None;
        }
        let cur = self.current_path();
        if cur == "(none)" {
            return None;
        }
        Some((format!("{}/{}", cur.trim_end_matches('/'), ent.name), ent.name.clone()))
    }

    fn open_selected_in_editor(&mut self) {
        let Some((full_path, name)) = self.selected_full_path() else { return };
        if self.appmgr_ep == 0 {
            self.set_status(String::from("Grant apps:admin in Settings to launch Text Editor from Files"), Tone::Muted);
            return;
        }
        match appmgr::launch_with_arg(self.appmgr_ep, "editor", &full_path) {
            Ok(_) => self.set_status(format!("Opened '{}' in Text Editor", name), Tone::Ok),
            Err(e) => self.set_status(format!("Could not open '{}' in Editor: {}", name, sys::status(e)), Tone::Danger),
        }
    }

    fn run_selected_foreign(&mut self) {
        let Some((full_path, name)) = self.selected_full_path() else { return };
        if self.appmgr_ep == 0 {
            self.set_status(String::from("Grant apps:admin in Settings or use Terminal `run`"), Tone::Muted);
            return;
        }
        let prefix = self.current_path();
        match appmgr::run_foreign(self.appmgr_ep, &full_path, &prefix) {
            Ok(()) => self.set_status(format!("Launched '{}' via D-CMPL", name), Tone::Ok),
            Err(e) => self.set_status(format!("Run '{}' failed: {}", name, sys::status(e)), Tone::Danger),
        }
    }

    fn keep_selected_foreign(&mut self) {
        let Some((full_path, fname)) = self.selected_full_path() else { return };
        if self.appmgr_ep == 0 {
            self.set_status(String::from("Grant apps:admin in Settings or use Terminal `apps keep`"), Tone::Muted);
            return;
        }
        let stem: String = fname
            .split('.')
            .next()
            .unwrap_or("app")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .map(|c| c.to_ascii_lowercase())
            .take(20)
            .collect();
        let name = if stem.is_empty() { String::from("keptapp") } else { stem };
        let prefix = format!("/home/apps/{}", name);
        match appmgr::keep_foreign(self.appmgr_ep, &name, &fname, &full_path, &prefix) {
            Ok(()) => self.set_status(format!("Kept '{}' in Launcher (prefix {})", name, prefix), Tone::Ok),
            Err(e) => self.set_status(format!("Keep '{}' failed: {}", fname, sys::status(e)), Tone::Danger),
        }
    }

    fn load_preview(&mut self) {
        self.preview = PreviewData::Empty;
        self.selected_dir_count = None;
        self.selected_foreign = ForeignKind::None;
        let Some(idx) = self.selected else { return };
        let Some(ent) = self.entries.get(idx).cloned() else { return };
        let Ok(dir) = self.open_current_dir(fp::R_READ) else { return };
        if ent.is_dir {
            if let Ok((sub, _, _)) = dir.open(ent.name.as_bytes(), fp::O_DIRECTORY, fp::R_READ) {
                let mut count = 0usize;
                let _ = sub.list(|_, _| count += 1);
                self.selected_dir_count = Some(count);
            }
            return;
        }
        if let Ok((f, _, sz)) = dir.open(ent.name.as_bytes(), 0, fp::R_READ) {
            if let Some(e) = self.entries.get_mut(idx) {
                e.size = Some(sz);
            }
            if sz == 0 {
                return;
            }
            let read_cap = if is_image_name(&ent.name) && (sz as usize) <= MAX_IMAGE_BYTES {
                sz as usize
            } else {
                (sz as usize).min(8192)
            };
            let mut buf = alloc::vec![0u8; read_cap];
            if let Ok(n) = f.read(0, &mut buf) {
                let slice = &buf[..n];
                if slice.len() >= 2 && &slice[..2] == b"MZ" {
                    self.selected_foreign = ForeignKind::WindowsPe;
                    return;
                }
                if slice.len() >= 4 && &slice[..4] == b"\x7FELF" {
                    self.selected_foreign = ForeignKind::LinuxElf;
                    return;
                }
                if is_image_magic(slice) {
                    // If magic matches an image but we only read 8 KiB (missing extension), read full image if bounded.
                    let img_bytes = if n < sz as usize && (sz as usize) <= MAX_IMAGE_BYTES {
                        let mut full = alloc::vec![0u8; sz as usize];
                        if let Ok(m) = f.read(0, &mut full) {
                            full.truncate(m);
                            full
                        } else {
                            slice.to_vec()
                        }
                    } else {
                        slice.to_vec()
                    };
                    if let Some(dec) = dosweb::img::decode_image(&img_bytes, 224, 160) {
                        self.preview = PreviewData::Image {
                            orig_w: dec.width,
                            orig_h: dec.height,
                            width: dec.width,
                            height: dec.height,
                            pixels: Arc::new(dec.pixels),
                        };
                        return;
                    }
                }
                // Detect binary content (NUL bytes or invalid UTF-8 with heavy control bytes).
                let has_nul = slice.contains(&0);
                let bad_ctrl = slice
                    .iter()
                    .filter(|&&b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t')
                    .count();
                if has_nul || (bad_ctrl * 10 > slice.len().max(1)) || core::str::from_utf8(slice).is_err() {
                    self.preview = PreviewData::Binary {
                        label: detect_binary_label(slice),
                        hex: format_hex_preview(slice),
                    };
                } else if let Ok(s) = core::str::from_utf8(slice) {
                    let mut text = String::from(s);
                    if (sz as usize) > n {
                        text.push_str("\n… (truncated preview)");
                    }
                    self.preview = PreviewData::Text(text);
                }
            }
        }
    }

    fn begin_rename(&mut self) {
        if !self.current_place().is_some_and(|p| p.writable) {
            return;
        }
        if let Some(idx) = self.selected
            && let Some(e) = self.entries.get(idx)
        {
            self.renaming = true;
            self.rename_text = e.name.clone();
            self.confirm_delete = false;
            self.pending_focus = Some(KEY_RENAME_INPUT);
        }
    }

    fn apply_rename(&mut self) {
        let Some(idx) = self.selected else { return };
        let Some(ent) = self.entries.get(idx).cloned() else { return };
        let new_n = self.rename_text.trim().to_string();
        if new_n == ent.name {
            self.renaming = false;
            return;
        }
        if !fp::valid_name(new_n.as_bytes()) {
            self.set_status(String::from("Invalid target name."), Tone::Danger);
            return;
        }
        match self.open_current_dir(fp::R_READ | fp::R_WRITE) {
            Ok(dir) => match dir.rename(ent.name.as_bytes(), new_n.as_bytes(), false) {
                Ok(()) => {
                    let _ = dir.sync();
                    self.renaming = false;
                    self.reload();
                    if let Some(pos) = self.entries.iter().position(|e| e.name == new_n) {
                        self.selected = Some(pos);
                        self.load_preview();
                    }
                    self.set_status(format!("Renamed '{}' → '{}'", ent.name, new_n), Tone::Ok);
                }
                Err(e) => self.set_status(format!("Rename failed: {}", fp::message(e)), Tone::Danger),
            },
            Err(e) => self.set_status(format!("Write denied: {}", fp::message(e)), Tone::Danger),
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let q = self.filter.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, e)| q.is_empty() || e.name.to_ascii_lowercase().contains(&q))
            .map(|(i, _)| i)
            .collect()
    }
}

impl App for FilesApp {
    type Msg = Msg;

    fn title(&self) -> &str {
        &self.title_buf
    }

    fn size(&self) -> (u32, u32) {
        (960, 620)
    }

    fn on_key(&mut self, key: u32) -> bool {
        let ctrl = key & pkey::CTRL != 0;
        let alt = key & pkey::ALT != 0;
        let base = key & pkey::MASK;
        if ctrl && (base == 0x06 || base == u32::from(b'f') || base == u32::from(b'F')) {
            self.pending_focus = Some(KEY_FILTER_INPUT);
            return true;
        }
        if base == pkey::F5 {
            self.reload();
            return true;
        }
        if base == pkey::F2 && self.selected.is_some() {
            self.begin_rename();
            return true;
        }
        if alt && base == pkey::LEFT {
            self.update(Msg::Back);
            return true;
        }
        if alt && base == pkey::RIGHT {
            self.update(Msg::Forward);
            return true;
        }
        if alt && base == pkey::UP {
            self.update(Msg::Up);
            return true;
        }
        if base == 0x1B && (self.renaming || self.confirm_delete || !self.filter.is_empty()) {
            self.renaming = false;
            self.confirm_delete = false;
            if !self.filter.is_empty() {
                self.filter.clear();
            }
            return true;
        }
        false
    }

    fn sync_ui(&mut self, ui: &mut Ui<Msg>, text: &FontText<'_>) -> bool {
        if let Some(k) = self.pending_focus.take() {
            ui.set_focus_key(k, text);
        }
        false
    }

    fn view(&self) -> Node<Msg> {
        let cur_path = self.current_path();
        let can_write = self.current_place().is_some_and(|p| p.writable);

        // ---- Left Sidebar: Places + Volume Space ----
        let mut place_list: Vec<Node<Msg>> = Vec::new();
        if self.places.is_empty() {
            place_list.push(caption("No places granted").tone(Tone::Danger));
        } else {
            for (i, p) in self.places.iter().enumerate() {
                let tag = if p.writable { "rw" } else { "ro" };
                place_list.push(
                    item(format!("{}  {}", place_icon(&p.path), p.path), i == self.place_idx)
                        .detail(tag)
                        .on_select(Msg::SelectPlace(i)),
                );
            }
        }
        let mut place_nodes: Vec<Node<Msg>> = alloc::vec![
            label("Places"),
            scroll(column(place_list).gap(2)).fill(),
        ];
        if let Some(p) = self.current_place() {
            place_nodes.push(divider());
            place_nodes.push(
                row([
                    caption(&p.path),
                    spacer(),
                    badge(if p.writable { "RW" } else { "RO" }, if p.writable { Tone::Ok } else { Tone::Muted }),
                ])
                .gap(4),
            );
            if p.total > 0 {
                let used = p.total.saturating_sub(p.free);
                let permille = ((u128::from(used) * 1000) / u128::from(p.total)).min(1000) as u16;
                place_nodes.push(progress(permille).width(Length::Fill));
                place_nodes.push(caption(format!("{} free of {}", fmt_size(p.free), fmt_size(p.total))));
            }
        }
        let sidebar = panel(place_nodes).width(Length::Px(188)).height(Length::Fill);

        // ---- Top Navigation + Breadcrumbs + Filter ----
        let back_btn = if self.history_back.is_empty() {
            button("←").ghost()
        } else {
            button("←").ghost().on_press(Msg::Back)
        };
        let fwd_btn = if self.history_fwd.is_empty() {
            button("→").ghost()
        } else {
            button("→").ghost().on_press(Msg::Forward)
        };
        let up_btn = if self.rel.is_empty() {
            button("↑").ghost()
        } else {
            button("↑").ghost().on_press(Msg::Up)
        };

        let mut crumbs: Vec<Node<Msg>> = alloc::vec![
            back_btn,
            fwd_btn,
            up_btn,
            button("↻").ghost().on_press(Msg::Refresh),
        ];
        if let Some(p) = self.current_place() {
            crumbs.push(button(&p.path).ghost().active(self.rel.is_empty()).on_press(Msg::NavigateBreadcrumb(0)));
            if !self.rel.is_empty() {
                let segs: Vec<&str> = self.rel.split('/').filter(|s| !s.is_empty()).collect();
                let last = segs.len();
                for (i, seg) in segs.iter().enumerate() {
                    crumbs.push(caption("/"));
                    crumbs.push(
                        button(*seg)
                            .ghost()
                            .active(i + 1 == last)
                            .on_press(Msg::NavigateBreadcrumb(i + 1)),
                    );
                }
            }
        }
        crumbs.push(spacer());
        let mut filter_row: Vec<Node<Msg>> = alloc::vec![
            input(&self.filter)
                .placeholder("Filter (Ctrl+F)")
                .width(Length::Px(150))
                .key(KEY_FILTER_INPUT)
                .on_change(Msg::FilterChanged),
        ];
        if !self.filter.is_empty() {
            filter_row.push(button("×").ghost().on_press(Msg::ClearFilter));
        }
        crumbs.extend(filter_row);
        let nav_bar = row(crumbs).gap(4);

        // ---- Sort Controls ----
        let arrow = if self.sort_asc { " ↑" } else { " ↓" };
        let sort_label = |base: &str, kind: SortBy| {
            if self.sort_by == kind {
                format!("{}{}", base, arrow)
            } else {
                String::from(base)
            }
        };
        let visible_idxs = self.filtered_indices();
        let sort_bar = row([
            caption("Sort:"),
            button(sort_label("Name", SortBy::Name)).ghost().active(self.sort_by == SortBy::Name).on_press(Msg::Sort(SortBy::Name)),
            button(sort_label("Size", SortBy::Size)).ghost().active(self.sort_by == SortBy::Size).on_press(Msg::Sort(SortBy::Size)),
            button(sort_label("Type", SortBy::Type)).ghost().active(self.sort_by == SortBy::Type).on_press(Msg::Sort(SortBy::Type)),
            spacer(),
            caption(if self.filter.trim().is_empty() {
                format!("{} item(s)", self.entries.len())
            } else {
                format!("{} of {} shown", visible_idxs.len(), self.entries.len())
            }),
        ])
        .gap(4);

        // ---- Directory Listing ----
        let mut list_nodes: Vec<Node<Msg>> = Vec::new();
        if self.entries.is_empty() {
            list_nodes.push(caption("Folder is empty").padding(10));
        } else if visible_idxs.is_empty() {
            list_nodes.push(caption("No files match the filter.").padding(10));
        } else {
            for i in visible_idxs {
                let e = &self.entries[i];
                let det = if e.is_dir {
                    String::from("Folder")
                } else {
                    e.size.map_or_else(|| String::from("File"), fmt_size)
                };
                let lbl = if e.is_dir {
                    format!("{}  {}/", entry_icon(e), e.name)
                } else {
                    format!("{}  {}", entry_icon(e), e.name)
                };
                list_nodes.push(
                    item(lbl, self.selected == Some(i))
                        .detail(det)
                        .key(entry_key(&cur_path, &e.name))
                        .on_select(Msg::SelectEntry(i))
                        .on_activate(Msg::OpenEntry(i)),
                );
            }
        }
        let file_list = scroll(column(list_nodes).gap(2)).fill();

        // ---- Right Inspector ----
        let mut detail_nodes: Vec<Node<Msg>> = Vec::new();
        if let Some(idx) = self.selected
            && let Some(e) = self.entries.get(idx)
        {
            detail_nodes.push(text(&e.name).wrap());
            if e.is_dir {
                let summary = match self.selected_dir_count {
                    Some(0) => String::from("Empty folder"),
                    Some(1) => String::from("Folder • 1 item"),
                    Some(n) => format!("Folder • {} items", n),
                    None => String::from("Folder"),
                };
                detail_nodes.push(caption(summary));
                detail_nodes.push(button("Open Folder").primary().on_press(Msg::OpenSelected));
            } else {
                let sz_lbl = e.size.map_or_else(|| String::from("Unknown size"), fmt_size);
                detail_nodes.push(caption(sz_lbl));
                match self.selected_foreign {
                    ForeignKind::WindowsPe => {
                        detail_nodes.push(badge("Windows PE32+ • D-CMPL", Tone::Accent));
                        detail_nodes.push(button("Run App").primary().on_press(Msg::RunForeignSelected));
                        detail_nodes.push(button("Keep in Launcher").on_press(Msg::KeepForeignSelected));
                    }
                    ForeignKind::LinuxElf => {
                        detail_nodes.push(badge("Linux ELF64 • D-CMPL", Tone::Accent));
                        detail_nodes.push(button("Run App").primary().on_press(Msg::RunForeignSelected));
                        detail_nodes.push(button("Keep in Launcher").on_press(Msg::KeepForeignSelected));
                    }
                    ForeignKind::None => match &self.preview {
                        PreviewData::Image { width, height, orig_w, orig_h, pixels } => {
                            detail_nodes.push(badge(format!("Image {}×{}", orig_w, orig_h), Tone::Ok));
                            detail_nodes.push(divider());
                            detail_nodes.push(image(*width, *height, Arc::clone(pixels)));
                        }
                        PreviewData::Binary { label: kind_lbl, hex } => {
                            detail_nodes.push(badge(*kind_lbl, Tone::Muted));
                            detail_nodes.push(divider());
                            detail_nodes.push(mono(hex).wrap());
                        }
                        PreviewData::Text(txt) => {
                            detail_nodes.push(button("Open in Editor").primary().on_press(Msg::OpenInEditor));
                            detail_nodes.push(divider());
                            detail_nodes.push(mono(txt).wrap());
                        }
                        PreviewData::Empty => {
                            detail_nodes.push(caption("Empty file"));
                            detail_nodes.push(button("Open in Editor").on_press(Msg::OpenInEditor));
                        }
                    },
                }
            }
            if can_write {
                detail_nodes.push(divider());
                if self.renaming {
                    detail_nodes.push(label("Rename"));
                    detail_nodes.push(
                        input(&self.rename_text)
                            .width(Length::Fill)
                            .key(KEY_RENAME_INPUT)
                            .on_change(Msg::RenameChanged)
                            .on_submit(Msg::ConfirmRename),
                    );
                    detail_nodes.push(
                        row([
                            button("Apply").primary().on_press(Msg::ConfirmRename),
                            button("Cancel").ghost().on_press(Msg::CancelRename),
                        ])
                        .gap(6),
                    );
                } else if self.confirm_delete {
                    detail_nodes.push(caption(format!("Delete '{}' permanently?", e.name)).tone(Tone::Danger).wrap());
                    detail_nodes.push(
                        row([
                            button("Confirm Delete").danger().on_press(Msg::DeleteSelected),
                            button("Cancel").ghost().on_press(Msg::CancelDelete),
                        ])
                        .gap(6),
                    );
                } else {
                    detail_nodes.push(
                        row([
                            button("Rename").on_press(Msg::BeginRename),
                            button("Delete").danger().on_press(Msg::DeleteSelected),
                        ])
                        .gap(6),
                    );
                }
            }
        } else {
            detail_nodes.push(mono(&cur_path).wrap());
            detail_nodes.push(caption(format!("{} item(s)", self.entries.len())));
            detail_nodes.push(caption("Double-click folders to open or text files to edit. F2 renames, Ctrl+F filters.").wrap());
        }
        if can_write {
            detail_nodes.push(divider());
            detail_nodes.push(label("Create"));
            detail_nodes.push(
                input(&self.new_name)
                    .placeholder("name.txt or folder")
                    .width(Length::Fill)
                    .on_change(Msg::NewNameChanged)
                    .on_submit(Msg::CreateFile),
            );
            detail_nodes.push(
                row([
                    button("New File").on_press(Msg::CreateFile),
                    button("New Folder").on_press(Msg::CreateFolder),
                ])
                .gap(6),
            );
        } else {
            detail_nodes.push(divider());
            detail_nodes.push(badge("Read-only volume", Tone::Muted));
        }
        let inspector = panel([
            label("Inspector"),
            divider(),
            scroll(column(detail_nodes).gap(8)).fill(),
        ])
        .width(Length::Px(250))
        .height(Length::Fill);

        let center = column([nav_bar, sort_bar, divider(), file_list]).gap(6).fill();
        let body = row([sidebar, center, inspector]).gap(10).fill();

        column([
            body,
            divider(),
            row([
                caption(&self.status).tone(self.status_tone),
                spacer(),
                caption("Alt+←/→ History • Alt+↑ Up • F2 Rename • F5 Refresh"),
            ])
            .gap(8),
        ])
        .padding(10)
        .gap(8)
        .fill()
    }

    fn update(&mut self, msg: Msg) {
        match msg {
            Msg::SelectPlace(i) => {
                if i < self.places.len() {
                    self.navigate_to(i, String::new(), true);
                }
            }
            Msg::NavigateBreadcrumb(depth) => {
                if depth == 0 {
                    self.navigate_to(self.place_idx, String::new(), true);
                } else {
                    let next: String = self
                        .rel
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .take(depth)
                        .collect::<Vec<_>>()
                        .join("/");
                    self.navigate_to(self.place_idx, next, true);
                }
            }
            Msg::Back => {
                if let Some((pi, r)) = self.history_back.pop() {
                    self.history_fwd.push((self.place_idx, self.rel.clone()));
                    self.navigate_to(pi, r, false);
                }
            }
            Msg::Forward => {
                if let Some((pi, r)) = self.history_fwd.pop() {
                    self.history_back.push((self.place_idx, self.rel.clone()));
                    self.navigate_to(pi, r, false);
                }
            }
            Msg::Up => {
                if !self.rel.is_empty() {
                    let parent = self.rel.rsplit_once('/').map_or_else(String::new, |(p, _)| String::from(p));
                    self.navigate_to(self.place_idx, parent, true);
                }
            }
            Msg::Refresh => self.reload(),
            Msg::Sort(kind) => {
                if self.sort_by == kind {
                    self.sort_asc = !self.sort_asc;
                } else {
                    self.sort_by = kind;
                    self.sort_asc = true;
                }
                let sel_name = self.selected.and_then(|i| self.entries.get(i)).map(|e| e.name.clone());
                self.sort_entries();
                self.selected = sel_name.and_then(|n| self.entries.iter().position(|e| e.name == n));
            }
            Msg::FilterChanged(s) => {
                self.filter = s;
                self.confirm_delete = false;
            }
            Msg::ClearFilter => self.filter.clear(),
            Msg::SelectEntry(i) => {
                self.selected = Some(i);
                self.renaming = false;
                self.confirm_delete = false;
                self.load_preview();
            }
            Msg::OpenEntry(i) => self.enter_entry(i),
            Msg::OpenSelected => {
                if let Some(idx) = self.selected {
                    self.enter_entry(idx);
                }
            }
            Msg::OpenInEditor => self.open_selected_in_editor(),
            Msg::RunForeignSelected => self.run_selected_foreign(),
            Msg::KeepForeignSelected => self.keep_selected_foreign(),
            Msg::BeginRename => self.begin_rename(),
            Msg::RenameChanged(s) => self.rename_text = s,
            Msg::ConfirmRename => self.apply_rename(),
            Msg::CancelRename => self.renaming = false,
            Msg::NewNameChanged(s) => self.new_name = s,
            Msg::CreateFile => {
                let n = self.new_name.trim().to_string();
                if !fp::valid_name(n.as_bytes()) {
                    self.set_status(String::from("Invalid file name."), Tone::Danger);
                    return;
                }
                match self.open_current_dir(fp::R_READ | fp::R_WRITE) {
                    Ok(dir) => match dir.open(n.as_bytes(), fp::O_CREATE, fp::R_READ | fp::R_WRITE) {
                        Ok(_) => {
                            let _ = dir.sync();
                            self.new_name.clear();
                            self.reload();
                            if let Some(pos) = self.entries.iter().position(|e| e.name == n) {
                                self.selected = Some(pos);
                                self.load_preview();
                            }
                            self.set_status(format!("Created file '{}'", n), Tone::Ok);
                        }
                        Err(e) => self.set_status(format!("Create failed: {}", fp::message(e)), Tone::Danger),
                    },
                    Err(e) => self.set_status(format!("Write denied: {}", fp::message(e)), Tone::Danger),
                }
            }
            Msg::CreateFolder => {
                let n = self.new_name.trim().to_string();
                if !fp::valid_name(n.as_bytes()) {
                    self.set_status(String::from("Invalid folder name."), Tone::Danger);
                    return;
                }
                match self.open_current_dir(fp::R_READ | fp::R_WRITE) {
                    Ok(dir) => match dir.open(n.as_bytes(), fp::O_DIRECTORY | fp::O_CREATE, fp::R_READ | fp::R_WRITE) {
                        Ok(_) => {
                            let _ = dir.sync();
                            self.new_name.clear();
                            self.reload();
                            self.set_status(format!("Created folder '{}'", n), Tone::Ok);
                        }
                        Err(e) => self.set_status(format!("Create folder failed: {}", fp::message(e)), Tone::Danger),
                    },
                    Err(e) => self.set_status(format!("Write denied: {}", fp::message(e)), Tone::Danger),
                }
            }
            Msg::DeleteSelected => {
                let Some(idx) = self.selected else { return };
                let Some(ent) = self.entries.get(idx).cloned() else { return };
                if !self.confirm_delete {
                    self.confirm_delete = true;
                    self.renaming = false;
                    return;
                }
                self.confirm_delete = false;
                match self.open_current_dir(fp::R_READ | fp::R_WRITE) {
                    Ok(dir) => match dir.unlink(ent.name.as_bytes()) {
                        Ok(()) => {
                            let _ = dir.sync();
                            self.reload();
                            self.set_status(format!("Deleted '{}'", ent.name), Tone::Ok);
                        }
                        Err(e) => self.set_status(format!("Delete failed: {}", fp::message(e)), Tone::Danger),
                    },
                    Err(e) => self.set_status(format!("Delete denied: {}", fp::message(e)), Tone::Danger),
                }
            }
            Msg::CancelDelete => self.confirm_delete = false,
        }
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "files") } {
        return 1;
    }
    run_app("files", FilesApp::new(), 0)
}
