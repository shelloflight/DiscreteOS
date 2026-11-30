//! D-OS System Monitor (`sysmon.dapp`).
//!
//! Read-only system observability over explicit capability handles:
//! - Services, memory/quota usage, and full per-service handle inspector via read-only `TAG_MANAGER`
//!   (`manager.services-ro`: only `MGR_LIST` and `MGR_OBJECTS` are permitted).
//! - Installed & running `.dapp` bundles via `appmgr.query`.
//! - Incremental, bounded system log viewer via `log.read` (persistent cursor so long uptimes
//!   never stall or re-read from zero).

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use dosapp::format_perm_mask;
use dosui::{
    FontText, Length, Node, Tone, Ui, badge, button, caption, column, divider, heading, image,
    input, item, label, mono, panel, progress, row, scroll, spacer,
};
use libd::appmgr::{self, AppInfo, MAX_APPS};
use libd::proto::{HEADER, Header, key as pkey};
use libd::rec::{self, Record, Value};
use libd::sys::{self, Handle};
use libd::{Startup, svc, tool};

use crate::common::{App, run_app};

const MAX_LOG_ROWS: usize = 400;
const MAX_HISTORY_SAMPLES: usize = 60;
const KEY_FILTER_SVC: u64 = 0x5750_0001;
const KEY_FILTER_LOG: u64 = 0x5750_0002;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Services,
    Apps,
    Log,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SvcSort {
    Name,
    Memory,
    Handles,
}

#[derive(Clone)]
enum Msg {
    SelectTab(Tab),
    Refresh,
    TogglePause,
    SetIntervalSecs(u32),
    SelectService(String),
    SvcSort(SvcSort),
    SvcFilterChanged(String),
    LogFilter(u8),
    LogSearchChanged(String),
    ClearLogView,
}

struct SvcRow {
    name: String,
    state: String,
    mem: u64,
    quota: u64,
    handles: i64,
    restarts: i64,
}

struct ObjRow {
    ty: String,
    name: String,
    rights: String,
}

struct LogRow {
    level: u8,
    source: String,
    text: String,
}

struct SysMonApp {
    tab: Tab,
    mgr: Handle,
    log_ep: Handle,
    app_q: Handle,
    svcs: Vec<SvcRow>,
    sel_svc_name: Option<String>,
    svc_sort: SvcSort,
    svc_filter: String,
    objs: Vec<ObjRow>,
    apps: Vec<AppInfo>,
    logs: VecDeque<LogRow>,
    log_cursor: u64,
    log_max_level: u8,
    log_search: String,
    mem_history: VecDeque<u64>,
    paused: bool,
    interval_secs: u32,
    tick_acc: u32,
    pending_focus: Option<u64>,
}

fn rec_str(r: &Record, key: &str) -> String {
    match r.get(key) {
        Some(Value::Text(s) | Value::Path(s)) => s.clone(),
        _ => String::new(),
    }
}

fn rec_u64(r: &Record, key: &str) -> u64 {
    match r.get(key) {
        Some(Value::Size(n)) => *n,
        Some(Value::Int(n)) => (*n).max(0) as u64,
        _ => 0,
    }
}

fn rec_i64(r: &Record, key: &str) -> i64 {
    match r.get(key) {
        Some(Value::Int(n)) => *n,
        _ => 0,
    }
}

fn fmt_bytes(b: u64) -> String {
    if b >= 1 << 30 {
        let w = b >> 30;
        let t = ((b & ((1 << 30) - 1)) * 10) >> 30;
        format!("{}.{} GiB", w, t)
    } else if b >= 1 << 20 {
        let w = b >> 20;
        let t = ((b & ((1 << 20) - 1)) * 10) >> 20;
        format!("{}.{} MiB", w, t)
    } else if b >= 1024 {
        let w = b >> 10;
        let t = ((b & 1023) * 10) >> 10;
        format!("{}.{} KiB", w, t)
    } else {
        format!("{} B", b)
    }
}

fn fmt_uptime(secs: u64) -> String {
    let d = secs / 86_400;
    let h = (secs % 86_400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{}d {:02}h {:02}m {:02}s", d, h, m, s)
    } else if h > 0 {
        format!("{}h {:02}m {:02}s", h, m, s)
    } else {
        format!("{}m {:02}s", m, s)
    }
}

/// Render a clean sparkline bitmap (`ARGB8888`) of service memory history.
fn render_mem_sparkline(samples: &VecDeque<u64>, w: u32, h: u32) -> Arc<Vec<u32>> {
    let bg = 0xFF14_1923u32;
    let grid = 0xFF22_2B3Au32;
    let fill = 0xFF1E_3A5Fu32;
    let line = 0xFF60_A5FAu32;
    let dot = 0xFF93_C5FDu32;
    let mut px = vec![bg; (w * h) as usize];
    let stride = w as usize;

    // Horizontal reference gridlines (25%, 50%, 75%)
    for frac in [1, 2, 3] {
        let y = ((h as usize) * frac) / 4;
        if y < h as usize {
            for x in 0..stride {
                px[y * stride + x] = grid;
            }
        }
    }
    if samples.is_empty() {
        return Arc::new(px);
    }
    let peak = samples.iter().copied().max().unwrap_or(1).max(1 << 20);
    let ceil = (peak * 115) / 100;
    let count = samples.len();
    let max_pts = MAX_HISTORY_SAMPLES.max(2);

    let y_of = |val: u64| -> i32 {
        let usable = (h as i32 - 14).max(1);
        let scaled = ((val.min(ceil) * usable as u64) / ceil.max(1)) as i32;
        (h as i32 - 7) - scaled
    };

    let mut prev: Option<(i32, i32)> = None;
    for (idx, &val) in samples.iter().enumerate() {
        let slot = max_pts.saturating_sub(count) + idx;
        let x = ((slot as u64 * (w.saturating_sub(12)) as u64) / (max_pts - 1) as u64) as i32 + 6;
        let y = y_of(val).clamp(4, h as i32 - 4);
        if let Some((px0, py0)) = prev {
            let steps = (x - px0).abs().max((y - py0).abs()).max(1);
            for s in 0..=steps {
                let ix = px0 + (x - px0) * s / steps;
                let iy = py0 + (y - py0) * s / steps;
                if ix >= 0 && ix < w as i32 {
                    for fy in iy.max(0)..(h as i32 - 2) {
                        px[(fy as usize) * stride + (ix as usize)] = fill;
                    }
                    for dy in -1..=1 {
                        let ly = iy + dy;
                        if ly >= 0 && ly < h as i32 {
                            px[(ly as usize) * stride + (ix as usize)] = line;
                        }
                    }
                }
            }
        }
        prev = Some((x, y));
    }
    if let Some((lx, ly)) = prev {
        for dy in -2..=2 {
            for dx in -2..=2 {
                let (nx, ny) = (lx + dx, ly + dy);
                if nx >= 0 && nx < w as i32 && ny >= 0 && ny < h as i32 {
                    px[(ny as usize) * stride + (nx as usize)] = dot;
                }
            }
        }
    }
    Arc::new(px)
}

impl SysMonApp {
    fn new() -> Self {
        let mut s = Self {
            tab: Tab::Overview,
            mgr: libd::startup_handle(tool::TAG_MANAGER),
            log_ep: svc::endpoint(b"log.read"),
            app_q: appmgr::query_endpoint(),
            svcs: Vec::new(),
            sel_svc_name: None,
            svc_sort: SvcSort::Memory,
            svc_filter: String::new(),
            objs: Vec::new(),
            apps: Vec::new(),
            logs: VecDeque::with_capacity(MAX_LOG_ROWS),
            log_cursor: 0,
            log_max_level: 3,
            log_search: String::new(),
            mem_history: VecDeque::with_capacity(MAX_HISTORY_SAMPLES),
            paused: false,
            interval_secs: 2,
            tick_acc: 0,
            pending_focus: None,
        };
        s.refresh_svcs();
        s.refresh_apps();
        s.refresh_logs_incremental();
        s
    }

    fn mgr_call(&self, op: u32, arg: &[u8]) -> Option<Vec<u8>> {
        if self.mgr == 0 {
            return None;
        }
        let mut req = alloc::vec![0u8; HEADER + arg.len()];
        Header { txid: 0, op, status: 0, a: 0, b: 0 }.put(&mut req);
        req[HEADER..].copy_from_slice(arg);
        let mut rep = alloc::vec![0u8; HEADER + rec::MAX_PAYLOAD];
        let n = sys::channel_call(self.mgr, &req, &mut rep, 5_000_000_000).ok()? as usize;
        let h = Header::get(&rep[..n])?;
        if h.status != 0 {
            return None;
        }
        Some(rep[HEADER..n].to_vec())
    }

    fn refresh_svcs(&mut self) {
        self.svcs.clear();
        if let Some(bytes) = self.mgr_call(svc::MGR_LIST, &[]) {
            for r in rec::decode_all(&bytes) {
                self.svcs.push(SvcRow {
                    name: rec_str(&r, "name"),
                    state: rec_str(&r, "state"),
                    mem: rec_u64(&r, "memory"),
                    quota: rec_u64(&r, "quota").max(1),
                    handles: rec_i64(&r, "handles"),
                    restarts: rec_i64(&r, "restarts"),
                });
            }
        }
        let total_mem: u64 = self.svcs.iter().map(|s| s.mem).sum();
        if self.mem_history.len() >= MAX_HISTORY_SAMPLES {
            self.mem_history.pop_front();
        }
        self.mem_history.push_back(total_mem);
        self.sort_svcs();
        if let Some(name) = self.sel_svc_name.clone() {
            self.load_objects(&name);
        }
    }

    fn sort_svcs(&mut self) {
        match self.svc_sort {
            SvcSort::Name => self.svcs.sort_by(|a, b| a.name.cmp(&b.name)),
            SvcSort::Memory => self.svcs.sort_by(|a, b| b.mem.cmp(&a.mem).then_with(|| a.name.cmp(&b.name))),
            SvcSort::Handles => self.svcs.sort_by(|a, b| b.handles.cmp(&a.handles).then_with(|| a.name.cmp(&b.name))),
        }
    }

    fn refresh_apps(&mut self) {
        self.apps.clear();
        if self.app_q != 0 {
            let mut buf = [AppInfo::default(); MAX_APPS];
            if let Ok(n) = appmgr::list(self.app_q, &mut buf) {
                self.apps.extend_from_slice(&buf[..n]);
            }
        }
    }

    /// Incrementally append new log records from `self.log_cursor` into our bounded ring.
    fn refresh_logs_incremental(&mut self) {
        if self.log_ep == 0 {
            return;
        }
        let mut from = self.log_cursor;
        for _ in 0..8 {
            let Ok(b) = libd::log::read(self.log_ep, from, libd::log::MAX_PER_READ, false, 1_000_000_000) else {
                break;
            };
            for r in &b.records[..b.count] {
                if self.logs.len() >= MAX_LOG_ROWS {
                    self.logs.pop_front();
                }
                self.logs.push_back(LogRow {
                    level: r.level,
                    source: String::from_utf8_lossy(r.source()).into_owned(),
                    text: String::from_utf8_lossy(r.text()).trim_end().into(),
                });
            }
            if b.count == 0 || b.next <= from {
                break;
            }
            from = b.next;
        }
        self.log_cursor = from;
    }

    fn refresh_active(&mut self) {
        match self.tab {
            Tab::Overview => {
                self.refresh_svcs();
                self.refresh_apps();
            }
            Tab::Services => self.refresh_svcs(),
            Tab::Apps => self.refresh_apps(),
            Tab::Log => self.refresh_logs_incremental(),
        }
    }

    fn load_objects(&mut self, svc_name: &str) {
        self.objs.clear();
        if let Some(bytes) = self.mgr_call(svc::MGR_OBJECTS, svc_name.as_bytes()) {
            for r in rec::decode_all(&bytes) {
                self.objs.push(ObjRow {
                    ty: rec_str(&r, "type"),
                    name: rec_str(&r, "name"),
                    rights: rec_str(&r, "rights"),
                });
            }
        }
    }

    fn view_overview(&self) -> Node<Msg> {
        let up = sys::clock_ns() / 1_000_000_000;
        let running_svcs = self.svcs.iter().filter(|s| s.state == "running").count();
        let total_mem: u64 = self.svcs.iter().map(|s| s.mem).sum();
        let total_handles: i64 = self.svcs.iter().map(|s| s.handles).sum();
        let running_apps: u32 = self.apps.iter().map(|a| u32::from(a.running)).sum();
        let peak_mem = self.mem_history.iter().copied().max().unwrap_or(total_mem);

        let spark = render_mem_sparkline(&self.mem_history, 520, 108);

        let mut top_svcs: Vec<&SvcRow> = self.svcs.iter().collect();
        top_svcs.sort_by_key(|a| core::cmp::Reverse(a.mem));
        let mut top_rows: Vec<Node<Msg>> = alloc::vec![label("Top Memory Consumers")];
        for s in top_svcs.into_iter().take(6) {
            let pct = ((s.mem.saturating_mul(1000)) / s.quota.max(1)).min(1000) as u16;
            top_rows.push(
                row([
                    mono(&s.name).width(Length::Px(130)),
                    progress(pct).width(Length::Fill),
                    caption(format!("{} / {}", fmt_bytes(s.mem), fmt_bytes(s.quota))).width(Length::Px(150)),
                ])
                .gap(8),
            );
        }

        column([
            heading("System Overview"),
            row([
                panel([
                    caption("Uptime"),
                    label(fmt_uptime(up)),
                    badge("Monotonic", Tone::Muted),
                ])
                .width(Length::Fill),
                panel([
                    caption("Services"),
                    label(format!("{} / {}", running_svcs, self.svcs.len())),
                    badge(format!("{} handles", total_handles), Tone::Ok),
                ])
                .width(Length::Fill),
                panel([
                    caption("Service Memory"),
                    label(fmt_bytes(total_mem)),
                    badge(format!("Peak {}", fmt_bytes(peak_mem)), Tone::Accent),
                ])
                .width(Length::Fill),
                panel([
                    caption("Verified Apps"),
                    label(format!("{} running", running_apps)),
                    badge(format!("{} installed", self.apps.len()), Tone::Muted),
                ])
                .width(Length::Fill),
            ])
            .gap(8),
            panel([
                row([
                    label("Service Memory History"),
                    spacer(),
                    caption(format!("{} sample(s) • {}", self.mem_history.len(), fmt_bytes(total_mem))),
                ])
                .gap(8),
                image(520, 108, spark),
            ]),
            panel(top_rows),
            caption("System Monitor holds read-only capabilities only and cannot terminate services."),
        ])
        .gap(10)
    }

    fn view_services(&self) -> Node<Msg> {
        let q = self.svc_filter.trim().to_ascii_lowercase();
        let controls = row([
            input(&self.svc_filter)
                .placeholder("Filter services (Ctrl+F)")
                .width(Length::Px(220))
                .key(KEY_FILTER_SVC)
                .on_change(Msg::SvcFilterChanged),
            spacer(),
            caption("Sort:"),
            button("Memory").ghost().active(self.svc_sort == SvcSort::Memory).on_press(Msg::SvcSort(SvcSort::Memory)),
            button("Handles").ghost().active(self.svc_sort == SvcSort::Handles).on_press(Msg::SvcSort(SvcSort::Handles)),
            button("Name").ghost().active(self.svc_sort == SvcSort::Name).on_press(Msg::SvcSort(SvcSort::Name)),
        ])
        .gap(6);

        let mut rows: Vec<Node<Msg>> = alloc::vec![label(format!("System Services ({})", self.svcs.len()))];
        for s in &self.svcs {
            if !q.is_empty() && !s.name.to_ascii_lowercase().contains(&q) {
                continue;
            }
            let selected = self.sel_svc_name.as_deref() == Some(s.name.as_str());
            let pct = ((s.mem.saturating_mul(1000)) / s.quota.max(1)).min(1000) as u16;
            rows.push(
                item(format!("{}  [{}]", s.name, s.state), selected)
                    .detail(format!("{}  •  {} h", fmt_bytes(s.mem), s.handles))
                    .on_select(Msg::SelectService(s.name.clone())),
            );
            if selected {
                rows.push(
                    row([
                        caption(format!("Quota: {} / {}  •  {} restart(s)", fmt_bytes(s.mem), fmt_bytes(s.quota), s.restarts)),
                        spacer(),
                        progress(pct).width(Length::Px(150)),
                    ])
                    .gap(8),
                );
            }
        }

        let handle_title = match &self.sel_svc_name {
            Some(name) => format!("Handles for {} ({})", name, self.objs.len()),
            None => String::from("Service Handles (read-only inspection)"),
        };
        let mut handle_rows: Vec<Node<Msg>> = Vec::new();
        if self.sel_svc_name.is_none() {
            handle_rows.push(caption("Select a service to inspect its kernel capability handles."));
        } else if self.objs.is_empty() {
            handle_rows.push(caption("No handles reported."));
        } else {
            for o in &self.objs {
                handle_rows.push(mono(format!("{:<10} {:<10} {}", o.ty, o.rights, o.name)));
            }
        }
        column([
            heading("Services & Capability Handles"),
            controls,
            panel(rows),
            panel([label(handle_title), divider(), scroll(column(handle_rows).gap(2)).height(Length::Px(190))]),
        ])
        .gap(10)
    }

    fn view_apps(&self) -> Node<Msg> {
        let mut rows: Vec<Node<Msg>> = alloc::vec![label(format!("Verified Applications ({})", self.apps.len()))];
        for a in &self.apps {
            rows.push(
                item(format!("{} v{}", a.title_str(), a.version_str()), a.running > 0)
                    .detail(if a.running > 0 { format!("{} running", a.running) } else { String::from("idle") }),
            );
            rows.push(caption(format!("  perms: {}", format_perm_mask(a.effective_perms))));
        }
        column([heading("Applications"), panel(rows)]).gap(10)
    }

    fn view_log(&self) -> Node<Msg> {
        let q = self.log_search.trim().to_ascii_lowercase();
        let filter_bar = row([
            button("All").ghost().active(self.log_max_level == 3).on_press(Msg::LogFilter(3)),
            button("Info+").ghost().active(self.log_max_level == 2).on_press(Msg::LogFilter(2)),
            button("Warn+").ghost().active(self.log_max_level == 1).on_press(Msg::LogFilter(1)),
            button("Errors").ghost().active(self.log_max_level == 0).on_press(Msg::LogFilter(0)),
            spacer(),
            input(&self.log_search)
                .placeholder("Search log (Ctrl+F)")
                .width(Length::Px(190))
                .key(KEY_FILTER_LOG)
                .on_change(Msg::LogSearchChanged),
            button("Clear").ghost().on_press(Msg::ClearLogView),
        ])
        .gap(6);

        let mut lines: Vec<Node<Msg>> = Vec::new();
        for l in self.logs.iter().rev() {
            if l.level <= self.log_max_level
                && (q.is_empty()
                    || l.source.to_ascii_lowercase().contains(&q)
                    || l.text.to_ascii_lowercase().contains(&q))
            {
                let tag = match l.level {
                    0 => "ERR",
                    1 => "WRN",
                    2 => "INF",
                    _ => "DBG",
                };
                let tone = match l.level {
                    0 => Tone::Danger,
                    1 => Tone::Accent,
                    _ => Tone::Primary,
                };
                lines.push(mono(format!("[{}] {}: {}", tag, l.source, l.text)).tone(tone).wrap());
            }
        }
        let shown = lines.len();
        if lines.is_empty() {
            lines.push(caption("No log records match the current filter."));
        }
        column([
            row([heading("System Log"), spacer(), caption(format!("{} shown / {} buffered", shown, self.logs.len()))]).gap(8),
            filter_bar,
            panel(lines),
        ])
        .gap(8)
    }
}

impl App for SysMonApp {
    type Msg = Msg;

    fn title(&self) -> &str {
        "System Monitor"
    }

    fn size(&self) -> (u32, u32) {
        (900, 600)
    }

    fn tick(&mut self) -> bool {
        if self.paused {
            return false;
        }
        self.tick_acc += 1;
        if self.tick_acc < self.interval_secs {
            return false;
        }
        self.tick_acc = 0;
        self.refresh_active();
        true
    }

    fn on_key(&mut self, key: u32) -> bool {
        let ctrl = key & pkey::CTRL != 0;
        let base = key & pkey::MASK;
        if base == pkey::F5 {
            self.refresh_active();
            return true;
        }
        if ctrl && (base == 0x06 || base == u32::from(b'f') || base == u32::from(b'F')) {
            match self.tab {
                Tab::Services => self.pending_focus = Some(KEY_FILTER_SVC),
                Tab::Log => self.pending_focus = Some(KEY_FILTER_LOG),
                _ => return false,
            }
            return true;
        }
        if ctrl {
            let next = match base {
                b if b == u32::from(b'1') => Some(Tab::Overview),
                b if b == u32::from(b'2') => Some(Tab::Services),
                b if b == u32::from(b'3') => Some(Tab::Apps),
                b if b == u32::from(b'4') => Some(Tab::Log),
                _ => None,
            };
            if let Some(t) = next {
                self.tab = t;
                self.refresh_active();
                return true;
            }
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
        let nav_items = [
            item("\u{F080}  Overview", self.tab == Tab::Overview).on_select(Msg::SelectTab(Tab::Overview)),
            item("\u{F085}  Services", self.tab == Tab::Services).on_select(Msg::SelectTab(Tab::Services)),
            item("\u{F009}  Applications", self.tab == Tab::Apps).on_select(Msg::SelectTab(Tab::Apps)),
            item("\u{F15C}  System Log", self.tab == Tab::Log).on_select(Msg::SelectTab(Tab::Log)),
        ];
        let sidebar = panel([
            heading("Monitor"),
            scroll(column(nav_items).gap(2)).fill(),
            divider(),
            caption("Refresh Rate"),
            row([
                button("1s").ghost().active(self.interval_secs == 1).on_press(Msg::SetIntervalSecs(1)),
                button("2s").ghost().active(self.interval_secs == 2).on_press(Msg::SetIntervalSecs(2)),
                button("5s").ghost().active(self.interval_secs == 5).on_press(Msg::SetIntervalSecs(5)),
            ])
            .gap(4),
            row([
                button(if self.paused { "Resume" } else { "Pause" })
                    .active(self.paused)
                    .on_press(Msg::TogglePause),
                button("Now").ghost().on_press(Msg::Refresh),
            ])
            .gap(6),
        ])
        .width(Length::Px(190))
        .height(Length::Fill);

        let body = match self.tab {
            Tab::Overview => self.view_overview(),
            Tab::Services => self.view_services(),
            Tab::Apps => self.view_apps(),
            Tab::Log => self.view_log(),
        };

        column([
            row([sidebar, scroll(body.padding(4)).fill()]).gap(12).fill(),
            divider(),
            row([
                badge(if self.paused { "Paused" } else { "Live" }, if self.paused { Tone::Muted } else { Tone::Ok }),
                caption("Read-only observability"),
                spacer(),
                caption("Ctrl+1–4 Tabs • F5 Refresh"),
            ])
            .gap(8),
        ])
        .padding(12)
        .gap(8)
        .fill()
    }

    fn update(&mut self, msg: Msg) {
        match msg {
            Msg::SelectTab(t) => {
                self.tab = t;
                self.refresh_active();
            }
            Msg::Refresh => self.refresh_active(),
            Msg::TogglePause => self.paused = !self.paused,
            Msg::SetIntervalSecs(s) => {
                self.interval_secs = s.max(1);
                self.tick_acc = 0;
            }
            Msg::SelectService(name) => {
                self.load_objects(&name);
                self.sel_svc_name = Some(name);
            }
            Msg::SvcSort(s) => {
                self.svc_sort = s;
                self.sort_svcs();
            }
            Msg::SvcFilterChanged(s) => self.svc_filter = s,
            Msg::LogFilter(lvl) => self.log_max_level = lvl,
            Msg::LogSearchChanged(s) => self.log_search = s,
            Msg::ClearLogView => self.logs.clear(),
        }
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "sysmon") } {
        return 1;
    }
    run_app("sysmon", SysMonApp::new(), 1000)
}
