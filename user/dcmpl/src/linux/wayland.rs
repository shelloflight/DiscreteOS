//! The Wayland compositor of a Linux program tree (`/run/user/1000/wayland-0`), bridged onto
//! D-AWMI: every `xdg_toplevel` is an `awmi.window` (decorated by the compositor, with its trust
//! framing), into which its surface tree is composited: the toplevel's buffer cropped to its
//! window geometry, its subsurfaces, and its popups (menus, drop-downs), clipped to the window.
//!
//! Globals: `wl_compositor` 5, `wl_subcompositor` 1, `wl_shm` 1, `wl_seat` 7, `wl_output` 3,
//! `wl_data_device_manager` 3, `xdg_wm_base` 3, `zxdg_decoration_manager_v1` 1 (always
//! server-side). Buffers are `wl_shm` (ARGB/XRGB8888) in memfds or files; their damaged parts are
//! copied at commit and the buffer released at once. Frame callbacks complete when D-AWMI has
//! shown the frame (`FrameDone`), or after 16 ms for a surface not shown yet.
//!
//! Input: D-AWMI pointer events become `wl_pointer` enter/leave/motion/button/axis on the surface
//! under the pointer (popups first); keys become `wl_keyboard` key + modifiers events with the
//! keymap of `xkb.rs`. Keyboard focus follows the D-AWMI window focus (a grabbing popup takes it
//! while open). The clipboard is the D-OS clipboard (focus-gated by D-AWMI): `set_selection` of a
//! text source copies into it, and the focused client is offered its text.
//!
//! Everything a client sends is checked: unknown objects or opcodes are ignored, sizes and
//! offsets are bounded against the pool, a client can only reach its own objects.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;

use libd::awmi::{self as wire, Event, Window};
use libd::sys::{self, Handle};

use super::fs::{FileRef, Kind, MemFile, Open, Pipe};
use super::sock::{Msg, UnixSock};
use super::xkb;

const G_COMPOSITOR: u32 = 1;
const G_SHM: u32 = 2;
const G_XDG: u32 = 3;
const G_SEAT: u32 = 4;
const G_SUBCOMPOSITOR: u32 = 5;
const G_OUTPUT: u32 = 6;
const G_DDM: u32 = 7;
const G_DECO: u32 = 8;

const GLOBALS: &[(u32, &[u8], u32)] = &[
    (G_COMPOSITOR, b"wl_compositor", 5),
    (G_SHM, b"wl_shm", 1),
    (G_XDG, b"xdg_wm_base", 3),
    (G_SEAT, b"wl_seat", 7),
    (G_SUBCOMPOSITOR, b"wl_subcompositor", 1),
    (G_OUTPUT, b"wl_output", 3),
    (G_DDM, b"wl_data_device_manager", 3),
    (G_DECO, b"zxdg_decoration_manager_v1", 1),
];

const SERVER_ID_BASE: u32 = 0xFF00_0000;
const MAX_OBJECTS: usize = 65_536;
const MAX_POOL: u64 = 1 << 30;
const FRAME_FALLBACK_NS: u64 = 16_000_000;
/// Safety timeout for an in-flight D-AWMI frame (e.g. if a window is minimized and `FrameDone` is delayed).
const IN_FLIGHT_TIMEOUT_NS: u64 = 200_000_000;
const BTN_LEFT: u32 = 0x110;
const BTN_RIGHT: u32 = 0x111;
const BTN_MIDDLE: u32 = 0x112;
const TEXT_MIMES: &[&[u8]] = &[b"text/plain;charset=utf-8", b"text/plain", b"UTF8_STRING", b"TEXT", b"STRING"];

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Rect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

impl Rect {
    fn union(self, o: Rect) -> Rect {
        if self.w <= 0 || self.h <= 0 {
            return o;
        }
        if o.w <= 0 || o.h <= 0 {
            return self;
        }
        let x0 = self.x.min(o.x);
        let y0 = self.y.min(o.y);
        let x1 = (self.x + self.w).max(o.x + o.w);
        let y1 = (self.y + self.h).max(o.y + o.h);
        Rect { x: x0, y: y0, w: x1 - x0, h: y1 - y0 }
    }
    fn clip(self, w: i32, h: i32) -> Rect {
        let x0 = self.x.max(0);
        let y0 = self.y.max(0);
        let x1 = (self.x + self.w).min(w);
        let y1 = (self.y + self.h).min(h);
        Rect { x: x0, y: y0, w: (x1 - x0).max(0), h: (y1 - y0).max(0) }
    }
    fn contains(self, x: i32, y: i32) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.w && y < self.y + self.h
    }
}

#[derive(Default, Clone)]
struct Positioner {
    w: i32,
    h: i32,
    anchor: Rect,
    anchor_edge: u32,
    gravity: u32,
    adjust: u32,
    off_x: i32,
    off_y: i32,
}

enum PoolBack {
    Mem(Rc<RefCell<MemFile>>),
    File(FileRef),
}

struct PoolMap {
    vmo: libd::sys::Handle,
    cap: u64,
    map: libd::Mapping,
}

impl Drop for PoolMap {
    fn drop(&mut self) {
        sys::vmar_unmap(libd::root_vmar(), self.map.addr, self.map.len);
    }
}

struct Pool {
    back: PoolBack,
    size: u64,
    cached: Option<Rc<PoolMap>>,
}

#[derive(Clone, Copy)]
struct Buffer {
    pool: u32,
    offset: u64,
    w: i32,
    h: i32,
    stride: i32,
    alpha: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    None,
    Toplevel(u32),
    Popup(u32),
    Sub(u32),
    Cursor,
}

#[derive(Default)]
struct SurfState {
    buffer: Option<u32>, // Some(0) = detach
    attached: bool,
    damage: Rect,
    frames: Vec<u32>,
    input: Option<Vec<Rect>>,
    scale: i32,
}

struct Surface {
    pending: SurfState,
    role: Role,
    /// Committed content (XRGB/ARGB as u32), its size, and whether it has alpha.
    px: Vec<u32>,
    w: i32,
    h: i32,
    alpha: bool,
    scale: i32,
    input: Option<Vec<Rect>>,
    mapped: bool,
    /// Subsurfaces (surface ids), drawn above in order.
    subs: Vec<u32>,
    /// Frame callbacks of the last commit (waiting for the frame to be shown).
    frames: Vec<(u32, u64)>,
    xdg: u32,
}

struct Subsurface {
    surface: u32,
    parent: u32,
    x: i32,
    y: i32,
    pending_pos: Option<(i32, i32)>,
}

struct XdgSurface {
    surface: u32,
    geom: Option<Rect>,
    pending_geom: Option<Rect>,
    role: u32, // the toplevel or popup id
    configured: bool,
}

struct Toplevel {
    xdg: u32,
    title: String,
    app_id: String,
    win: Option<Window>,
    /// Private offscreen backbuffer (`width * height` XRGB8888); composited completely before
    /// blitting finished dirty rows into the shared D-AWMI window buffer.
    back: Vec<u32>,
    /// Accumulated window-local damage waiting to be composited and committed.
    dirty: Rect,
    /// A frame has been committed to D-AWMI and is waiting for `Event::FrameDone`.
    in_flight: bool,
    in_flight_since: u64,
    /// Window geometry size of the last configure we sent (0: client's choice).
    cfg: (i32, i32),
    activated: bool,
    maximized: bool,
    min: (i32, i32),
    deco: u32,
}

struct Popup {
    xdg: u32,
    parent: u32, // parent xdg_surface
    pos: Positioner,
    x: i32,
    y: i32,
    grab: bool,
}

struct DataSource {
    mimes: Vec<Vec<u8>>,
}

enum Obj {
    Display,
    Registry,
    Callback,
    Compositor,
    Subcompositor,
    Shm,
    Pool(Pool),
    Buffer(Buffer),
    Surface(Box<Surface>),
    Region(Vec<(bool, Rect)>),
    Subsurface(Subsurface),
    Output,
    Seat,
    Pointer,
    Keyboard,
    Touch,
    DataDeviceManager,
    DataDevice,
    DataSource(DataSource),
    DataOffer,
    XdgWmBase,
    Positioner(Positioner),
    XdgSurface(XdgSurface),
    Toplevel(Box<Toplevel>),
    Popup(Popup),
    DecoManager,
    Decoration,
}

struct Client {
    sock: Rc<RefCell<UnixSock>>,
    _pid: i64,
    objs: BTreeMap<u32, (Obj, u32)>,
    inbuf: Vec<u8>,
    infds: VecDeque<FileRef>,
    out: Vec<u8>,
    outfds: Vec<FileRef>,
    dead: bool,
    next_server_id: u32,
    keyboards: Vec<u32>,
    pointers: Vec<u32>,
    outputs: Vec<u32>,
    devices: Vec<u32>,
    selection: Option<u32>,
}

impl Client {
    fn ev(&mut self, obj: u32, op: u16, args: &[u8]) {
        let size = 8 + args.len();
        self.out.extend_from_slice(&obj.to_le_bytes());
        self.out.extend_from_slice(&(((size as u32) << 16) | u32::from(op)).to_le_bytes());
        self.out.extend_from_slice(args);
    }
    fn kind(&self, id: u32) -> Option<&Obj> {
        self.objs.get(&id).map(|(o, _)| o)
    }
    fn version(&self, id: u32) -> u32 {
        self.objs.get(&id).map_or(1, |(_, v)| *v)
    }
    fn new_server_id(&mut self) -> u32 {
        let id = self.next_server_id;
        self.next_server_id += 1;
        id
    }
    fn surface(&mut self, id: u32) -> Option<&mut Surface> {
        match self.objs.get_mut(&id) {
            Some((Obj::Surface(s), _)) => Some(s),
            _ => None,
        }
    }
    fn xdg(&mut self, id: u32) -> Option<&mut XdgSurface> {
        match self.objs.get_mut(&id) {
            Some((Obj::XdgSurface(s), _)) => Some(s),
            _ => None,
        }
    }
    fn toplevel(&mut self, id: u32) -> Option<&mut Toplevel> {
        match self.objs.get_mut(&id) {
            Some((Obj::Toplevel(t), _)) => Some(t),
            _ => None,
        }
    }
    fn popup(&mut self, id: u32) -> Option<&mut Popup> {
        match self.objs.get_mut(&id) {
            Some((Obj::Popup(p), _)) => Some(p),
            _ => None,
        }
    }
    fn insert(&mut self, id: u32, o: Obj, ver: u32) -> bool {
        if id == 0 || self.objs.len() >= MAX_OBJECTS {
            return false;
        }
        self.objs.insert(id, (o, ver));
        true
    }
}

// ---- wire helpers -------------------------------------------------------------------------------

struct Args<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Args<'a> {
    fn u(&mut self) -> Option<u32> {
        let v = self.b.get(self.at..self.at + 4)?;
        self.at += 4;
        Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
    }
    fn i(&mut self) -> Option<i32> {
        self.u().map(|v| v as i32)
    }
    fn s(&mut self) -> Option<&'a [u8]> {
        let len = self.u()? as usize;
        if len == 0 {
            return Some(&[]);
        }
        let end = self.at.checked_add(len)?;
        let s = self.b.get(self.at..end - 1)?;
        self.at += (len + 3) & !3;
        Some(s)
    }
}

fn put_u(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put_i(v: &mut Vec<u8>, x: i32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put_s(v: &mut Vec<u8>, s: &[u8]) {
    put_u(v, s.len() as u32 + 1);
    v.extend_from_slice(s);
    v.push(0);
    while !v.len().is_multiple_of(4) {
        v.push(0);
    }
}
fn put_arr(v: &mut Vec<u8>, a: &[u32]) {
    put_u(v, (a.len() * 4) as u32);
    for x in a {
        put_u(v, *x);
    }
}
fn fixed(x: i32) -> u32 {
    (x << 8) as u32
}

fn now_ms() -> u32 {
    (sys::clock_ns() / 1_000_000) as u32
}

// ---- the compositor -----------------------------------------------------------------------------

pub struct Compositor {
    ep: Handle,
    clients: Vec<Client>,
    arm_request: bool,
    serial: u32,
    out_w: i32,
    out_h: i32,
    keymap: Option<Rc<RefCell<MemFile>>>,
    keymap_len: u32,
    /// Keyboard focus: (client index, surface id).
    kbd_focus: Option<(usize, u32)>,
    /// The toplevel whose window has D-AWMI focus: (client, toplevel id).
    active: Option<(usize, u32)>,
    ptr_focus: Option<(usize, u32)>,
    ptr_buttons: u8,
    mods_sent: u32,
    /// Copying a selection out: (pipe read end, bytes so far).
    copying: Vec<(Rc<RefCell<Pipe>>, Vec<u8>)>,
}

impl Compositor {
    pub fn new() -> Compositor {
        Compositor {
            ep: wire::window_endpoint(),
            clients: Vec::new(),
            arm_request: true,
            serial: 1,
            out_w: 1920,
            out_h: 1080,
            keymap: None,
            keymap_len: 0,
            kbd_focus: None,
            active: None,
            ptr_focus: None,
            ptr_buttons: 0,
            mods_sent: 0,
            copying: Vec::new(),
        }
    }

    pub fn take_arm_request(&mut self) -> bool {
        core::mem::take(&mut self.arm_request)
    }

    fn serial(&mut self) -> u32 {
        self.serial = self.serial.wrapping_add(1).max(1);
        self.serial
    }

    pub fn add_client(&mut self, sock: Rc<RefCell<UnixSock>>, pid: i64) {
        self.clients.push(Client {
            sock,
            _pid: pid,
            objs: BTreeMap::from([(1, (Obj::Display, 1))]),
            inbuf: Vec::new(),
            infds: VecDeque::new(),
            out: Vec::new(),
            outfds: Vec::new(),
            dead: false,
            next_server_id: SERVER_ID_BASE,
            keyboards: Vec::new(),
            pointers: Vec::new(),
            outputs: Vec::new(),
            devices: Vec::new(),
            selection: None,
        });
    }

    /// The next time `tick` has something to do (frame callbacks of unshown surfaces or stalled frames).
    pub fn next_deadline(&self) -> u64 {
        let mut d = sys::WAIT_FOREVER;
        for c in &self.clients {
            for (o, _) in c.objs.values() {
                match o {
                    Obj::Surface(s) => {
                        for &(_, t) in &s.frames {
                            d = d.min(t + FRAME_FALLBACK_NS);
                        }
                    }
                    Obj::Toplevel(t) if t.in_flight && t.dirty.w > 0 && t.dirty.h > 0 => {
                        d = d.min(t.in_flight_since.saturating_add(IN_FLIGHT_TIMEOUT_NS));
                    }
                    _ => {}
                }
            }
        }
        if !self.copying.is_empty() {
            d = d.min(sys::clock_ns() + 5_000_000);
        }
        d
    }

    /// Complete frame callbacks that waited long enough and flush any stalled dirty frames.
    pub fn tick(&mut self) {
        let now = sys::clock_ns();
        for ci in 0..self.clients.len() {
            let c = &mut self.clients[ci];
            let mut done: Vec<u32> = Vec::new();
            for (o, _) in c.objs.values_mut() {
                if let Obj::Surface(s) = o {
                    s.frames.retain(|&(cb, t)| {
                        if t + FRAME_FALLBACK_NS <= now {
                            done.push(cb);
                            false
                        } else {
                            true
                        }
                    });
                }
            }
            for cb in done {
                fire_callback(c, cb);
            }
        }
        self.present_dirty();
        self.flush();
    }

    /// Process everything pending: D-AWMI events, client requests, compositing, outgoing events.
    pub fn pump(&mut self) {
        self.awmi_events();
        for ci in 0..self.clients.len() {
            self.read_client(ci);
        }
        self.present_dirty();
        self.progress_copies();
        self.flush();
        // Drop clients that hung up.
        let mut ci = 0;
        while ci < self.clients.len() {
            if self.clients[ci].dead {
                self.drop_client(ci);
                continue;
            }
            ci += 1;
        }
    }

    fn drop_client(&mut self, ci: usize) {
        let c = self.clients.remove(ci);
        for (o, _) in c.objs.into_values() {
            if let Obj::Toplevel(t) = o
                && let Some(w) = t.win
            {
                let _ = wire::destroy(self.ep, w.id);
            }
        }
        let fix = |f: &mut Option<(usize, u32)>| match *f {
            Some((i, _)) if i == ci => *f = None,
            Some((i, s)) if i > ci => *f = Some((i - 1, s)),
            _ => {}
        };
        fix(&mut self.kbd_focus);
        fix(&mut self.active);
        fix(&mut self.ptr_focus);
    }

    fn flush(&mut self) {
        for c in &mut self.clients {
            if c.out.is_empty() && c.outfds.is_empty() {
                continue;
            }
            let data = core::mem::take(&mut c.out);
            let fds = core::mem::take(&mut c.outfds);
            let peer = c.sock.borrow().peer.upgrade();
            match peer {
                Some(p) => {
                    let mut p = p.borrow_mut();
                    if !p.closed {
                        p.push(Msg { data, off: 0, fds, from: None, cred: (0, 0, 0) });
                    }
                }
                None => c.dead = true,
            }
        }
    }

    fn read_client(&mut self, ci: usize) {
        {
            let c = &mut self.clients[ci];
            let mut s = c.sock.borrow_mut();
            loop {
                let (data, fds, _, _) = s.take(1 << 20, false, true);
                if data.is_empty() && fds.is_empty() {
                    break;
                }
                c.inbuf.extend_from_slice(&data);
                c.infds.extend(fds);
            }
            if s.eof && s.rx.is_empty() {
                c.dead = true;
            }
        }
        loop {
            let c = &mut self.clients[ci];
            if c.inbuf.len() < 8 {
                break;
            }
            let obj = u32::from_le_bytes(c.inbuf[0..4].try_into().unwrap_or([0; 4]));
            let w = u32::from_le_bytes(c.inbuf[4..8].try_into().unwrap_or([0; 4]));
            let size = (w >> 16) as usize;
            let op = (w & 0xFFFF) as u16;
            if size < 8 || !size.is_multiple_of(4) {
                c.dead = true;
                c.inbuf.clear();
                break;
            }
            if c.inbuf.len() < size {
                break;
            }
            let args: Vec<u8> = c.inbuf[8..size].to_vec();
            c.inbuf.drain(..size);
            self.request(ci, obj, op, &args);
        }
    }

    fn keymap(&mut self) -> Option<(FileRef, u32)> {
        if self.keymap.is_none() {
            let text = xkb::keymap();
            let m = MemFile::new(b"xkb-keymap".to_vec()).ok()?;
            {
                let mut g = m.borrow_mut();
                let cap = (text.len() as u64).div_ceil(4096) * 4096;
                let v = sys::vmo_create(cap).ok()?;
                sys::vmo_write(v, 0, &text);
                sys::handle_close(g.vmo);
                g.vmo = v;
                g.cap = cap;
                g.size = text.len() as u64;
                g.seals = 0xF; // sealed: clients only read it
            }
            self.keymap_len = text.len() as u32;
            self.keymap = Some(m);
        }
        let m = self.keymap.clone()?;
        Some((Open::simple(Kind::MemFd(m)).file_ref(), self.keymap_len))
    }

    // ---- requests -----------------------------------------------------------------------------

    fn request(&mut self, ci: usize, id: u32, op: u16, b: &[u8]) {
        let mut a = Args { b, at: 0 };
        let tag = match self.clients[ci].kind(id) {
            Some(o) => obj_tag(o),
            None => return,
        };
        match (tag, op) {
            ("display", 0) => {
                // sync(callback)
                let Some(cb) = a.u() else { return };
                let s = self.serial();
                let c = &mut self.clients[ci];
                if c.insert(cb, Obj::Callback, 1) {
                    let mut v = Vec::new();
                    put_u(&mut v, s);
                    c.ev(cb, 0, &v);
                    c.objs.remove(&cb);
                    c.ev(1, 1, &cb.to_le_bytes());
                }
            }
            ("display", 1) => {
                let Some(reg) = a.u() else { return };
                let c = &mut self.clients[ci];
                if c.insert(reg, Obj::Registry, 1) {
                    for &(name, iface, ver) in GLOBALS {
                        let mut v = Vec::new();
                        put_u(&mut v, name);
                        put_s(&mut v, iface);
                        put_u(&mut v, ver);
                        c.ev(reg, 0, &v);
                    }
                }
            }
            ("registry", 0) => {
                let (Some(name), Some(_iface), Some(ver), Some(nid)) = (a.u(), a.s(), a.u(), a.u()) else { return };
                self.bind(ci, name, ver, nid);
            }
            ("compositor", 0) => {
                let Some(sid) = a.u() else { return };
                let ver = self.clients[ci].version(id);
                self.clients[ci].insert(
                    sid,
                    Obj::Surface(Box::new(Surface { pending: SurfState { scale: 1, ..SurfState::default() }, role: Role::None, px: Vec::new(), w: 0, h: 0, alpha: false, scale: 1, input: None, mapped: false, subs: Vec::new(), frames: Vec::new(), xdg: 0 })),
                    ver,
                );
            }
            ("compositor", 1) => {
                let Some(rid) = a.u() else { return };
                self.clients[ci].insert(rid, Obj::Region(Vec::new()), 1);
            }
            ("region", 0) => self.destroy(ci, id),
            ("region", 1 | 2) => {
                let (Some(x), Some(y), Some(w), Some(h)) = (a.i(), a.i(), a.i(), a.i()) else { return };
                if let Some((Obj::Region(r), _)) = self.clients[ci].objs.get_mut(&id)
                    && r.len() < 256
                {
                    r.push((op == 1, Rect { x, y, w, h }));
                }
            }
            ("subcompositor", 0) => self.destroy(ci, id),
            ("subcompositor", 1) => {
                let (Some(nid), Some(sid), Some(pid)) = (a.u(), a.u(), a.u()) else { return };
                let c = &mut self.clients[ci];
                if c.surface(sid).is_none() || c.surface(pid).is_none() || sid == pid {
                    return;
                }
                if let Some(s) = c.surface(sid) {
                    if s.role != Role::None {
                        return;
                    }
                    s.role = Role::Sub(nid);
                }
                if let Some(p) = c.surface(pid) {
                    p.subs.push(sid);
                }
                c.insert(nid, Obj::Subsurface(Subsurface { surface: sid, parent: pid, x: 0, y: 0, pending_pos: None }), 1);
            }
            ("subsurface", 0) => {
                if let Some((Obj::Subsurface(ss), _)) = self.clients[ci].objs.get(&id) {
                    let (sid, pid) = (ss.surface, ss.parent);
                    let c = &mut self.clients[ci];
                    if let Some(p) = c.surface(pid) {
                        p.subs.retain(|&x| x != sid);
                    }
                    if let Some(s) = c.surface(sid) {
                        s.role = Role::None;
                    }
                    self.redraw_tree_of(ci, pid);
                }
                self.destroy(ci, id);
            }
            ("subsurface", 1) => {
                let (Some(x), Some(y)) = (a.i(), a.i()) else { return };
                if let Some((Obj::Subsurface(ss), _)) = self.clients[ci].objs.get_mut(&id) {
                    ss.pending_pos = Some((x, y));
                }
            }
            ("subsurface", 2 | 3) => {
                // place_above / place_below(sibling): reorder among the parent's children
                let Some(sib) = a.u() else { return };
                if let Some((Obj::Subsurface(ss), _)) = self.clients[ci].objs.get(&id) {
                    let (sid, pid) = (ss.surface, ss.parent);
                    let mut changed = false;
                    if let Some(p) = self.clients[ci].surface(pid) {
                        let before = p.subs.clone();
                        p.subs.retain(|&x| x != sid);
                        let at = p.subs.iter().position(|&x| x == sib).map_or(if op == 2 { p.subs.len() } else { 0 }, |k| if op == 2 { k + 1 } else { k });
                        p.subs.insert(at.min(p.subs.len()), sid);
                        changed = p.subs != before;
                    }
                    if changed {
                        self.redraw_tree_of(ci, pid);
                    }
                }
            }
            ("subsurface", _) => {} // set_sync / set_desync: applied at the child's own commit
            ("shm", 0) => {
                let (Some(pid), Some(size)) = (a.u(), a.i()) else { return };
                let Some(fd) = self.clients[ci].infds.pop_front() else { return };
                let back = match &fd.borrow().kind {
                    Kind::MemFd(m) => PoolBack::Mem(m.clone()),
                    Kind::File { .. } | Kind::SynthFile { .. } => PoolBack::File(fd.clone()),
                    _ => return,
                };
                if size <= 0 || size as u64 > MAX_POOL {
                    return;
                }
                self.clients[ci].insert(pid, Obj::Pool(Pool { back, size: size as u64, cached: None }), 1);
            }
            ("shm", _) => {}
            ("pool", 0) => {
                let (Some(bid), Some(off), Some(w), Some(h), Some(stride), Some(fmt)) = (a.u(), a.i(), a.i(), a.i(), a.i(), a.u()) else { return };
                let size = match self.clients[ci].kind(id) {
                    Some(Obj::Pool(p)) => p.size,
                    _ => return,
                };
                let ok = off >= 0 && w > 0 && h > 0 && w <= 8192 && h <= 8192 && stride >= w * 4 && (fmt == 0 || fmt == 1) && (off as u64) + (stride as u64) * (h as u64) <= size;
                if ok {
                    self.clients[ci].insert(bid, Obj::Buffer(Buffer { pool: id, offset: off as u64, w, h, stride, alpha: fmt == 0 }), 1);
                }
            }
            ("pool", 1) => self.destroy(ci, id),
            ("pool", 2) => {
                let Some(size) = a.i() else { return };
                if let Some((Obj::Pool(p), _)) = self.clients[ci].objs.get_mut(&id)
                    && size as u64 >= p.size
                    && size as u64 <= MAX_POOL
                {
                    p.size = size as u64;
                }
            }
            ("buffer", 0) => self.destroy(ci, id),
            ("surface", 0) => {
                self.unmap_surface(ci, id);
                self.destroy(ci, id);
            }
            ("surface", 1) => {
                let Some(bid) = a.u() else { return };
                if let Some(s) = self.clients[ci].surface(id) {
                    s.pending.buffer = Some(bid);
                    s.pending.attached = true;
                }
            }
            ("surface", 2 | 9) => {
                let (Some(x), Some(y), Some(w), Some(h)) = (a.i(), a.i(), a.i(), a.i()) else { return };
                if let Some(s) = self.clients[ci].surface(id) {
                    let r = Rect { x, y, w: w.min(16384), h: h.min(16384) };
                    s.pending.damage = s.pending.damage.union(r);
                }
            }
            ("surface", 3) => {
                let Some(cb) = a.u() else { return };
                let c = &mut self.clients[ci];
                if c.insert(cb, Obj::Callback, 1)
                    && let Some(s) = c.surface(id)
                {
                    s.pending.frames.push(cb);
                }
            }
            ("surface", 4) => {} // set_opaque_region: a hint
            ("surface", 5) => {
                let Some(rid) = a.u() else { return };
                let region = match self.clients[ci].kind(rid) {
                    Some(Obj::Region(r)) => Some(region_rects(r)),
                    _ => None,
                };
                if let Some(s) = self.clients[ci].surface(id) {
                    s.pending.input = region;
                }
            }
            ("surface", 6) => self.commit(ci, id),
            ("surface", 8) => {
                let Some(sc) = a.i() else { return };
                if let Some(s) = self.clients[ci].surface(id) {
                    s.pending.scale = sc.clamp(1, 4);
                }
            }
            ("surface", _) => {} // transform, offset
            ("seat", 0) => {
                let Some(pid) = a.u() else { return };
                let ver = self.clients[ci].version(id);
                let c = &mut self.clients[ci];
                if c.insert(pid, Obj::Pointer, ver) {
                    c.pointers.push(pid);
                }
            }
            ("seat", 1) => {
                let Some(kid) = a.u() else { return };
                let ver = self.clients[ci].version(id);
                let km = self.keymap();
                let c = &mut self.clients[ci];
                if !c.insert(kid, Obj::Keyboard, ver) {
                    return;
                }
                c.keyboards.push(kid);
                if let Some((f, len)) = km {
                    let mut v = Vec::new();
                    put_u(&mut v, 1); // XKB_V1
                    put_u(&mut v, len);
                    c.ev(kid, 0, &v);
                    c.outfds.push(f);
                }
                if ver >= 4 {
                    let mut v = Vec::new();
                    put_i(&mut v, 0); // no client-side repeat: D-OS repeats keys itself
                    put_i(&mut v, 600);
                    c.ev(kid, 5, &v);
                }
                // A keyboard bound while its client is focused gets the focus too.
                if let Some((fc, fs)) = self.kbd_focus
                    && fc == ci
                {
                    let s = self.serial();
                    let c = &mut self.clients[ci];
                    let mut v = Vec::new();
                    put_u(&mut v, s);
                    put_u(&mut v, fs);
                    put_arr(&mut v, &[]);
                    c.ev(kid, 1, &v);
                    let mut m = Vec::new();
                    put_u(&mut m, s);
                    for x in [self.mods_sent, 0, 0, 0] {
                        put_u(&mut m, x);
                    }
                    c.ev(kid, 4, &m);
                }
            }
            ("seat", 2) => {
                let Some(tid) = a.u() else { return };
                self.clients[ci].insert(tid, Obj::Touch, 1);
            }
            ("seat", 3) => self.destroy(ci, id),
            ("pointer", 1) | ("keyboard", 0) | ("touch", 0) | ("output", 0) => {
                let c = &mut self.clients[ci];
                c.pointers.retain(|&x| x != id);
                c.keyboards.retain(|&x| x != id);
                c.outputs.retain(|&x| x != id);
                self.destroy(ci, id);
            }
            ("pointer", 0) => {
                // set_cursor(serial, surface, hx, hy): the D-OS pointer is drawn by D-AWMI
                let (_, Some(sid)) = (a.u(), a.u()) else { return };
                if let Some(s) = self.clients[ci].surface(sid)
                    && s.role == Role::None
                {
                    s.role = Role::Cursor;
                }
            }
            ("ddm", 0) => {
                let Some(sid) = a.u() else { return };
                self.clients[ci].insert(sid, Obj::DataSource(DataSource { mimes: Vec::new() }), 3);
            }
            ("ddm", 1) => {
                let (Some(did), Some(_seat)) = (a.u(), a.u()) else { return };
                let c = &mut self.clients[ci];
                if c.insert(did, Obj::DataDevice, 3) {
                    c.devices.push(did);
                }
                if self.kbd_focus.is_some_and(|(fc, _)| fc == ci) {
                    self.offer_clipboard(ci);
                }
            }
            ("source", 0) => {
                let Some(m) = a.s() else { return };
                if let Some((Obj::DataSource(d), _)) = self.clients[ci].objs.get_mut(&id)
                    && d.mimes.len() < 32
                {
                    d.mimes.push(m.to_vec());
                }
            }
            ("source", 1) => {
                if self.clients[ci].selection == Some(id) {
                    self.clients[ci].selection = None;
                }
                self.destroy(ci, id);
            }
            ("source", _) => {}
            ("device", 1) => {
                // set_selection(source, serial): copy text into the D-OS clipboard
                let Some(src) = a.u() else { return };
                self.set_selection(ci, src);
            }
            ("device", 2) => {
                self.clients[ci].devices.retain(|&x| x != id);
                self.destroy(ci, id);
            }
            ("device", _) => {} // start_drag: no drag and drop between programs
            ("offer", 1) => {
                // receive(mime, fd): write the D-OS clipboard text into it
                let (Some(_mime), Some(fd)) = (a.s(), self.clients[ci].infds.pop_front()) else { return };
                let text = wire::clipboard_get(self.ep).unwrap_or_default();
                if let Kind::PipeWrite(p) = &fd.borrow().kind {
                    let mut g = p.borrow_mut();
                    let n = text.len().min(g.cap.saturating_sub(g.buf.len()));
                    g.buf.extend(&text[..n]);
                    g.seq += 1;
                }
                drop(fd);
            }
            ("offer", 2) => self.destroy(ci, id),
            ("offer", _) => {}
            ("xdg_wm_base", 0) => self.destroy(ci, id),
            ("xdg_wm_base", 1) => {
                let Some(pid) = a.u() else { return };
                self.clients[ci].insert(pid, Obj::Positioner(Positioner::default()), 3);
            }
            ("xdg_wm_base", 2) => {
                let (Some(xid), Some(sid)) = (a.u(), a.u()) else { return };
                let c = &mut self.clients[ci];
                let Some(s) = c.surface(sid) else { return };
                if s.xdg != 0 {
                    return;
                }
                s.xdg = xid;
                c.insert(xid, Obj::XdgSurface(XdgSurface { surface: sid, geom: None, pending_geom: None, role: 0, configured: false }), 3);
            }
            ("xdg_wm_base", _) => {} // pong
            ("positioner", 0) => self.destroy(ci, id),
            ("positioner", _) => {
                if let Some((Obj::Positioner(p), _)) = self.clients[ci].objs.get_mut(&id) {
                    match op {
                        1 => {
                            p.w = a.i().unwrap_or(1).max(1);
                            p.h = a.i().unwrap_or(1).max(1);
                        }
                        2 => {
                            p.anchor = Rect { x: a.i().unwrap_or(0), y: a.i().unwrap_or(0), w: a.i().unwrap_or(1), h: a.i().unwrap_or(1) };
                        }
                        3 => p.anchor_edge = a.u().unwrap_or(0),
                        4 => p.gravity = a.u().unwrap_or(0),
                        5 => p.adjust = a.u().unwrap_or(0),
                        6 => {
                            p.off_x = a.i().unwrap_or(0);
                            p.off_y = a.i().unwrap_or(0);
                        }
                        _ => {}
                    }
                }
            }
            ("xdg_surface", 0) => {
                if let Some(x) = self.clients[ci].xdg(id) {
                    let sid = x.surface;
                    if let Some(s) = self.clients[ci].surface(sid) {
                        s.xdg = 0;
                    }
                }
                self.destroy(ci, id);
            }
            ("xdg_surface", 1) => {
                let Some(tid) = a.u() else { return };
                self.get_toplevel(ci, id, tid);
            }
            ("xdg_surface", 2) => {
                let (Some(pid), Some(parent), Some(pos)) = (a.u(), a.u(), a.u()) else { return };
                self.get_popup(ci, id, pid, parent, pos);
            }
            ("xdg_surface", 3) => {
                let (Some(x), Some(y), Some(w), Some(h)) = (a.i(), a.i(), a.i(), a.i()) else { return };
                if w > 0
                    && h > 0
                    && let Some(xs) = self.clients[ci].xdg(id)
                {
                    xs.pending_geom = Some(Rect { x, y, w, h });
                }
            }
            ("xdg_surface", 4) => {
                if let Some(xs) = self.clients[ci].xdg(id) {
                    xs.configured = true;
                }
            }
            ("toplevel", 0) => {
                if let Some(t) = self.clients[ci].toplevel(id) {
                    if let Some(w) = t.win.take() {
                        let _ = wire::destroy(self.ep, w.id);
                    }
                    let xdg = t.xdg;
                    if let Some(x) = self.clients[ci].xdg(xdg) {
                        x.role = 0;
                    }
                }
                if self.active.is_some_and(|(c, t)| c == ci && t == id) {
                    self.active = None;
                }
                self.destroy(ci, id);
            }
            ("toplevel", 2) => {
                let Some(title) = a.s() else { return };
                if let Some(t) = self.clients[ci].toplevel(id) {
                    t.title = String::from_utf8_lossy(&title[..title.len().min(wire::MAX_TITLE * 2)]).into_owned();
                    if let Some(w) = t.win.as_ref() {
                        let _ = w.set_title(t.title.as_bytes());
                    }
                }
            }
            ("toplevel", 3) => {
                let Some(app) = a.s() else { return };
                if let Some(t) = self.clients[ci].toplevel(id) {
                    t.app_id = String::from_utf8_lossy(&app[..app.len().min(64)]).into_owned();
                }
            }
            ("toplevel", 8) => {
                let (Some(w), Some(h)) = (a.i(), a.i()) else { return };
                if let Some(t) = self.clients[ci].toplevel(id) {
                    t.min = (w.max(0), h.max(0));
                }
            }
            ("toplevel", 9..=12) => {
                // (un)set_maximized / (un)set_fullscreen: the window keeps its D-AWMI size
                let max = op == 9 || op == 11;
                if let Some(t) = self.clients[ci].toplevel(id) {
                    t.maximized = max;
                }
                self.configure_toplevel(ci, id, None);
            }
            ("toplevel", _) => {} // parent, menu, move, resize, max size, minimize
            ("popup", 0) => {
                self.popup_gone(ci, id, false);
                self.destroy(ci, id);
            }
            ("popup", 1) => {
                if let Some(p) = self.clients[ci].popup(id) {
                    p.grab = true;
                }
                let sid = self.popup_surface(ci, id);
                if let Some(s) = sid {
                    self.set_kbd_focus(Some((ci, s)));
                }
            }
            ("popup", 2) => {
                let (Some(pos), Some(token)) = (a.u(), a.u()) else { return };
                let p = match self.clients[ci].kind(pos) {
                    Some(Obj::Positioner(p)) => p.clone(),
                    _ => return,
                };
                if let Some(pp) = self.clients[ci].popup(id) {
                    pp.pos = p;
                }
                self.place_popup(ci, id);
                let mut v = Vec::new();
                put_u(&mut v, token);
                self.clients[ci].ev(id, 2, &v);
                self.configure_popup(ci, id);
            }
            ("deco_manager", 0) => self.destroy(ci, id),
            ("deco_manager", 1) => {
                let (Some(did), Some(tid)) = (a.u(), a.u()) else { return };
                let c = &mut self.clients[ci];
                if c.insert(did, Obj::Decoration, 1) {
                    let mut v = Vec::new();
                    put_u(&mut v, 2); // server side: D-AWMI draws the frame
                    c.ev(did, 0, &v);
                    if let Some(t) = c.toplevel(tid) {
                        t.deco = did;
                    }
                }
            }
            ("decoration", 0) => self.destroy(ci, id),
            ("decoration", 1 | 2) => {
                let mut v = Vec::new();
                put_u(&mut v, 2);
                self.clients[ci].ev(id, 0, &v);
            }
            _ => {}
        }
    }

    fn bind(&mut self, ci: usize, name: u32, ver: u32, nid: u32) {
        let Some(&(_, _, max)) = GLOBALS.iter().find(|g| g.0 == name) else { return };
        let ver = ver.clamp(1, max);
        let (ow, oh) = (self.out_w, self.out_h);
        let c = &mut self.clients[ci];
        let obj = match name {
            G_COMPOSITOR => Obj::Compositor,
            G_SUBCOMPOSITOR => Obj::Subcompositor,
            G_SHM => Obj::Shm,
            G_SEAT => Obj::Seat,
            G_OUTPUT => Obj::Output,
            G_DDM => Obj::DataDeviceManager,
            G_XDG => Obj::XdgWmBase,
            G_DECO => Obj::DecoManager,
            _ => return,
        };
        if !c.insert(nid, obj, ver) {
            return;
        }
        match name {
            G_SHM => {
                c.ev(nid, 0, &0u32.to_le_bytes()); // ARGB8888
                c.ev(nid, 0, &1u32.to_le_bytes()); // XRGB8888
            }
            G_SEAT => {
                c.ev(nid, 0, &3u32.to_le_bytes()); // pointer | keyboard
                if ver >= 2 {
                    let mut v = Vec::new();
                    put_s(&mut v, b"seat0");
                    c.ev(nid, 1, &v);
                }
            }
            G_OUTPUT => {
                c.outputs.push(nid);
                let mut g = Vec::new();
                put_i(&mut g, 0);
                put_i(&mut g, 0);
                put_i(&mut g, ow * 254 / 960); // physical size for ~96 dpi
                put_i(&mut g, oh * 254 / 960);
                put_i(&mut g, 0); // subpixel unknown
                put_s(&mut g, b"D-OS");
                put_s(&mut g, b"D-AWMI");
                put_i(&mut g, 0); // transform normal
                c.ev(nid, 0, &g);
                let mut m = Vec::new();
                put_u(&mut m, 3); // current | preferred
                put_i(&mut m, ow);
                put_i(&mut m, oh);
                put_i(&mut m, 60_000);
                c.ev(nid, 1, &m);
                if ver >= 2 {
                    c.ev(nid, 3, &1u32.to_le_bytes()); // scale
                    c.ev(nid, 2, &[]); // done
                }
            }
            _ => {}
        }
    }

    fn destroy(&mut self, ci: usize, id: u32) {
        let c = &mut self.clients[ci];
        if id >= SERVER_ID_BASE {
            c.objs.remove(&id);
            return;
        }
        if c.objs.remove(&id).is_some() {
            c.ev(1, 1, &id.to_le_bytes()); // wl_display.delete_id
        }
    }

    // ---- surfaces -----------------------------------------------------------------------------

    fn commit(&mut self, ci: usize, sid: u32) {
        let c = &mut self.clients[ci];
        let Some(s) = c.surface(sid) else { return };
        let st = core::mem::take(&mut s.pending);
        s.pending.scale = st.scale.max(1);
        s.scale = st.scale.max(1);
        if st.input.is_some() {
            s.input = st.input.clone();
        }
        let now = sys::clock_ns();
        for cb in &st.frames {
            s.frames.push((*cb, now));
        }
        let role = s.role;
        let xdg = s.xdg;
        let subs = s.subs.clone();
        let mut geom_changed = false;
        // Pending subsurface positions apply with the parent's commit.
        for sub in subs {
            let ssid = match c.kind(sub) {
                Some(Obj::Surface(ss)) => match ss.role {
                    Role::Sub(n) => n,
                    _ => continue,
                },
                _ => continue,
            };
            if let Some((Obj::Subsurface(ss), _)) = c.objs.get_mut(&ssid)
                && let Some((x, y)) = ss.pending_pos.take()
            {
                if ss.x != x || ss.y != y {
                    geom_changed = true;
                }
                ss.x = x;
                ss.y = y;
            }
        }
        // The window geometry applies with the commit too.
        if xdg != 0
            && let Some(x) = c.xdg(xdg)
            && let Some(g) = x.pending_geom.take()
        {
            if x.geom != Some(g) {
                geom_changed = true;
            }
            x.geom = Some(g);
        }
        let mut damage = st.damage;
        if st.attached {
            match st.buffer {
                Some(0) | None => {
                    if let Some(s) = c.surface(sid) {
                        if s.mapped {
                            geom_changed = true;
                        }
                        s.px.clear();
                        s.w = 0;
                        s.h = 0;
                        s.mapped = false;
                    }
                }
                Some(bid) => {
                    let buf = match c.kind(bid) {
                        Some(Obj::Buffer(b)) => *b,
                        _ => return,
                    };
                    let full = {
                        let s = c.surface(sid).expect("surface");
                        s.w != buf.w || s.h != buf.h || !s.mapped || s.alpha != buf.alpha
                    };
                    if full {
                        geom_changed = true;
                        damage = Rect { x: 0, y: 0, w: buf.w, h: buf.h };
                    }
                    let d = damage.clip(buf.w, buf.h);
                    copy_buffer(c, sid, &buf, d);
                    if let Some(s) = c.surface(sid) {
                        s.mapped = true;
                        s.alpha = buf.alpha;
                    }
                    c.ev(bid, 0, &[]); // wl_buffer.release: we have our copy
                }
            }
        }
        match role {
            Role::Toplevel(tid) => {
                self.ensure_window(ci, tid);
                if geom_changed {
                    self.mark_dirty(ci, tid, None);
                } else if damage.w > 0 && damage.h > 0 {
                    let top_xdg = self.clients[ci].toplevel(tid).map(|t| t.xdg);
                    let win_dmg = top_xdg
                        .and_then(|tx| surface_window_origin(&self.clients[ci], sid, tx))
                        .map(|(ox, oy)| Rect { x: ox + damage.x, y: oy + damage.y, w: damage.w, h: damage.h });
                    self.mark_dirty(ci, tid, win_dmg);
                }
            }
            Role::None if xdg != 0 => {
                // An xdg_surface with no role yet: nothing to show.
            }
            _ => {
                if geom_changed {
                    self.redraw_tree_of(ci, sid);
                } else if damage.w > 0 && damage.h > 0
                    && let Some((tid, _)) = self.toplevel_of(ci, sid)
                {
                    let top_xdg = self.clients[ci].toplevel(tid).map(|t| t.xdg);
                    let win_dmg = top_xdg
                        .and_then(|tx| surface_window_origin(&self.clients[ci], sid, tx))
                        .map(|(ox, oy)| Rect { x: ox + damage.x, y: oy + damage.y, w: damage.w, h: damage.h });
                    self.mark_dirty(ci, tid, win_dmg);
                }
            }
        }
    }

    /// Mark the window that shows surface `sid` (a subsurface or popup somewhere below a toplevel)
    /// fully dirty so it is composited on the next frame.
    fn redraw_tree_of(&mut self, ci: usize, sid: u32) {
        if let Some((tid, _)) = self.toplevel_of(ci, sid) {
            self.mark_dirty(ci, tid, None);
        }
    }

    /// The toplevel (id) and its surface for any surface in its tree.
    fn toplevel_of(&self, ci: usize, mut sid: u32) -> Option<(u32, u32)> {
        let c = &self.clients[ci];
        for _ in 0..64 {
            let s = match c.kind(sid) {
                Some(Obj::Surface(s)) => s,
                _ => return None,
            };
            match s.role {
                Role::Toplevel(t) => return Some((t, sid)),
                Role::Sub(n) => match c.kind(n) {
                    Some(Obj::Subsurface(ss)) => sid = ss.parent,
                    _ => return None,
                },
                Role::Popup(p) => match c.kind(p) {
                    Some(Obj::Popup(pp)) => match c.kind(pp.parent) {
                        Some(Obj::XdgSurface(x)) => sid = x.surface,
                        _ => return None,
                    },
                    _ => return None,
                },
                _ => return None,
            }
        }
        None
    }

    fn unmap_surface(&mut self, ci: usize, sid: u32) {
        let role = self.clients[ci].surface(sid).map(|s| s.role);
        if let Some(Role::Sub(n)) = role {
            let parent = match self.clients[ci].kind(n) {
                Some(Obj::Subsurface(ss)) => Some(ss.parent),
                _ => None,
            };
            if let Some(p) = parent {
                if let Some(ps) = self.clients[ci].surface(p) {
                    ps.subs.retain(|&x| x != sid);
                }
                self.redraw_tree_of(ci, p);
            }
        }
        if self.kbd_focus == Some((ci, sid)) {
            self.kbd_focus = None;
        }
        if self.ptr_focus == Some((ci, sid)) {
            self.ptr_focus = None;
        }
    }

    // ---- toplevels and windows ----------------------------------------------------------------

    fn get_toplevel(&mut self, ci: usize, xid: u32, tid: u32) {
        let c = &mut self.clients[ci];
        let Some(x) = c.xdg(xid) else { return };
        if x.role != 0 {
            return;
        }
        x.role = tid;
        let sid = x.surface;
        if let Some(s) = c.surface(sid) {
            if s.role != Role::None {
                return;
            }
            s.role = Role::Toplevel(tid);
        }
        c.insert(
            tid,
            Obj::Toplevel(Box::new(Toplevel {
                xdg: xid,
                title: String::from("Linux App"),
                app_id: String::new(),
                win: None,
                back: Vec::new(),
                dirty: Rect::default(),
                in_flight: false,
                in_flight_since: 0,
                cfg: (0, 0),
                activated: false,
                maximized: false,
                min: (0, 0),
                deco: 0,
            })),
            3,
        );
        let init_sz = if self.ep != 0 {
            ((self.out_w - 160).clamp(640, 1120), (self.out_h - 140).clamp(480, 680))
        } else {
            (0, 0)
        };
        self.configure_toplevel(ci, tid, Some(init_sz));
    }

    /// Send xdg_toplevel.configure (size `size`, or the last one) + xdg_surface.configure.
    fn configure_toplevel(&mut self, ci: usize, tid: u32, size: Option<(i32, i32)>) {
        let s = self.serial();
        let c = &mut self.clients[ci];
        let Some(t) = c.toplevel(tid) else { return };
        if let Some(sz) = size {
            t.cfg = sz;
        }
        let (w, h) = t.cfg;
        let mut states = Vec::new();
        if t.maximized {
            states.push(1);
        }
        if t.activated {
            states.push(4);
        }
        let xdg = t.xdg;
        let mut v = Vec::new();
        put_i(&mut v, w);
        put_i(&mut v, h);
        put_arr(&mut v, &states);
        c.ev(tid, 0, &v);
        c.ev(xdg, 0, &s.to_le_bytes());
    }

    /// The D-AWMI window of a toplevel, made at its first buffer.
    fn ensure_window(&mut self, ci: usize, tid: u32) {
        let ep = self.ep;
        let (ow, oh) = (self.out_w, self.out_h);
        let c = &mut self.clients[ci];
        let Some(t) = c.toplevel(tid) else { return };
        if t.win.is_some() || ep == 0 {
            return;
        }
        let xdg = t.xdg;
        let title = t.title.clone();
        let Some(x) = c.xdg(xdg) else { return };
        let sid = x.surface;
        let geom = x.geom;
        let Some(s) = c.surface(sid) else { return };
        if !s.mapped {
            return;
        }
        let g = geom.unwrap_or(Rect { x: 0, y: 0, w: s.w, h: s.h });
        let (w, h) = (g.w.clamp(64, (ow - 16).max(320)) as u32, g.h.clamp(48, (oh - 64).max(240)) as u32);
        let Ok(win) = Window::new(ep, w, h, wire::FLAGS_DEFAULT, title.as_bytes()) else { return };
        let (aw, ah) = (win.width as i32, win.height as i32);
        if let Some(t) = self.clients[ci].toplevel(tid) {
            t.win = Some(win);
            t.dirty = Rect { x: 0, y: 0, w: aw, h: ah };
            t.in_flight = false;
            t.in_flight_since = 0;
        }
        if aw != g.w || ah != g.h {
            self.configure_toplevel(ci, tid, Some((aw, ah)));
        }
    }

    /// Accumulate window-local damage (`None` = whole window) on toplevel `tid`.
    fn mark_dirty(&mut self, ci: usize, tid: u32, damage: Option<Rect>) {
        let Some(t) = self.clients[ci].toplevel(tid) else { return };
        let Some(w) = t.win.as_ref() else { return };
        let (ww, wh) = (w.width as i32, w.height as i32);
        let add = match damage {
            Some(r) => r.clip(ww, wh),
            None => Rect { x: 0, y: 0, w: ww, h: wh },
        };
        if add.w > 0 && add.h > 0 {
            t.dirty = t.dirty.union(add);
        }
    }

    /// Composite and commit every dirty toplevel whose previous D-AWMI frame has finished.
    fn present_dirty(&mut self) {
        let now = sys::clock_ns();
        for ci in 0..self.clients.len() {
            let ready: Vec<u32> = self.clients[ci]
                .objs
                .iter()
                .filter_map(|(&id, (o, _))| {
                    let Obj::Toplevel(t) = o else { return None };
                    if t.win.is_none() || t.dirty.w <= 0 || t.dirty.h <= 0 {
                        return None;
                    }
                    if t.in_flight && now.saturating_sub(t.in_flight_since) < IN_FLIGHT_TIMEOUT_NS {
                        return None;
                    }
                    Some(id)
                })
                .collect();
            for tid in ready {
                self.composite_toplevel(ci, tid, now);
            }
        }
    }

    /// Composite toplevel `tid`'s accumulated damage into its private backbuffer, blit only the
    /// finished dirty rows into the shared D-AWMI window buffer, and commit once.
    fn composite_toplevel(&mut self, ci: usize, tid: u32, now: u64) {
        let c = &mut self.clients[ci];
        let Some(t) = c.toplevel(tid) else { return };
        let xdg = t.xdg;
        let dirty = core::mem::take(&mut t.dirty);
        let Some(mut win) = t.win.take() else { return };
        let mut back = core::mem::take(&mut t.back);
        let (x, sid) = match c.kind(xdg) {
            Some(Obj::XdgSurface(x)) => (x.geom, x.surface),
            _ => {
                if let Some(t) = c.toplevel(tid) {
                    t.win = Some(win);
                    t.back = back;
                }
                return;
            }
        };
        let (sw, sh) = match c.kind(sid) {
            Some(Obj::Surface(s)) => (s.w, s.h),
            _ => (0, 0),
        };
        let g = x.unwrap_or(Rect { x: 0, y: 0, w: sw, h: sh });
        let (ww, wh) = (win.width as i32, win.height as i32);
        let need = (ww.max(0) as usize) * (wh.max(0) as usize);
        let resized_back = back.len() != need;
        if resized_back {
            back.clear();
            back.resize(need, 0xFF20_2020);
        }
        let area = if resized_back { Rect { x: 0, y: 0, w: ww, h: wh } } else { dirty.clip(ww, wh) };
        let mut committed = false;
        if area.w > 0 && area.h > 0 && need > 0 {
            fill_u32(&mut back, ww, area, 0xFF20_2020);
            draw_surface(c, sid, -g.x, -g.y, &mut back, ww, wh, area, 0);
            // Popups of this toplevel's tree, in creation order.
            let popups: Vec<u32> = c.objs.iter().filter_map(|(&id, (o, _))| matches!(o, Obj::Popup(_)).then_some(id)).collect();
            for p in popups {
                if let Some((ox, oy, ps)) = popup_origin(c, p, xdg)
                    && let Some(Obj::Surface(_)) = c.kind(ps)
                {
                    draw_surface(c, ps, ox - g.x, oy - g.y, &mut back, ww, wh, area, 0);
                }
            }
            blit_back_to_front(&back, win.pixels(), ww, area);
            committed = win.commit(&[(area.x, area.y, area.w as u32, area.h as u32)]).is_ok();
        }
        if let Some(t) = self.clients[ci].toplevel(tid) {
            t.win = Some(win);
            t.back = back;
            if committed {
                t.in_flight = true;
                t.in_flight_since = now;
            }
        }
    }

    // ---- popups -------------------------------------------------------------------------------

    fn get_popup(&mut self, ci: usize, xid: u32, pid: u32, parent: u32, pos: u32) {
        let c = &mut self.clients[ci];
        let p = match c.kind(pos) {
            Some(Obj::Positioner(p)) => p.clone(),
            _ => return,
        };
        if c.xdg(parent).is_none() {
            return; // popups without a parent are not shown here
        }
        let Some(x) = c.xdg(xid) else { return };
        if x.role != 0 {
            return;
        }
        x.role = pid;
        let sid = x.surface;
        if let Some(s) = c.surface(sid) {
            if s.role != Role::None {
                return;
            }
            s.role = Role::Popup(pid);
        }
        c.insert(pid, Obj::Popup(Popup { xdg: xid, parent, pos: p, x: 0, y: 0, grab: false }), 3);
        self.place_popup(ci, pid);
        self.configure_popup(ci, pid);
    }

    /// Position a popup per its positioner, kept inside its toplevel's window.
    fn place_popup(&mut self, ci: usize, pid: u32) {
        let c = &mut self.clients[ci];
        let Some(pp) = c.popup(pid) else { return };
        let (pos, parent) = (pp.pos.clone(), pp.parent);
        // The parent's absolute origin (in its toplevel's window-geometry space) and the window size.
        let (px, py, bounds) = popup_parent_origin(c, parent);
        let a = pos.anchor;
        let (ax, ay) = match pos.anchor_edge {
            1 => (a.x + a.w / 2, a.y),
            2 => (a.x + a.w / 2, a.y + a.h),
            3 => (a.x, a.y + a.h / 2),
            4 => (a.x + a.w, a.y + a.h / 2),
            5 => (a.x, a.y),
            6 => (a.x, a.y + a.h),
            7 => (a.x + a.w, a.y),
            8 => (a.x + a.w, a.y + a.h),
            _ => (a.x + a.w / 2, a.y + a.h / 2),
        };
        let place = |gravity: u32, ax: i32, ay: i32| -> (i32, i32) {
            let (w, h) = (pos.w, pos.h);
            match gravity {
                1 => (ax - w / 2, ay - h),
                2 => (ax - w / 2, ay),
                3 => (ax - w, ay - h / 2),
                4 => (ax, ay - h / 2),
                5 => (ax - w, ay - h),
                6 => (ax - w, ay),
                7 => (ax, ay - h),
                8 => (ax, ay),
                _ => (ax - w / 2, ay - h / 2),
            }
        };
        let (mut x, mut y) = place(pos.gravity, ax + pos.off_x, ay + pos.off_y);
        // Constraints (bounds in the parent's coordinates): flip, then slide, then resize.
        if let Some(b) = bounds {
            let (bx0, by0, bx1, by1) = (b.x - px, b.y - py, b.x - px + b.w, b.y - py + b.h);
            if pos.adjust & 8 != 0 && (y + pos.h > by1 || y < by0) {
                // flip_y: anchor and gravity mirrored vertically
                let flip = |e: u32| match e {
                    1 => 2,
                    2 => 1,
                    5 => 6,
                    6 => 5,
                    7 => 8,
                    8 => 7,
                    o => o,
                };
                let a2 = match flip(pos.anchor_edge) {
                    1 => a.y,
                    2 | 6 | 8 => a.y + a.h,
                    5 | 7 => a.y,
                    _ => ay,
                };
                let (_, fy) = place(flip(pos.gravity), ax, a2 - pos.off_y);
                if fy >= by0 && fy + pos.h <= by1 {
                    y = fy;
                }
            }
            if pos.adjust & 4 != 0 && (x + pos.w > bx1 || x < bx0) {
                let flip = |e: u32| match e {
                    3 => 4,
                    4 => 3,
                    5 => 7,
                    7 => 5,
                    6 => 8,
                    8 => 6,
                    o => o,
                };
                let a2 = match flip(pos.anchor_edge) {
                    3 | 5 | 6 => a.x,
                    4 | 7 | 8 => a.x + a.w,
                    _ => ax,
                };
                let (fx, _) = place(flip(pos.gravity), a2 - pos.off_x, ay);
                if fx >= bx0 && fx + pos.w <= bx1 {
                    x = fx;
                }
            }
            if pos.adjust & 1 != 0 {
                x = x.min(bx1 - pos.w).max(bx0);
            }
            if pos.adjust & 2 != 0 {
                y = y.min(by1 - pos.h).max(by0);
            }
        }
        if let Some(pp) = c.popup(pid) {
            pp.x = x;
            pp.y = y;
        }
    }

    fn configure_popup(&mut self, ci: usize, pid: u32) {
        let s = self.serial();
        let c = &mut self.clients[ci];
        let Some(pp) = c.popup(pid) else { return };
        let (x, y, w, h, xdg) = (pp.x, pp.y, pp.pos.w, pp.pos.h, pp.xdg);
        let mut v = Vec::new();
        put_i(&mut v, x);
        put_i(&mut v, y);
        put_i(&mut v, w);
        put_i(&mut v, h);
        c.ev(pid, 0, &v);
        c.ev(xdg, 0, &s.to_le_bytes());
    }

    fn popup_surface(&self, ci: usize, pid: u32) -> Option<u32> {
        let c = &self.clients[ci];
        let Some(Obj::Popup(p)) = c.kind(pid) else { return None };
        match c.kind(p.xdg) {
            Some(Obj::XdgSurface(x)) => Some(x.surface),
            _ => None,
        }
    }

    /// A popup was destroyed or dismissed: redraw, give the keyboard back.
    fn popup_gone(&mut self, ci: usize, pid: u32, done: bool) {
        let sid = self.popup_surface(ci, pid);
        let parent = match self.clients[ci].kind(pid) {
            Some(Obj::Popup(p)) => Some(p.parent),
            _ => None,
        };
        if done {
            self.clients[ci].ev(pid, 1, &[]); // popup_done
        }
        if let Some(s) = sid
            && let Some(sf) = self.clients[ci].surface(s)
        {
            sf.role = Role::None;
            sf.mapped = false;
        }
        if let Some(px) = parent {
            let psurf = match self.clients[ci].kind(px) {
                Some(Obj::XdgSurface(x)) => Some(x.surface),
                _ => None,
            };
            if let Some(ps) = psurf {
                if sid.is_some() && self.kbd_focus.map(|(c, s)| (c, Some(s))) == Some((ci, sid)) {
                    self.set_kbd_focus(Some((ci, ps)));
                }
                self.redraw_tree_of(ci, ps);
            }
        }
    }

    /// Dismiss every grabbing popup (a click outside them).
    fn dismiss_popups(&mut self, ci: usize, except_surface: Option<u32>) {
        let ids: Vec<u32> = self.clients[ci].objs.iter().filter_map(|(&id, (o, _))| matches!(o, Obj::Popup(p) if p.grab).then_some(id)).collect();
        for p in ids.into_iter().rev() {
            if except_surface.is_some() && self.popup_surface(ci, p) == except_surface {
                continue;
            }
            self.popup_gone(ci, p, true);
            if let Some(Obj::Popup(pp)) = self.clients[ci].objs.get_mut(&p).map(|(o, _)| o) {
                pp.grab = false;
            }
        }
    }

    // ---- input --------------------------------------------------------------------------------

    fn toplevel_by_window(&self, window: u32) -> Option<(usize, u32)> {
        for (ci, c) in self.clients.iter().enumerate() {
            for (&id, (o, _)) in &c.objs {
                if let Obj::Toplevel(t) = o
                    && t.win.as_ref().is_some_and(|w| w.id == window)
                {
                    return Some((ci, id));
                }
            }
        }
        None
    }

    fn set_kbd_focus(&mut self, to: Option<(usize, u32)>) {
        if self.kbd_focus == to {
            return;
        }
        if let Some((ci, sid)) = self.kbd_focus
            && ci < self.clients.len()
        {
            let s = self.serial();
            let c = &mut self.clients[ci];
            for k in c.keyboards.clone() {
                let mut v = Vec::new();
                put_u(&mut v, s);
                put_u(&mut v, sid);
                c.ev(k, 2, &v);
            }
        }
        self.kbd_focus = to;
        if let Some((ci, sid)) = to {
            let s = self.serial();
            let mods = self.mods_sent;
            let c = &mut self.clients[ci];
            for k in c.keyboards.clone() {
                let mut v = Vec::new();
                put_u(&mut v, s);
                put_u(&mut v, sid);
                put_arr(&mut v, &[]);
                c.ev(k, 1, &v);
                let mut m = Vec::new();
                put_u(&mut m, s);
                for x in [mods, 0, 0, 0] {
                    put_u(&mut m, x);
                }
                c.ev(k, 4, &m);
            }
            self.offer_clipboard(ci);
        }
    }

    fn key(&mut self, k: u32) {
        let Some((ci, _)) = self.kbd_focus else { return };
        let Some((code, mods, pressed)) = xkb::translate(k) else { return };
        let s = self.serial();
        let t = now_ms();
        if mods != self.mods_sent {
            self.mods_sent = mods;
            let c = &mut self.clients[ci];
            for kb in c.keyboards.clone() {
                let mut m = Vec::new();
                put_u(&mut m, s);
                for x in [mods, 0, 0, 0] {
                    put_u(&mut m, x);
                }
                c.ev(kb, 4, &m);
            }
        }
        let c = &mut self.clients[ci];
        for kb in c.keyboards.clone() {
            let mut v = Vec::new();
            put_u(&mut v, s);
            put_u(&mut v, t);
            put_u(&mut v, code);
            put_u(&mut v, u32::from(pressed));
            c.ev(kb, 3, &v);
            if pressed && k & libd::proto::key::RELEASE == 0 {
                // D-OS reports presses (and repeats); a release follows each so clients see
                // complete key strokes.
                let mut r = Vec::new();
                put_u(&mut r, s.wrapping_add(1));
                put_u(&mut r, t);
                put_u(&mut r, code);
                put_u(&mut r, 0);
                c.ev(kb, 3, &r);
            }
        }
    }

    /// The surface under window point (x, y) of toplevel `tid`: (surface, local x, local y).
    fn hit(&self, ci: usize, tid: u32, x: i32, y: i32) -> Option<(u32, i32, i32)> {
        let c = &self.clients[ci];
        let Some(Obj::Toplevel(t)) = c.kind(tid) else { return None };
        let Some(Obj::XdgSurface(xs)) = c.kind(t.xdg) else { return None };
        let (sw, sh) = match c.kind(xs.surface) {
            Some(Obj::Surface(s)) => (s.w, s.h),
            _ => (0, 0),
        };
        let g = xs.geom.unwrap_or(Rect { x: 0, y: 0, w: sw, h: sh });
        let (gx, gy) = (x + g.x, y + g.y);
        // Popups first (last created on top).
        let popups: Vec<u32> = c.objs.iter().filter_map(|(&id, (o, _))| matches!(o, Obj::Popup(_)).then_some(id)).collect();
        for p in popups.into_iter().rev() {
            if let Some((ox, oy, ps)) = popup_origin(c, p, t.xdg)
                && let Some(h) = hit_surface(c, ps, gx - ox, gy - oy, 0)
            {
                return Some(h);
            }
        }
        hit_surface(c, xs.surface, gx, gy, 0)
    }

    fn pointer(&mut self, window: u32, kind: u32, x: i32, y: i32, buttons: u8, wheel: i8) {
        let Some((ci, tid)) = self.toplevel_by_window(window) else { return };
        let target = self.hit(ci, tid, x, y);
        let t = now_ms();
        // Enter / leave.
        let new_focus = target.map(|(s, _, _)| (ci, s));
        if new_focus != self.ptr_focus && (self.ptr_buttons == 0 || self.ptr_focus.is_none()) {
            if let Some((oc, os)) = self.ptr_focus
                && oc < self.clients.len()
            {
                let s = self.serial();
                let c = &mut self.clients[oc];
                for p in c.pointers.clone() {
                    let mut v = Vec::new();
                    put_u(&mut v, s);
                    put_u(&mut v, os);
                    c.ev(p, 1, &v);
                    if c.version(p) >= 5 {
                        c.ev(p, 5, &[]);
                    }
                }
            }
            self.ptr_focus = new_focus;
            if let Some((_, sx, sy)) = target
                && let Some((nc, ns)) = new_focus
            {
                let s = self.serial();
                let c = &mut self.clients[nc];
                for p in c.pointers.clone() {
                    let mut v = Vec::new();
                    put_u(&mut v, s);
                    put_u(&mut v, ns);
                    put_u(&mut v, fixed(sx));
                    put_u(&mut v, fixed(sy));
                    c.ev(p, 0, &v);
                }
            }
        }
        let Some((fc, fsurf)) = self.ptr_focus else {
            if kind == wire::PTR_BUTTON && buttons != 0 {
                self.dismiss_popups(ci, None);
            }
            self.ptr_buttons = buttons;
            return;
        };
        // Local coordinates on the focused surface (also while a button is held outside it).
        let (lx, ly) = match target {
            Some((s, sx, sy)) if s == fsurf => (sx, sy),
            _ => surface_local(&self.clients[fc], fsurf, tid, x, y).unwrap_or((x, y)),
        };
        match kind {
            wire::PTR_MOVE => {
                let c = &mut self.clients[fc];
                for p in c.pointers.clone() {
                    let mut v = Vec::new();
                    put_u(&mut v, t);
                    put_u(&mut v, fixed(lx));
                    put_u(&mut v, fixed(ly));
                    c.ev(p, 2, &v);
                }
            }
            wire::PTR_BUTTON => {
                let changed = buttons ^ self.ptr_buttons;
                if changed & buttons != 0 {
                    // A press outside every grabbing popup dismisses them.
                    let on_popup = target.is_some_and(|(s, _, _)| self.surface_is_popup(fc, s));
                    if !on_popup {
                        self.dismiss_popups(fc, None);
                    }
                }
                for (bit, code) in [(1u8, BTN_LEFT), (2, BTN_RIGHT), (4, BTN_MIDDLE)] {
                    if changed & bit == 0 {
                        continue;
                    }
                    let s = self.serial();
                    let c = &mut self.clients[fc];
                    for p in c.pointers.clone() {
                        let mut v = Vec::new();
                        put_u(&mut v, s);
                        put_u(&mut v, t);
                        put_u(&mut v, code);
                        put_u(&mut v, u32::from(buttons & bit != 0));
                        c.ev(p, 3, &v);
                    }
                }
            }
            wire::PTR_WHEEL if wheel != 0 => {
                let c = &mut self.clients[fc];
                for p in c.pointers.clone() {
                    let ver = c.version(p);
                    if ver >= 5 {
                        let mut src = Vec::new();
                        put_u(&mut src, 0); // wheel
                        c.ev(p, 6, &src);
                        let mut d = Vec::new();
                        put_u(&mut d, 0); // vertical
                        put_i(&mut d, -i32::from(wheel));
                        c.ev(p, 8, &d);
                    }
                    let mut v = Vec::new();
                    put_u(&mut v, t);
                    put_u(&mut v, 0);
                    put_u(&mut v, fixed(-15 * i32::from(wheel)));
                    c.ev(p, 4, &v);
                }
            }
            _ => {}
        }
        self.ptr_buttons = buttons;
        let c = &mut self.clients[fc];
        for p in c.pointers.clone() {
            if c.version(p) >= 5 {
                c.ev(p, 5, &[]); // frame
            }
        }
    }

    fn surface_is_popup(&self, ci: usize, mut sid: u32) -> bool {
        let c = &self.clients[ci];
        for _ in 0..32 {
            match c.kind(sid) {
                Some(Obj::Surface(s)) => match s.role {
                    Role::Popup(_) => return true,
                    Role::Sub(n) => match c.kind(n) {
                        Some(Obj::Subsurface(ss)) => sid = ss.parent,
                        _ => return false,
                    },
                    _ => return false,
                },
                _ => return false,
            }
        }
        false
    }

    fn awmi_events(&mut self) {
        if self.ep == 0 {
            return;
        }
        let mut pending_move: Option<(u32, i32, i32, u8)> = None;
        while let Ok(Some(ev)) = wire::next_event(self.ep, 0) {
            if let Event::Pointer { window, kind: wire::PTR_MOVE, x, y, buttons, .. } = ev {
                if let Some((pw, px, py, pb)) = pending_move
                    && (pw != window || pb != buttons)
                {
                    self.pointer(pw, wire::PTR_MOVE, px, py, pb, 0);
                }
                pending_move = Some((window, x, y, buttons));
                continue;
            }
            if let Some((pw, px, py, pb)) = pending_move.take() {
                self.pointer(pw, wire::PTR_MOVE, px, py, pb, 0);
            }
            match ev {
                Event::Session { width, height, .. } if width >= 320 && height >= 240 => {
                    self.out_w = width as i32;
                    self.out_h = height as i32;
                }
                Event::Configure { window, state, width, height } => {
                    let Some((ci, tid)) = self.toplevel_by_window(window) else { continue };
                    let mut resized = false;
                    if let Some(t) = self.clients[ci].toplevel(tid) {
                        if let Some(w) = t.win.as_mut()
                            && (w.width != width || w.height != height)
                            && w.resize(width, height).is_ok()
                        {
                            resized = true;
                        }
                        t.maximized = state & wire::STATE_MAXIMIZED != 0;
                        t.activated = state & wire::STATE_FOCUSED != 0 || t.activated;
                    }
                    self.configure_toplevel(ci, tid, Some((width as i32, height as i32)));
                    if resized {
                        self.mark_dirty(ci, tid, None);
                    }
                }
                Event::Focus { window, focused } => {
                    let Some((ci, tid)) = self.toplevel_by_window(window) else { continue };
                    if let Some(t) = self.clients[ci].toplevel(tid) {
                        t.activated = focused;
                    }
                    self.configure_toplevel(ci, tid, None);
                    let root = self.clients[ci].toplevel(tid).map(|t| t.xdg).and_then(|x| self.clients[ci].xdg(x).map(|x| x.surface));
                    if focused {
                        self.active = Some((ci, tid));
                        if let Some(r) = root {
                            self.set_kbd_focus(Some((ci, r)));
                        }
                    } else if self.active == Some((ci, tid)) {
                        self.active = None;
                        self.dismiss_popups(ci, None);
                        self.set_kbd_focus(None);
                    }
                }
                Event::Close { window } => {
                    if let Some((ci, tid)) = self.toplevel_by_window(window) {
                        self.clients[ci].ev(tid, 1, &[]); // xdg_toplevel.close
                    }
                }
                Event::Key { window, key } => {
                    if self.kbd_focus.is_none()
                        && let Some((ci, tid)) = self.toplevel_by_window(window)
                    {
                        let root = self.clients[ci].toplevel(tid).map(|t| t.xdg).and_then(|x| self.clients[ci].xdg(x).map(|x| x.surface));
                        if let Some(r) = root {
                            self.set_kbd_focus(Some((ci, r)));
                        }
                    }
                    self.key(key);
                }
                Event::Pointer { window, kind, x, y, buttons, wheel } => self.pointer(window, kind, x, y, buttons, wheel),
                Event::FrameDone { window, .. } => {
                    let Some((ci, tid)) = self.toplevel_by_window(window) else { continue };
                    if let Some(t) = self.clients[ci].toplevel(tid) {
                        t.in_flight = false;
                    }
                    let root = self.clients[ci].toplevel(tid).map(|t| t.xdg).and_then(|x| self.clients[ci].xdg(x).map(|x| x.surface));
                    if let Some(r) = root {
                        let mut tree = Vec::new();
                        collect_tree(&self.clients[ci], r, &mut tree, 0);
                        let popups: Vec<u32> = self.clients[ci].objs.iter().filter_map(|(&id, (o, _))| matches!(o, Obj::Popup(_)).then_some(id)).collect();
                        for p in popups {
                            if let Some(ps) = self.popup_surface(ci, p) {
                                collect_tree(&self.clients[ci], ps, &mut tree, 0);
                            }
                        }
                        let c = &mut self.clients[ci];
                        for s in tree {
                            let cbs: Vec<u32> = c.surface(s).map(|sf| sf.frames.drain(..).map(|(cb, _)| cb).collect()).unwrap_or_default();
                            for cb in cbs {
                                fire_callback(c, cb);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if let Some((pw, px, py, pb)) = pending_move {
            self.pointer(pw, wire::PTR_MOVE, px, py, pb, 0);
        }
    }

    // ---- clipboard ----------------------------------------------------------------------------

    fn set_selection(&mut self, ci: usize, src: u32) {
        let c = &mut self.clients[ci];
        if src == 0 {
            c.selection = None;
            return;
        }
        let mime = match c.kind(src) {
            Some(Obj::DataSource(d)) => d.mimes.iter().find(|m| TEXT_MIMES.contains(&m.as_slice())).cloned(),
            _ => return,
        };
        c.selection = Some(src);
        let Some(mime) = mime else { return };
        // Ask the source for its text through a pipe; the compositor reads it.
        let pipe = Rc::new(RefCell::new(Pipe { buf: VecDeque::new(), readers: 1, writers: 1, seq: 0, cap: 64 * 1024 }));
        let w = Open::simple(Kind::PipeWrite(pipe.clone())).file_ref();
        let mut v = Vec::new();
        put_s(&mut v, &mime);
        c.ev(src, 1, &v); // wl_data_source.send(mime, fd)
        c.outfds.push(w);
        self.copying.push((pipe, Vec::new()));
    }

    fn progress_copies(&mut self) {
        let ep = self.ep;
        self.copying.retain_mut(|(p, acc)| {
            let mut g = p.borrow_mut();
            acc.extend(g.buf.drain(..));
            g.seq += 1;
            if acc.len() > 16 * 1024 {
                acc.truncate(16 * 1024);
            }
            if g.writers == 0 {
                if !acc.is_empty() {
                    let _ = wire::clipboard_set(ep, acc);
                }
                return false;
            }
            true
        });
    }

    /// Offer the D-OS clipboard to client `ci` (it just got the keyboard focus).
    fn offer_clipboard(&mut self, ci: usize) {
        let c = &mut self.clients[ci];
        if c.devices.is_empty() || c.selection.is_some() {
            return;
        }
        for d in c.devices.clone() {
            let oid = c.new_server_id();
            if !c.insert(oid, Obj::DataOffer, 3) {
                return;
            }
            c.ev(d, 0, &oid.to_le_bytes()); // data_offer(new id)
            for m in &TEXT_MIMES[..3] {
                let mut v = Vec::new();
                put_s(&mut v, m);
                c.ev(oid, 0, &v);
            }
            c.ev(d, 5, &oid.to_le_bytes()); // selection(offer)
        }
    }
}

fn obj_tag(o: &Obj) -> &'static str {
    match o {
        Obj::Display => "display",
        Obj::Registry => "registry",
        Obj::Callback => "callback",
        Obj::Compositor => "compositor",
        Obj::Subcompositor => "subcompositor",
        Obj::Shm => "shm",
        Obj::Pool(_) => "pool",
        Obj::Buffer(_) => "buffer",
        Obj::Surface(_) => "surface",
        Obj::Region(_) => "region",
        Obj::Subsurface(_) => "subsurface",
        Obj::Output => "output",
        Obj::Seat => "seat",
        Obj::Pointer => "pointer",
        Obj::Keyboard => "keyboard",
        Obj::Touch => "touch",
        Obj::DataDeviceManager => "ddm",
        Obj::DataDevice => "device",
        Obj::DataSource(_) => "source",
        Obj::DataOffer => "offer",
        Obj::XdgWmBase => "xdg_wm_base",
        Obj::Positioner(_) => "positioner",
        Obj::XdgSurface(_) => "xdg_surface",
        Obj::Toplevel(_) => "toplevel",
        Obj::Popup(_) => "popup",
        Obj::DecoManager => "deco_manager",
        Obj::Decoration => "decoration",
    }
}

fn fire_callback(c: &mut Client, cb: u32) {
    if c.objs.remove(&cb).is_some() {
        c.ev(cb, 0, &now_ms().to_le_bytes());
        c.ev(1, 1, &cb.to_le_bytes());
    }
}

fn region_rects(r: &[(bool, Rect)]) -> Vec<Rect> {
    // Additive rectangles only (subtractions are rare for input regions): a conservative union.
    r.iter().filter(|(add, _)| *add).map(|(_, rc)| *rc).collect()
}

/// Copy the damaged part of buffer `buf` into surface `sid`'s committed content.
fn copy_buffer(c: &mut Client, sid: u32, buf: &Buffer, d: Rect) {
    enum Source {
        Mapped(Rc<PoolMap>),
        Mem(Rc<RefCell<MemFile>>),
        File(FileRef),
    }
    let src = match c.objs.get_mut(&buf.pool) {
        Some((Obj::Pool(p), _)) => match &p.back {
            PoolBack::Mem(m) => {
                let (vmo, cap) = {
                    let g = m.borrow();
                    (g.vmo, g.cap)
                };
                let valid = p.cached.as_ref().is_some_and(|cm| cm.vmo == vmo && cm.cap == cap);
                if !valid {
                    p.cached = None;
                    if cap > 0 && let Ok(map) = libd::Mapping::of_ro(vmo, cap) {
                        p.cached = Some(Rc::new(PoolMap { vmo, cap, map }));
                    }
                }
                match &p.cached {
                    Some(cm) => Some(Source::Mapped(Rc::clone(cm))),
                    None => Some(Source::Mem(m.clone())),
                }
            }
            PoolBack::File(f) => Some(Source::File(f.clone())),
        },
        _ => None,
    };
    let Some(s) = c.surface(sid) else { return };
    let (w, h) = (buf.w as usize, buf.h as usize);
    if s.w != buf.w || s.h != buf.h {
        s.px.clear();
        s.px.resize(w * h, 0xFF00_0000);
        s.w = buf.w;
        s.h = buf.h;
    }
    let Some(src) = src else { return };
    if d.w <= 0 || d.h <= 0 {
        return;
    }
    let stride = buf.stride as u64;
    let alpha_mask = if buf.alpha { 0 } else { 0xFF00_0000 };
    if let Source::Mapped(cm) = &src {
        let bytes = cm.map.bytes();
        let row_bytes = (d.w as usize) * 4;
        for y in d.y as usize..(d.y + d.h) as usize {
            let off = (buf.offset + (y as u64) * stride + (d.x as u64) * 4) as usize;
            let Some(end) = off.checked_add(row_bytes) else { return };
            if end > bytes.len() {
                return;
            }
            let dst = &mut s.px[y * w + d.x as usize..y * w + d.x as usize + d.w as usize];
            let chunks = bytes[off..end].as_chunks::<4>().0;
            if alpha_mask == 0 {
                for (dp, sp) in dst.iter_mut().zip(chunks) {
                    *dp = u32::from_le_bytes(*sp);
                }
            } else {
                for (dp, sp) in dst.iter_mut().zip(chunks) {
                    *dp = u32::from_le_bytes(*sp) | alpha_mask;
                }
            }
        }
        return;
    }
    let mut row = alloc::vec![0u8; (d.w as usize) * 4];
    let read = |off: u64, out: &mut [u8]| -> bool {
        match &src {
            Source::Mem(m) => {
                let g = m.borrow();
                off + out.len() as u64 <= g.cap && sys::vmo_read(g.vmo, off, out) == 0
            }
            Source::File(f) => {
                let mut at = 0usize;
                let mut ok = true;
                while at < out.len() {
                    match super::fs::read_at(f, off + at as u64, &mut out[at..]) {
                        Ok(0) | Err(_) => {
                            ok = false;
                            break;
                        }
                        Ok(n) => at += n,
                    }
                }
                ok
            }
            Source::Mapped(_) => false,
        }
    };
    for y in d.y as usize..(d.y + d.h) as usize {
        let off = buf.offset + (y as u64) * stride + (d.x as u64) * 4;
        if !read(off, &mut row) {
            return;
        }
        for (k, px) in row.as_chunks::<4>().0.iter().enumerate() {
            s.px[y * w + d.x as usize + k] = u32::from_le_bytes(*px) | alpha_mask;
        }
    }
}

fn fill_u32(back: &mut [u32], ww: i32, r: Rect, color: u32) {
    let stride = ww as usize;
    let x0 = r.x as usize;
    let x1 = (r.x + r.w) as usize;
    for y in r.y as usize..(r.y + r.h) as usize {
        let row = y * stride;
        if row + x1 <= back.len() {
            back[row + x0..row + x1].fill(color);
        }
    }
}

fn blit_back_to_front(back: &[u32], dst: &mut [u8], ww: i32, area: Rect) {
    let stride = ww as usize;
    let x0 = area.x as usize;
    let w = area.w as usize;
    for y in area.y as usize..(area.y + area.h) as usize {
        let s0 = y * stride + x0;
        let s1 = s0 + w;
        let d0 = s0 * 4;
        let d1 = s1 * 4;
        if s1 <= back.len() && d1 <= dst.len() {
            // SAFETY: `[u32]` has no uninitialized padding bytes and little-endian XRGB8888
            // matches the byte layout expected by D-AWMI.
            let src_bytes = unsafe { core::slice::from_raw_parts(back[s0..s1].as_ptr().cast::<u8>(), w * 4) };
            dst[d0..d1].copy_from_slice(src_bytes);
        }
    }
}

/// Draw surface `sid` (and its subsurfaces) with its origin at window point (ox, oy), clipped
/// to `clip`, into the private XRGB8888 backbuffer `back`.
#[allow(clippy::too_many_arguments)]
fn draw_surface(c: &Client, sid: u32, ox: i32, oy: i32, back: &mut [u32], ww: i32, wh: i32, clip: Rect, depth: u32) {
    if depth > 16 {
        return;
    }
    let Some(Obj::Surface(s)) = c.kind(sid) else { return };
    if s.mapped && s.w > 0 && s.h > 0 {
        let x0 = ox.max(0).max(clip.x);
        let y0 = oy.max(0).max(clip.y);
        let x1 = (ox + s.w).min(ww).min(clip.x + clip.w);
        let y1 = (oy + s.h).min(wh).min(clip.y + clip.h);
        if x0 < x1 && y0 < y1 {
            let stride = ww as usize;
            let sw = s.w as usize;
            let len = (x1 - x0) as usize;
            if !s.alpha {
                for y in y0..y1 {
                    let sy = (y - oy) as usize;
                    let d0 = (y as usize) * stride + (x0 as usize);
                    let s0 = sy * sw + ((x0 - ox) as usize);
                    if d0 + len <= back.len() && s0 + len <= s.px.len() {
                        back[d0..d0 + len].copy_from_slice(&s.px[s0..s0 + len]);
                    }
                }
            } else {
                for y in y0..y1 {
                    let sy = (y - oy) as usize;
                    let drow = (y as usize) * stride;
                    let srow = sy * sw;
                    for x in x0..x1 {
                        let sp = s.px[srow + (x - ox) as usize];
                        let a = sp >> 24;
                        if a == 0 {
                            continue;
                        }
                        let idx = drow + (x as usize);
                        if idx >= back.len() {
                            continue;
                        }
                        if a == 0xFF {
                            back[idx] = sp;
                        } else {
                            // Premultiplied ARGB over the backbuffer.
                            let d = back[idx];
                            let inv = 255 - a;
                            let r = (((sp >> 16) & 0xFF) + (((d >> 16) & 0xFF) * inv) / 255).min(255);
                            let g = (((sp >> 8) & 0xFF) + (((d >> 8) & 0xFF) * inv) / 255).min(255);
                            let b = ((sp & 0xFF) + ((d & 0xFF) * inv) / 255).min(255);
                            back[idx] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
                        }
                    }
                }
            }
        }
    }
    for &sub in &s.subs {
        let Some(Obj::Surface(ss)) = c.kind(sub) else { continue };
        let Role::Sub(n) = ss.role else { continue };
        let Some(Obj::Subsurface(info)) = c.kind(n) else { continue };
        draw_surface(c, sub, ox + info.x, oy + info.y, back, ww, wh, clip, depth + 1);
    }
}

/// Window-local origin `(ox, oy)` of surface `sid` inside the toplevel whose `xdg_surface` is `top_xdg`.
fn surface_window_origin(c: &Client, sid: u32, top_xdg: u32) -> Option<(i32, i32)> {
    let Some(Obj::XdgSurface(tx)) = c.kind(top_xdg) else { return None };
    let (sw, sh) = match c.kind(tx.surface) {
        Some(Obj::Surface(s)) => (s.w, s.h),
        _ => (0, 0),
    };
    let tg = tx.geom.unwrap_or(Rect { x: 0, y: 0, w: sw, h: sh });
    let mut ox = 0i32;
    let mut oy = 0i32;
    let mut cur = sid;
    for _ in 0..32 {
        if cur == tx.surface {
            return Some((ox - tg.x, oy - tg.y));
        }
        let Some(Obj::Surface(s)) = c.kind(cur) else { return None };
        match s.role {
            Role::Sub(n) => {
                let Some(Obj::Subsurface(info)) = c.kind(n) else { return None };
                ox += info.x;
                oy += info.y;
                cur = info.parent;
            }
            Role::Popup(p) => {
                let (px, py, _) = popup_origin(c, p, top_xdg)?;
                return Some((ox + px - tg.x, oy + py - tg.y));
            }
            _ => return None,
        }
    }
    None
}

/// Surface under (x, y) in `sid`'s coordinates (subsurfaces above), with local coordinates.
fn hit_surface(c: &Client, sid: u32, x: i32, y: i32, depth: u32) -> Option<(u32, i32, i32)> {
    if depth > 16 {
        return None;
    }
    let Some(Obj::Surface(s)) = c.kind(sid) else { return None };
    for &sub in s.subs.iter().rev() {
        let Some(Obj::Surface(ss)) = c.kind(sub) else { continue };
        let Role::Sub(n) = ss.role else { continue };
        let Some(Obj::Subsurface(info)) = c.kind(n) else { continue };
        if let Some(h) = hit_surface(c, sub, x - info.x, y - info.y, depth + 1) {
            return Some(h);
        }
    }
    if !s.mapped || x < 0 || y < 0 || x >= s.w || y >= s.h {
        return None;
    }
    if let Some(r) = &s.input
        && !r.iter().any(|rc| rc.contains(x, y))
    {
        return None;
    }
    Some((sid, x, y))
}

/// Local coordinates of window point (x, y) on surface `sid` of toplevel `tid` (for a drag that
/// left the surface).
fn surface_local(c: &Client, sid: u32, tid: u32, x: i32, y: i32) -> Option<(i32, i32)> {
    let Some(Obj::Toplevel(t)) = c.kind(tid) else { return None };
    let Some(Obj::XdgSurface(xs)) = c.kind(t.xdg) else { return None };
    let g = xs.geom.unwrap_or_default();
    let (mut ax, mut ay) = (x + g.x, y + g.y);
    let mut cur = sid;
    for _ in 0..32 {
        if cur == xs.surface {
            return Some((ax, ay));
        }
        let Some(Obj::Surface(s)) = c.kind(cur) else { return None };
        match s.role {
            Role::Sub(n) => {
                let Some(Obj::Subsurface(info)) = c.kind(n) else { return None };
                ax -= info.x;
                ay -= info.y;
                cur = info.parent;
            }
            Role::Popup(p) => {
                let (ox, oy, _) = popup_origin(c, p, t.xdg)?;
                return Some((x + g.x - ox, y + g.y - oy));
            }
            _ => return None,
        }
    }
    None
}

/// The origin of xdg surface `parent`'s surface in its toplevel's surface coordinates, and the
/// toplevel's window geometry (the bounds popups are kept in).
fn popup_parent_origin(c: &Client, parent: u32) -> (i32, i32, Option<Rect>) {
    let mut x = 0;
    let mut y = 0;
    let mut cur = parent;
    for _ in 0..16 {
        let Some(Obj::XdgSurface(xs)) = c.kind(cur) else { return (x, y, None) };
        let g = xs.geom.unwrap_or_default();
        match c.kind(xs.role) {
            Some(Obj::Toplevel(_)) => {
                let (sw, sh) = match c.kind(xs.surface) {
                    Some(Obj::Surface(s)) => (s.w, s.h),
                    _ => (0, 0),
                };
                let tg = xs.geom.unwrap_or(Rect { x: 0, y: 0, w: sw, h: sh });
                return (x + g.x, y + g.y, Some(tg));
            }
            Some(Obj::Popup(p)) => {
                // A popup of a popup: its position is relative to the parent popup's geometry.
                x += p.x - g.x + g.x;
                y += p.y - g.y + g.y;
                cur = p.parent;
            }
            _ => return (x, y, None),
        }
    }
    (x, y, None)
}

/// Where popup `pid`'s surface origin is, in toplevel surface coordinates (only if it belongs
/// to the tree of toplevel xdg surface `top_xdg`).
fn popup_origin(c: &Client, pid: u32, top_xdg: u32) -> Option<(i32, i32, u32)> {
    let Some(Obj::Popup(p)) = c.kind(pid) else { return None };
    let Some(Obj::XdgSurface(own)) = c.kind(p.xdg) else { return None };
    // Find the toplevel of the chain.
    let mut cur = p.parent;
    for _ in 0..16 {
        let Some(Obj::XdgSurface(xs)) = c.kind(cur) else { return None };
        match c.kind(xs.role) {
            Some(Obj::Toplevel(_)) => {
                if cur != top_xdg {
                    return None;
                }
                break;
            }
            Some(Obj::Popup(pp)) => cur = pp.parent,
            _ => return None,
        }
    }
    let (px, py, _) = popup_parent_origin(c, p.parent);
    let og = own.geom.unwrap_or_default();
    let Some(Obj::Surface(s)) = c.kind(own.surface) else { return None };
    if !s.mapped {
        return None;
    }
    Some((px + p.x - og.x, py + p.y - og.y, own.surface))
}

fn collect_tree(c: &Client, sid: u32, out: &mut Vec<u32>, depth: u32) {
    if depth > 16 {
        return;
    }
    out.push(sid);
    if let Some(Obj::Surface(s)) = c.kind(sid) {
        for &sub in &s.subs {
            collect_tree(c, sub, out, depth + 1);
        }
    }
}
