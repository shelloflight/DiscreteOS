//! Linux Wayland compositor bridge (`wayland-0`) onto D-AWMI (`awmi.window`).
//!
//! Speaks the real binary Wayland wire protocol over `AF_UNIX` (`/run/user/1000/wayland-0`),
//! translating `wl_compositor`, `wl_shm`/`wl_shm_pool`/`wl_buffer`, `wl_surface`, `xdg_wm_base`,
//! `xdg_surface`, `xdg_toplevel`, and `wl_seat` (`wl_keyboard`/`wl_pointer`) directly onto
//! `libd::awmi::Window` (with an offscreen pixel buffer fallback in headless test runs).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use libd::awmi::{self as wire, Event, Window};
use libd::proto::key;
use libd::sys::{self, Handle};

const WL_DISPLAY_ID: u32 = 1;

// Advertised global numeric names.
const GLOBAL_COMPOSITOR: u32 = 1;
const GLOBAL_SHM: u32 = 2;
const GLOBAL_XDG_WM_BASE: u32 = 3;
const GLOBAL_SEAT: u32 = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ObjKind {
    Display,
    Registry,
    Compositor,
    Shm,
    ShmPool,
    Buffer,
    Surface,
    XdgWmBase,
    XdgSurface,
    XdgToplevel,
    Seat,
    Keyboard,
    Pointer,
    Callback,
}

struct ShmPool {
    id: u32,
    vmo: Handle,
    size: usize,
}

impl Drop for ShmPool {
    fn drop(&mut self) {
        if self.vmo != 0 {
            sys::handle_close(self.vmo);
        }
    }
}

#[derive(Clone, Copy)]
struct ShmBuffer {
    id: u32,
    pool_id: u32,
    offset: usize,
    width: u32,
    height: u32,
    stride: u32,
    _format: u32,
}

struct WlSurface {
    id: u32,
    attached_buf: u32,
    frame_cb: u32,
    title: String,
    width: u32,
    height: u32,
    awmi_win: Option<Window>,
    pixels: Vec<u32>,
    commits: u32,
}

struct XdgSurface {
    id: u32,
    surface_id: u32,
    toplevel_id: u32,
}

pub struct WaylandConn {
    ep: Handle,
    objects: Vec<(u32, ObjKind)>,
    pools: Vec<ShmPool>,
    buffers: Vec<ShmBuffer>,
    surfaces: Vec<WlSurface>,
    xdg_surfaces: Vec<XdgSurface>,
    keyboard_id: u32,
    pointer_id: u32,
    serial: u32,
    in_buf: Vec<u8>,
    in_fds: VecDeque<Handle>,
    out_buf: VecDeque<u8>,
}

impl Drop for WaylandConn {
    fn drop(&mut self) {
        while let Some(h) = self.in_fds.pop_front() {
            if h != 0 {
                sys::handle_close(h);
            }
        }
    }
}

impl WaylandConn {
    pub fn new() -> Self {
        Self {
            ep: wire::window_endpoint(),
            objects: vec![(WL_DISPLAY_ID, ObjKind::Display)],
            pools: Vec::new(),
            buffers: Vec::new(),
            surfaces: Vec::new(),
            xdg_surfaces: Vec::new(),
            keyboard_id: 0,
            pointer_id: 0,
            serial: 1,
            in_buf: Vec::new(),
            in_fds: VecDeque::new(),
            out_buf: VecDeque::new(),
        }
    }

    fn next_serial(&mut self) -> u32 {
        let s = self.serial;
        self.serial = self.serial.wrapping_add(1).max(1);
        s
    }

    fn set_obj(&mut self, id: u32, kind: ObjKind) {
        if let Some((_, k)) = self.objects.iter_mut().find(|(oid, _)| *oid == id) {
            *k = kind;
        } else {
            self.objects.push((id, kind));
        }
    }

    fn obj_kind(&self, id: u32) -> Option<ObjKind> {
        self.objects.iter().find(|(oid, _)| *oid == id).map(|(_, k)| *k)
    }

    fn push_event(&mut self, obj_id: u32, opcode: u16, payload: &[u8]) {
        let total = 8 + payload.len();
        let word1 = ((total as u32) << 16) | u32::from(opcode);
        self.out_buf.extend(obj_id.to_le_bytes());
        self.out_buf.extend(word1.to_le_bytes());
        self.out_buf.extend(payload.iter().copied());
    }

    fn push_string(buf: &mut Vec<u8>, s: &[u8]) {
        let len_with_nul = (s.len() + 1) as u32;
        buf.extend_from_slice(&len_with_nul.to_le_bytes());
        buf.extend_from_slice(s);
        buf.push(0);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    }

    fn read_u32(b: &[u8], off: usize) -> Option<u32> {
        let s = b.get(off..off + 4)?;
        Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn read_string(b: &[u8], off: usize) -> Option<(&[u8], usize)> {
        let len = Self::read_u32(b, off)? as usize;
        if len == 0 || off + 4 + len > b.len() {
            return None;
        }
        let s = &b[off + 4..off + 4 + len - 1];
        let padded = (len + 3) & !3;
        Some((s, off + 4 + padded))
    }

    /// Feed raw bytes and any `SCM_RIGHTS` duplicated VMO handles from `sendmsg` / `write`.
    pub fn write_client(&mut self, data: &[u8], fds: &[Handle]) {
        self.in_buf.extend_from_slice(data);
        for &h in fds {
            self.in_fds.push_back(h);
        }
        self.process_messages();
    }

    pub fn poll_readable(&mut self) -> bool {
        self.pump_awmi_events();
        !self.out_buf.is_empty()
    }

    pub fn read_server(&mut self, out: &mut [u8]) -> usize {
        self.pump_awmi_events();
        let n = out.len().min(self.out_buf.len());
        for slot in &mut out[..n] {
            *slot = self.out_buf.pop_front().unwrap_or(0);
        }
        n
    }

    fn pump_awmi_events(&mut self) {
        if self.ep == 0 {
            return;
        }
        while let Ok(Some(ev)) = wire::next_event(self.ep, 0) {
            match ev {
                Event::Close { window } => {
                    if let Some(sid) = self
                        .surfaces
                        .iter()
                        .find(|s| s.awmi_win.as_ref().is_some_and(|w| w.id == window))
                        .map(|s| s.id)
                        && let Some(tid) = self
                            .xdg_surfaces
                            .iter()
                            .find(|x| x.surface_id == sid)
                            .map(|x| x.toplevel_id)
                        && tid != 0
                    {
                        // xdg_toplevel.close (opcode 1)
                        self.push_event(tid, 1, &[]);
                    }
                }
                Event::Key { key: k, .. } if self.keyboard_id != 0 => {
                    let ser = self.next_serial();
                    let time_ms = (sys::clock_ns() / 1_000_000) as u32;
                    let state = u32::from((k & key::RELEASE) == 0);
                    let code = k & 0xFF;
                    let mut p = Vec::with_capacity(16);
                    p.extend_from_slice(&ser.to_le_bytes());
                    p.extend_from_slice(&time_ms.to_le_bytes());
                    p.extend_from_slice(&code.to_le_bytes());
                    p.extend_from_slice(&state.to_le_bytes());
                    self.push_event(self.keyboard_id, 3, &p); // wl_keyboard.key
                }
                Event::Pointer { kind, buttons, x, y, .. } if self.pointer_id != 0 => {
                    let time_ms = (sys::clock_ns() / 1_000_000) as u32;
                    match kind {
                        wire::PTR_MOVE => {
                            let mut p = Vec::with_capacity(12);
                            p.extend_from_slice(&time_ms.to_le_bytes());
                            p.extend_from_slice(&(x << 8).to_le_bytes());
                            p.extend_from_slice(&(y << 8).to_le_bytes());
                            self.push_event(self.pointer_id, 2, &p); // wl_pointer.motion
                        }
                        wire::PTR_BUTTON => {
                            let ser = self.next_serial();
                            let mut p = Vec::with_capacity(16);
                            p.extend_from_slice(&ser.to_le_bytes());
                            p.extend_from_slice(&time_ms.to_le_bytes());
                            p.extend_from_slice(&0x110u32.to_le_bytes()); // BTN_LEFT
                            p.extend_from_slice(&u32::from((buttons & 1) != 0).to_le_bytes());
                            self.push_event(self.pointer_id, 3, &p); // wl_pointer.button
                        }
                        _ => {}
                    }
                    self.push_event(self.pointer_id, 5, &[]); // wl_pointer.frame
                }
                _ => {}
            }
        }
    }

    fn process_messages(&mut self) {
        while self.in_buf.len() >= 8 {
            let obj_id = Self::read_u32(&self.in_buf, 0).unwrap_or(0);
            let word1 = Self::read_u32(&self.in_buf, 4).unwrap_or(0);
            let size = (word1 >> 16) as usize;
            let opcode = (word1 & 0xFFFF) as u16;
            if !(8..=65536).contains(&size) {
                self.in_buf.clear();
                break;
            }
            if self.in_buf.len() < size {
                break;
            }
            let payload: Vec<u8> = self.in_buf[8..size].to_vec();
            self.in_buf.drain(..size);
            self.dispatch(obj_id, opcode, &payload);
        }
    }

    fn dispatch(&mut self, obj_id: u32, opcode: u16, payload: &[u8]) {
        let Some(kind) = self.obj_kind(obj_id) else {
            return;
        };
        match (kind, opcode) {
            // wl_display.sync(callback: new_id)
            (ObjKind::Display, 0) => {
                if let Some(cb) = Self::read_u32(payload, 0) {
                    self.set_obj(cb, ObjKind::Callback);
                    let ser = self.next_serial();
                    self.push_event(cb, 0, &ser.to_le_bytes()); // wl_callback.done
                    self.push_event(WL_DISPLAY_ID, 1, &cb.to_le_bytes()); // wl_display.delete_id
                }
            }
            // wl_display.get_registry(registry: new_id)
            (ObjKind::Display, 1) => {
                if let Some(reg) = Self::read_u32(payload, 0) {
                    self.set_obj(reg, ObjKind::Registry);
                    for &(name, iface, ver) in &[
                        (GLOBAL_COMPOSITOR, b"wl_compositor" as &[u8], 4u32),
                        (GLOBAL_SHM, b"wl_shm", 1u32),
                        (GLOBAL_XDG_WM_BASE, b"xdg_wm_base", 2u32),
                        (GLOBAL_SEAT, b"wl_seat", 5u32),
                    ] {
                        let mut ev = Vec::new();
                        ev.extend_from_slice(&name.to_le_bytes());
                        Self::push_string(&mut ev, iface);
                        ev.extend_from_slice(&ver.to_le_bytes());
                        self.push_event(reg, 0, &ev); // wl_registry.global
                    }
                }
            }
            // wl_registry.bind(name: u32, iface: string, version: u32, id: new_id)
            (ObjKind::Registry, 0) => {
                if let Some(name) = Self::read_u32(payload, 0)
                    && let Some((_, next)) = Self::read_string(payload, 4)
                    && let Some(new_id) = Self::read_u32(payload, next + 4)
                {
                    match name {
                        GLOBAL_COMPOSITOR => self.set_obj(new_id, ObjKind::Compositor),
                        GLOBAL_SHM => {
                            self.set_obj(new_id, ObjKind::Shm);
                            self.push_event(new_id, 0, &0u32.to_le_bytes()); // ARGB8888
                            self.push_event(new_id, 0, &1u32.to_le_bytes()); // XRGB8888
                        }
                        GLOBAL_XDG_WM_BASE => self.set_obj(new_id, ObjKind::XdgWmBase),
                        GLOBAL_SEAT => {
                            self.set_obj(new_id, ObjKind::Seat);
                            self.push_event(new_id, 0, &3u32.to_le_bytes()); // POINTER | KEYBOARD
                        }
                        _ => {}
                    }
                }
            }
            // wl_compositor.create_surface(id: new_id)
            (ObjKind::Compositor, 0) => {
                if let Some(sid) = Self::read_u32(payload, 0) {
                    self.set_obj(sid, ObjKind::Surface);
                    self.surfaces.push(WlSurface {
                        id: sid,
                        attached_buf: 0,
                        frame_cb: 0,
                        title: String::from("Linux Wayland App"),
                        width: 320,
                        height: 240,
                        awmi_win: None,
                        pixels: Vec::new(),
                        commits: 0,
                    });
                }
            }
            // wl_shm.create_pool(id: new_id, size: i32) + fd via SCM_RIGHTS
            (ObjKind::Shm, 0) => {
                if let (Some(pid), Some(sz)) = (Self::read_u32(payload, 0), Self::read_u32(payload, 4)) {
                    let vmo = self.in_fds.pop_front().unwrap_or(0);
                    self.set_obj(pid, ObjKind::ShmPool);
                    self.pools.push(ShmPool { id: pid, vmo, size: sz as usize });
                }
            }
            // wl_shm_pool.create_buffer(id, offset, width, height, stride, format)
            (ObjKind::ShmPool, 0) => {
                if let (Some(bid), Some(off), Some(w), Some(h), Some(stride), Some(fmt)) = (
                    Self::read_u32(payload, 0),
                    Self::read_u32(payload, 4),
                    Self::read_u32(payload, 8),
                    Self::read_u32(payload, 12),
                    Self::read_u32(payload, 16),
                    Self::read_u32(payload, 20),
                ) {
                    self.set_obj(bid, ObjKind::Buffer);
                    self.buffers.push(ShmBuffer {
                        id: bid,
                        pool_id: obj_id,
                        offset: off as usize,
                        width: w,
                        height: h,
                        stride,
                        _format: fmt,
                    });
                }
            }
            (ObjKind::ShmPool, 1) => {
                self.pools.retain(|p| p.id != obj_id);
            }
            (ObjKind::ShmPool, 2) => {
                if let Some(sz) = Self::read_u32(payload, 0)
                    && let Some(p) = self.pools.iter_mut().find(|p| p.id == obj_id)
                {
                    p.size = sz as usize;
                }
            }
            (ObjKind::Buffer, 0) => {
                self.buffers.retain(|b| b.id != obj_id);
            }
            // wl_surface.attach(buffer, x, y)
            (ObjKind::Surface, 1) => {
                if let Some(bid) = Self::read_u32(payload, 0)
                    && let Some(s) = self.surfaces.iter_mut().find(|s| s.id == obj_id)
                {
                    s.attached_buf = bid;
                }
            }
            // wl_surface.frame(callback)
            (ObjKind::Surface, 3) => {
                if let Some(cb) = Self::read_u32(payload, 0) {
                    self.set_obj(cb, ObjKind::Callback);
                    if let Some(s) = self.surfaces.iter_mut().find(|s| s.id == obj_id) {
                        s.frame_cb = cb;
                    }
                }
            }
            // wl_surface.commit()
            (ObjKind::Surface, 6) => {
                let (buf_id, frame_cb) = match self.surfaces.iter_mut().find(|s| s.id == obj_id) {
                    Some(s) => {
                        s.commits += 1;
                        let cb = s.frame_cb;
                        s.frame_cb = 0;
                        (s.attached_buf, cb)
                    }
                    None => (0, 0),
                };
                if buf_id != 0
                    && let Some(buf) = self.buffers.iter().copied().find(|b| b.id == buf_id)
                    && let Some(pool) = self.pools.iter().find(|p| p.id == buf.pool_id)
                {
                    let row_bytes = (buf.width as usize).saturating_mul(4);
                    let total_bytes = (buf.stride as usize).saturating_mul(buf.height as usize);
                    if pool.vmo != 0 && total_bytes > 0 && total_bytes <= (32 << 20) {
                        let mut raw = vec![0u8; total_bytes];
                        if sys::vmo_read(pool.vmo, buf.offset as u64, &mut raw) == 0
                            && let Some(surf) = self.surfaces.iter_mut().find(|s| s.id == obj_id)
                        {
                            surf.width = buf.width;
                            surf.height = buf.height;
                            let px_n = (buf.width as usize).saturating_mul(buf.height as usize);
                            surf.pixels.resize(px_n, 0);
                            for y in 0..buf.height as usize {
                                let soff = y * (buf.stride as usize);
                                if soff + row_bytes <= raw.len() {
                                    for x in 0..buf.width as usize {
                                        let o = soff + x * 4;
                                        let px = u32::from_le_bytes([raw[o], raw[o + 1], raw[o + 2], 0xFF]);
                                        surf.pixels[y * (buf.width as usize) + x] = px;
                                    }
                                }
                            }
                            if let Some(aw) = surf.awmi_win.as_mut() {
                                if aw.width != buf.width || aw.height != buf.height {
                                    let _ = aw.resize(buf.width, buf.height);
                                }
                                let (aw_w, aw_h) = (aw.width, aw.height);
                                let cw = aw_w.min(buf.width) as usize;
                                let ch = aw_h.min(buf.height) as usize;
                                let dst = aw.pixels();
                                for y in 0..ch {
                                    let drow = y * (aw_w as usize) * 4;
                                    let srow = y * (buf.width as usize);
                                    for x in 0..cw {
                                        let off = drow + x * 4;
                                        if off + 4 <= dst.len() {
                                            dst[off..off + 4].copy_from_slice(&surf.pixels[srow + x].to_le_bytes());
                                        }
                                    }
                                }
                                let _ = aw.commit(&[(0, 0, aw_w, aw_h)]);
                            }
                        }
                    }
                    // wl_buffer.release (opcode 0)
                    self.push_event(buf_id, 0, &[]);
                }
                if frame_cb != 0 {
                    let ms = (sys::clock_ns() / 1_000_000) as u32;
                    self.push_event(frame_cb, 0, &ms.to_le_bytes());
                    self.push_event(WL_DISPLAY_ID, 1, &frame_cb.to_le_bytes());
                }
            }
            // xdg_wm_base.get_xdg_surface(id, surface)
            (ObjKind::XdgWmBase, 2) => {
                if let (Some(xid), Some(sid)) = (Self::read_u32(payload, 0), Self::read_u32(payload, 4)) {
                    self.set_obj(xid, ObjKind::XdgSurface);
                    self.xdg_surfaces.push(XdgSurface { id: xid, surface_id: sid, toplevel_id: 0 });
                }
            }
            // xdg_surface.get_toplevel(id)
            (ObjKind::XdgSurface, 1) => {
                if let Some(tid) = Self::read_u32(payload, 0) {
                    self.set_obj(tid, ObjKind::XdgToplevel);
                    let mut sid_opt = None;
                    if let Some(xs) = self.xdg_surfaces.iter_mut().find(|x| x.id == obj_id) {
                        xs.toplevel_id = tid;
                        sid_opt = Some(xs.surface_id);
                    }
                    let (mut w, mut h) = (320u32, 240u32);
                    if let Some(sid) = sid_opt
                        && let Some(surf) = self.surfaces.iter_mut().find(|s| s.id == sid)
                        && self.ep != 0
                        && surf.awmi_win.is_none()
                        && let Ok(win) = Window::new(
                            self.ep,
                            surf.width,
                            surf.height,
                            wire::FLAGS_DEFAULT,
                            surf.title.as_bytes(),
                        )
                    {
                        w = win.width;
                        h = win.height;
                        surf.width = w;
                        surf.height = h;
                        surf.awmi_win = Some(win);
                    }
                    // xdg_toplevel.configure(width, height, states: empty array)
                    let mut tc = Vec::with_capacity(12);
                    tc.extend_from_slice(&(w as i32).to_le_bytes());
                    tc.extend_from_slice(&(h as i32).to_le_bytes());
                    tc.extend_from_slice(&0u32.to_le_bytes());
                    self.push_event(tid, 0, &tc);
                    // xdg_surface.configure(serial)
                    let ser = self.next_serial();
                    self.push_event(obj_id, 0, &ser.to_le_bytes());
                }
            }
            // xdg_toplevel.set_title(title)
            (ObjKind::XdgToplevel, 2) => {
                if let Some((title, _)) = Self::read_string(payload, 0)
                    && let Some(sid) = self
                        .xdg_surfaces
                        .iter()
                        .find(|x| x.toplevel_id == obj_id)
                        .map(|x| x.surface_id)
                    && let Some(surf) = self.surfaces.iter_mut().find(|s| s.id == sid)
                {
                    surf.title = String::from_utf8_lossy(title).into_owned();
                    if let Some(aw) = surf.awmi_win.as_ref() {
                        let _ = aw.set_title(surf.title.as_bytes());
                    }
                }
            }
            // wl_seat.get_pointer / get_keyboard
            (ObjKind::Seat, 0) => {
                if let Some(id) = Self::read_u32(payload, 0) {
                    self.set_obj(id, ObjKind::Pointer);
                    self.pointer_id = id;
                }
            }
            (ObjKind::Seat, 1) => {
                if let Some(id) = Self::read_u32(payload, 0) {
                    self.set_obj(id, ObjKind::Keyboard);
                    self.keyboard_id = id;
                }
            }
            _ => {}
        }
    }
}
