//! Win32 GUI bridge (`user32.dll` + `gdi32.dll`) onto D-AWMI (`awmi.window`).
//!
//! Each top-level Win32 `HWND` maps to a real `libd::awmi::Window` when `awmi.window` is granted
//! and a graphical session is active, or falls back cleanly to an offscreen pixel buffer in
//! headless tests so Win32 GUI + 3D rendering code can be verified deterministically in both
//! desktop and headless QEMU test runs.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::ffi::c_void;

use libd::awmi::{self as wire, Event, Window};
use libd::proto::key;
use libd::sync::Mutex;
use libd::sys::Handle;

// Win32 message constants.
pub const WM_NULL: u32 = 0x0000;
pub const WM_CREATE: u32 = 0x0001;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_SETFOCUS: u32 = 0x0007;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_QUIT: u32 = 0x0012;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_CHAR: u32 = 0x0102;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
pub const WM_MOUSEWHEEL: u32 = 0x020A;

const PM_REMOVE: u32 = 0x0001;
const CW_USEDEFAULT: i32 = i32::MIN;
const SRCCOPY: u32 = 0x00CC_0020;

const HGUI_BASE: u64 = 0x0005_0000;
const HDC_BASE: u64 = 0x0006_0000;
const HGDI_BASE: u64 = 0x0007_0000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Msg {
    pub hwnd: u64,
    pub message: u32,
    pub _pad0: u32,
    pub wparam: u64,
    pub lparam: i64,
    pub time: u32,
    pub pt: Point,
    pub _pad1: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PaintStruct {
    pub hdc: u64,
    pub f_erase: i32,
    pub rc_paint: Rect,
    pub f_restore: i32,
    pub f_inc_update: i32,
    pub rgb_reserved: [u8; 32],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WndClassExA {
    pub cb_size: u32,
    pub style: u32,
    pub lpfn_wnd_proc: u64,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: u64,
    pub h_icon: u64,
    pub h_cursor: u64,
    pub hbr_background: u64,
    pub lpsz_menu_name: *const u8,
    pub lpsz_class_name: *const u8,
    pub h_icon_sm: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WndClassA {
    pub style: u32,
    pub _pad0: u32,
    pub lpfn_wnd_proc: u64,
    pub cb_cls_extra: i32,
    pub cb_wnd_extra: i32,
    pub h_instance: u64,
    pub h_icon: u64,
    pub h_cursor: u64,
    pub hbr_background: u64,
    pub lpsz_menu_name: *const u8,
    pub lpsz_class_name: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct BitmapInfoHeader {
    pub bi_size: u32,
    pub bi_width: i32,
    pub bi_height: i32,
    pub bi_planes: u16,
    pub bi_bit_count: u16,
    pub bi_compression: u32,
    pub bi_size_image: u32,
    pub bi_x_pels_per_meter: i32,
    pub bi_y_pels_per_meter: i32,
    pub bi_clr_used: u32,
    pub bi_clr_important: u32,
}

type WndProcFn = unsafe extern "win64" fn(u64, u32, u64, i64) -> i64;

struct WndClass {
    name: String,
    wnd_proc: u64,
    bg_brush: u64,
}

struct WinObj {
    hwnd: u64,
    wnd_proc: u64,
    width: u32,
    height: u32,
    visible: bool,
    needs_paint: bool,
    awmi_win: Option<Window>,
    /// Offscreen XRGB8888 surface (copied into `awmi_win` on commit, or retained headless).
    pixels: Vec<u32>,
    title: String,
}

struct DcObj {
    hdc: u64,
    hwnd: u64,
    selected_bitmap: u64,
    selected_brush: u64,
    text_color: u32,
    bk_color: u32,
}

#[allow(dead_code)]
enum GdiObj {
    Brush { color: u32 },
    Bitmap { width: u32, height: u32, pixels: Vec<u32> },
}

struct GuiState {
    ep: Handle,
    next_id: u64,
    classes: Vec<WndClass>,
    windows: Vec<WinObj>,
    dcs: Vec<DcObj>,
    gdi_objs: Vec<(u64, GdiObj)>,
    queue: VecDeque<Msg>,
    quit: bool,
    quit_code: i32,
    prev_buttons: u8,
}

impl GuiState {
    const fn new() -> Self {
        Self {
            ep: 0,
            next_id: 1,
            classes: Vec::new(),
            windows: Vec::new(),
            dcs: Vec::new(),
            gdi_objs: Vec::new(),
            queue: VecDeque::new(),
            quit: false,
            quit_code: 0,
            prev_buttons: 0,
        }
    }

    fn alloc(&mut self, base: u64) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        base + id
    }

    fn ensure_ep(&mut self) -> Handle {
        if self.ep == 0 {
            self.ep = wire::window_endpoint();
        }
        self.ep
    }

    fn brush_color(&self, hbrush: u64) -> u32 {
        // Stock brushes 0..=5 (WHITE, LTGRAY, GRAY, DKGRAY, BLACK, NULL)
        match hbrush {
            0 => 0x00FF_FFFF,
            1 => 0x00C0_C0C0,
            2 => 0x0080_8080,
            3 => 0x0040_4040,
            4 => 0x0000_0000,
            _ => self
                .gdi_objs
                .iter()
                .find(|(h, _)| *h == hbrush)
                .map_or(0x0020_242C, |(_, o)| match o {
                    GdiObj::Brush { color } => *color,
                    GdiObj::Bitmap { .. } => 0x0020_242C,
                }),
        }
    }

    fn flush_window(w: &mut WinObj) {
        if let Some(aw) = w.awmi_win.as_mut() {
            let (aw_w, aw_h) = (aw.width, aw.height);
            let cw = aw_w.min(w.width) as usize;
            let ch = aw_h.min(w.height) as usize;
            let dst = aw.pixels();
            let dst_stride = aw_w as usize;
            let src_stride = w.width as usize;
            for y in 0..ch {
                let srow = y * src_stride;
                let drow = y * dst_stride * 4;
                for x in 0..cw {
                    let p = w.pixels[srow + x];
                    let off = drow + x * 4;
                    if off + 4 <= dst.len() {
                        dst[off..off + 4].copy_from_slice(&p.to_le_bytes());
                    }
                }
            }
            let _ = aw.commit(&[(0, 0, aw_w, aw_h)]);
        }
    }

    fn poll_awmi_events(&mut self, timeout_ns: u64) {
        let ep = self.ensure_ep();
        if ep == 0 {
            return;
        }
        let mut t = timeout_ns;
        while let Ok(Some(ev)) = wire::next_event(ep, t) {
            t = 0;
            match ev {
                Event::Close { window } => {
                    if let Some(w) = self.windows.iter().find(|w| w.awmi_win.as_ref().is_some_and(|a| a.id == window)) {
                        self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_CLOSE, ..Msg::default() });
                    }
                }
                Event::Focus { window, focused } => {
                    if let Some(w) = self.windows.iter().find(|w| w.awmi_win.as_ref().is_some_and(|a| a.id == window)) {
                        self.queue.push_back(Msg {
                            hwnd: w.hwnd,
                            message: if focused { WM_SETFOCUS } else { WM_KILLFOCUS },
                            ..Msg::default()
                        });
                    }
                }
                Event::Configure { window, width, height, .. } => {
                    if let Some(w) = self.windows.iter_mut().find(|w| w.awmi_win.as_ref().is_some_and(|a| a.id == window)) {
                        if width > 0 && height > 0 && (w.width != width || w.height != height) {
                            w.width = width;
                            w.height = height;
                            w.pixels.resize((width as usize) * (height as usize), 0xFF18_1C24);
                            if let Some(aw) = w.awmi_win.as_mut() {
                                let _ = aw.resize(width, height);
                            }
                            w.needs_paint = true;
                        }
                        let lp = ((u64::from(height) & 0xFFFF) << 16 | (u64::from(width) & 0xFFFF)) as i64;
                        self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_SIZE, lparam: lp, ..Msg::default() });
                    }
                }
                Event::Key { window, key: k } => {
                    if let Some(w) = self.windows.iter().find(|w| w.awmi_win.as_ref().is_some_and(|a| a.id == window)) {
                        let rel = (k & key::RELEASE) != 0;
                        let code = k & 0xFF;
                        let vk = map_key_to_vk(code);
                        self.queue.push_back(Msg {
                            hwnd: w.hwnd,
                            message: if rel { WM_KEYUP } else { WM_KEYDOWN },
                            wparam: u64::from(vk),
                            ..Msg::default()
                        });
                        if !rel && (0x20..0x7F).contains(&code) {
                            self.queue.push_back(Msg {
                                hwnd: w.hwnd,
                                message: WM_CHAR,
                                wparam: u64::from(code),
                                ..Msg::default()
                            });
                        }
                    }
                }
                Event::Pointer { window, kind, buttons, wheel, x, y } => {
                    if let Some(w) = self.windows.iter().find(|w| w.awmi_win.as_ref().is_some_and(|a| a.id == window)) {
                        let lp = (((y as u32 & 0xFFFF) << 16) | (x as u32 & 0xFFFF)) as i64;
                        match kind {
                            wire::PTR_MOVE => {
                                self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_MOUSEMOVE, lparam: lp, ..Msg::default() });
                            }
                            wire::PTR_BUTTON => {
                                let prev = self.prev_buttons;
                                self.prev_buttons = buttons;
                                if (buttons & 1) != 0 && (prev & 1) == 0 {
                                    self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_LBUTTONDOWN, lparam: lp, ..Msg::default() });
                                } else if (buttons & 1) == 0 && (prev & 1) != 0 {
                                    self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_LBUTTONUP, lparam: lp, ..Msg::default() });
                                }
                                if (buttons & 2) != 0 && (prev & 2) == 0 {
                                    self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_RBUTTONDOWN, lparam: lp, ..Msg::default() });
                                } else if (buttons & 2) == 0 && (prev & 2) != 0 {
                                    self.queue.push_back(Msg { hwnd: w.hwnd, message: WM_RBUTTONUP, lparam: lp, ..Msg::default() });
                                }
                            }
                            wire::PTR_WHEEL => {
                                let delta = (i32::from(wheel) * 120) as u16;
                                self.queue.push_back(Msg {
                                    hwnd: w.hwnd,
                                    message: WM_MOUSEWHEEL,
                                    wparam: u64::from(delta) << 16,
                                    lparam: lp,
                                    ..Msg::default()
                                });
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

static GUI: Mutex<GuiState> = Mutex::new(GuiState::new());

fn map_key_to_vk(code: u32) -> u32 {
    match code {
        0x0D | 0x0A => 0x0D, // VK_RETURN
        0x1B => 0x1B,        // VK_ESCAPE
        0x08 => 0x08,        // VK_BACK
        0x09 => 0x09,        // VK_TAB
        0x20 => 0x20,        // VK_SPACE
        c if (0x61..=0x7A).contains(&c) => c - 32,
        c => c & 0xFF,
    }
}

/// Convert Win32 COLORREF (`0x00BBGGRR`) to D-AWMI XRGB8888 (`0xFFRRGGBB`).
#[inline]
fn colorref_to_xrgb(c: u32) -> u32 {
    let r = c & 0xFF;
    let g = (c >> 8) & 0xFF;
    let b = (c >> 16) & 0xFF;
    0xFF00_0000 | (r << 16) | (g << 8) | b
}

unsafe fn read_cstr_a(p: *const u8) -> String {
    if p.is_null() || (p as usize) < 0x10000 {
        return String::new();
    }
    let mut out = Vec::new();
    for i in 0..512 {
        // SAFETY: caller provides a valid Win32 ANSI string pointer.
        let b = unsafe { *p.add(i) };
        if b == 0 {
            break;
        }
        out.push(b);
    }
    String::from_utf8_lossy(&out).into_owned()
}

unsafe fn read_cstr_w(p: *const u16) -> String {
    if p.is_null() || (p as usize) < 0x10000 {
        return String::new();
    }
    let mut out = String::new();
    for i in 0..512 {
        // SAFETY: caller provides a valid Win32 UTF-16 string pointer.
        let c = unsafe { *p.add(i) };
        if c == 0 {
            break;
        }
        if let Some(ch) = char::from_u32(u32::from(c)) {
            out.push(ch);
        }
    }
    out
}

/// Present a rendered XRGB8888 frame (from Vulkan swapchain, OpenGL `SwapBuffers`, or D3D11
/// `IDXGISwapChain::Present`) into a Win32 `HWND` and commit it to D-AWMI.
pub fn present_to_hwnd(hwnd: u64, src: &[u32], sw: u32, sh: u32) -> bool {
    let mut g = GUI.lock();
    let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) else {
        return false;
    };
    let cw = w.width.min(sw) as usize;
    let ch = w.height.min(sh) as usize;
    for y in 0..ch {
        let srow = y * (sw as usize);
        let drow = y * (w.width as usize);
        if srow + cw <= src.len() && drow + cw <= w.pixels.len() {
            w.pixels[drow..drow + cw].copy_from_slice(&src[srow..srow + cw]);
        }
    }
    GuiState::flush_window(w);
    true
}

/// Return `(width, height)` for a Win32 `HWND` (or default 320x240 if unknown).
pub fn hwnd_dimensions(hwnd: u64) -> (u32, u32) {
    let g = GUI.lock();
    g.windows
        .iter()
        .find(|w| w.hwnd == hwnd)
        .map_or((320, 240), |w| (w.width, w.height))
}

/// Return the `HWND` associated with an `HDC`.
pub fn hwnd_from_hdc(hdc: u64) -> u64 {
    let g = GUI.lock();
    g.dcs.iter().find(|d| d.hdc == hdc).map_or(0, |d| d.hwnd)
}

/// Read back a single XRGB8888 pixel from a Win32 `HWND` (used by `GetPixel` / tests).
pub fn read_hwnd_pixel(hwnd: u64, x: u32, y: u32) -> u32 {
    let g = GUI.lock();
    let Some(w) = g.windows.iter().find(|w| w.hwnd == hwnd) else {
        return 0;
    };
    if x >= w.width || y >= w.height {
        return 0;
    }
    w.pixels[(y as usize) * (w.width as usize) + (x as usize)]
}

// ---- user32.dll entry points --------------------------------------------------------------------

unsafe extern "win64" fn register_class_ex_a(wc: *const WndClassExA) -> u16 {
    if wc.is_null() {
        return 0;
    }
    // SAFETY: caller provides a WNDCLASSEXA struct pointer.
    let w = unsafe { *wc };
    // SAFETY: `lpsz_class_name` is a Win32 ANSI string pointer or NULL.
    let name = unsafe { read_cstr_a(w.lpsz_class_name) };
    let mut g = GUI.lock();
    let atom = (g.classes.len() + 1) as u16;
    g.classes.push(WndClass {
        name: name.to_ascii_lowercase(),
        wnd_proc: w.lpfn_wnd_proc,
        bg_brush: w.hbr_background,
    });
    atom
}

unsafe extern "win64" fn register_class_ex_w(wc: *const WndClassExA) -> u16 {
    if wc.is_null() {
        return 0;
    }
    // SAFETY: WNDCLASSEXW has identical layout to WNDCLASSEXA (pointers are 64-bit).
    let w = unsafe { *wc };
    // SAFETY: `lpsz_class_name` is a Win32 UTF-16 string pointer or NULL.
    let name = unsafe { read_cstr_w(w.lpsz_class_name.cast::<u16>()) };
    let mut g = GUI.lock();
    let atom = (g.classes.len() + 1) as u16;
    g.classes.push(WndClass {
        name: name.to_ascii_lowercase(),
        wnd_proc: w.lpfn_wnd_proc,
        bg_brush: w.hbr_background,
    });
    atom
}

unsafe extern "win64" fn register_class_a(wc: *const WndClassA) -> u16 {
    if wc.is_null() {
        return 0;
    }
    // SAFETY: caller provides a WNDCLASSA struct pointer.
    let w = unsafe { *wc };
    // SAFETY: `lpsz_class_name` is a Win32 ANSI string pointer or NULL.
    let name = unsafe { read_cstr_a(w.lpsz_class_name) };
    let mut g = GUI.lock();
    let atom = (g.classes.len() + 1) as u16;
    g.classes.push(WndClass {
        name: name.to_ascii_lowercase(),
        wnd_proc: w.lpfn_wnd_proc,
        bg_brush: w.hbr_background,
    });
    atom
}

unsafe extern "win64" fn register_class_w(wc: *const WndClassA) -> u16 {
    if wc.is_null() {
        return 0;
    }
    // SAFETY: WNDCLASSW has identical layout to WNDCLASSA.
    let w = unsafe { *wc };
    // SAFETY: `lpsz_class_name` is a Win32 UTF-16 string pointer or NULL.
    let name = unsafe { read_cstr_w(w.lpsz_class_name.cast::<u16>()) };
    let mut g = GUI.lock();
    let atom = (g.classes.len() + 1) as u16;
    g.classes.push(WndClass {
        name: name.to_ascii_lowercase(),
        wnd_proc: w.lpfn_wnd_proc,
        bg_brush: w.hbr_background,
    });
    atom
}

fn create_window_common(class_name: &str, title: &str, w: i32, h: i32) -> u64 {
    let width = if w <= 0 || w == CW_USEDEFAULT { 640 } else { (w as u32).clamp(32, 4096) };
    let height = if h <= 0 || h == CW_USEDEFAULT { 480 } else { (h as u32).clamp(32, 4096) };

    let (hwnd, wnd_proc) = {
        let mut g = GUI.lock();
        let lc = class_name.to_ascii_lowercase();
        let cls = g.classes.iter().find(|c| c.name == lc);
        let wnd_proc = cls.map_or(0, |c| c.wnd_proc);
        let bg = cls.map_or(0xFF18_1C24, |c| colorref_to_xrgb(g.brush_color(c.bg_brush)));
        let hwnd = g.alloc(HGUI_BASE);
        let ep = g.ensure_ep();
        let awmi_win = if ep != 0 {
            let label = if title.is_empty() { "Windows App" } else { title };
            Window::new(ep, width, height, wire::FLAGS_DEFAULT, label.as_bytes()).ok()
        } else {
            None
        };
        let (rw, rh) = awmi_win.as_ref().map_or((width, height), |a| (a.width, a.height));
        let mut obj = WinObj {
            hwnd,
            wnd_proc,
            width: rw,
            height: rh,
            visible: true,
            needs_paint: true,
            awmi_win,
            pixels: vec![bg; (rw as usize) * (rh as usize)],
            title: String::from(title),
        };
        GuiState::flush_window(&mut obj);
        g.windows.push(obj);
        (hwnd, wnd_proc)
    };

    if wnd_proc != 0 {
        // SAFETY: `wnd_proc` is the application's Win64 WndProc callback.
        let f: WndProcFn = unsafe { core::mem::transmute(wnd_proc) };
        // SAFETY: invoking registered Win64 WndProc with WM_CREATE.
        let _ = unsafe { f(hwnd, WM_CREATE, 0, 0) };
    }
    hwnd
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn create_window_ex_a(
    _ex_style: u32,
    class_name: *const u8,
    window_name: *const u8,
    _style: u32,
    _x: i32,
    _y: i32,
    width: i32,
    height: i32,
    _parent: u64,
    _menu: u64,
    _instance: u64,
    _param: *mut c_void,
) -> u64 {
    // SAFETY: `class_name` is a Win32 ANSI string pointer or NULL.
    let cls = unsafe { read_cstr_a(class_name) };
    // SAFETY: `window_name` is a Win32 ANSI string pointer or NULL.
    let title = unsafe { read_cstr_a(window_name) };
    create_window_common(&cls, &title, width, height)
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn create_window_ex_w(
    _ex_style: u32,
    class_name: *const u16,
    window_name: *const u16,
    _style: u32,
    _x: i32,
    _y: i32,
    width: i32,
    height: i32,
    _parent: u64,
    _menu: u64,
    _instance: u64,
    _param: *mut c_void,
) -> u64 {
    // SAFETY: `class_name` is a Win32 UTF-16 string pointer or NULL.
    let cls = unsafe { read_cstr_w(class_name) };
    // SAFETY: `window_name` is a Win32 UTF-16 string pointer or NULL.
    let title = unsafe { read_cstr_w(window_name) };
    create_window_common(&cls, &title, width, height)
}

unsafe extern "win64" fn destroy_window(hwnd: u64) -> i32 {
    let wnd_proc = {
        let g = GUI.lock();
        g.windows.iter().find(|w| w.hwnd == hwnd).map(|w| w.wnd_proc)
    };
    if let Some(wp) = wnd_proc {
        if wp != 0 {
            // SAFETY: `wp` is the registered Win64 WndProc callback.
            let f: WndProcFn = unsafe { core::mem::transmute(wp) };
            // SAFETY: invoking registered Win64 WndProc with WM_DESTROY.
            let _ = unsafe { f(hwnd, WM_DESTROY, 0, 0) };
        }
        let mut g = GUI.lock();
        g.windows.retain(|w| w.hwnd != hwnd);
        1
    } else {
        0
    }
}

unsafe extern "win64" fn show_window(hwnd: u64, cmd: i32) -> i32 {
    let mut g = GUI.lock();
    if let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) {
        let prev = i32::from(w.visible);
        w.visible = cmd != 0;
        if w.visible {
            w.needs_paint = true;
            GuiState::flush_window(w);
        }
        prev
    } else {
        0
    }
}

unsafe extern "win64" fn update_window(hwnd: u64) -> i32 {
    let wp = {
        let mut g = GUI.lock();
        if let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd && w.needs_paint) {
            w.needs_paint = false;
            Some(w.wnd_proc)
        } else {
            None
        }
    };
    if let Some(f_addr) = wp
        && f_addr != 0
    {
        // SAFETY: `f_addr` is the registered Win64 WndProc callback.
        let f: WndProcFn = unsafe { core::mem::transmute(f_addr) };
        // SAFETY: invoking registered Win64 WndProc with WM_PAINT.
        let _ = unsafe { f(hwnd, WM_PAINT, 0, 0) };
    }
    1
}

unsafe extern "win64" fn set_window_text_a(hwnd: u64, text: *const u8) -> i32 {
    // SAFETY: `text` is a Win32 ANSI string pointer or NULL.
    let s = unsafe { read_cstr_a(text) };
    let mut g = GUI.lock();
    if let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) {
        w.title = s;
        if let Some(aw) = w.awmi_win.as_ref() {
            let _ = aw.set_title(w.title.as_bytes());
        }
        1
    } else {
        0
    }
}

unsafe extern "win64" fn set_window_text_w(hwnd: u64, text: *const u16) -> i32 {
    // SAFETY: `text` is a Win32 UTF-16 string pointer or NULL.
    let s = unsafe { read_cstr_w(text) };
    let mut g = GUI.lock();
    if let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) {
        w.title = s;
        if let Some(aw) = w.awmi_win.as_ref() {
            let _ = aw.set_title(w.title.as_bytes());
        }
        1
    } else {
        0
    }
}

unsafe extern "win64" fn get_client_rect(hwnd: u64, rc: *mut Rect) -> i32 {
    if rc.is_null() {
        return 0;
    }
    let g = GUI.lock();
    if let Some(w) = g.windows.iter().find(|w| w.hwnd == hwnd) {
        // SAFETY: caller provides writable RECT pointer.
        unsafe {
            *rc = Rect { left: 0, top: 0, right: w.width as i32, bottom: w.height as i32 };
        }
        1
    } else {
        0
    }
}

unsafe extern "win64" fn invalidate_rect(hwnd: u64, _rc: *const Rect, _erase: i32) -> i32 {
    let mut g = GUI.lock();
    if let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) {
        w.needs_paint = true;
        1
    } else {
        0
    }
}

unsafe extern "win64" fn post_quit_message(code: i32) {
    let mut g = GUI.lock();
    g.quit = true;
    g.quit_code = code;
    g.queue.push_back(Msg { message: WM_QUIT, wparam: code as u64, ..Msg::default() });
}

unsafe extern "win64" fn post_message_a(hwnd: u64, msg: u32, wp: u64, lp: i64) -> i32 {
    let mut g = GUI.lock();
    g.queue.push_back(Msg { hwnd, message: msg, wparam: wp, lparam: lp, ..Msg::default() });
    1
}

unsafe extern "win64" fn send_message_a(hwnd: u64, msg: u32, wp: u64, lp: i64) -> i64 {
    let proc_addr = {
        let g = GUI.lock();
        g.windows.iter().find(|w| w.hwnd == hwnd).map_or(0, |w| w.wnd_proc)
    };
    if proc_addr != 0 {
        // SAFETY: `proc_addr` is the registered Win64 WndProc callback.
        let f: WndProcFn = unsafe { core::mem::transmute(proc_addr) };
        // SAFETY: invoking registered Win64 WndProc directly.
        unsafe { f(hwnd, msg, wp, lp) }
    } else {
        // SAFETY: fallback to default Win32 window procedure.
        unsafe { def_window_proc(hwnd, msg, wp, lp) }
    }
}

fn dequeue_msg(hwnd_filter: u64, remove: bool, wait: bool) -> Option<Msg> {
    let mut g = GUI.lock();
    g.poll_awmi_events(0);
    if g.queue.is_empty() {
        // Synthesize WM_PAINT for any dirty window before blocking.
        if let Some(w) = g.windows.iter_mut().find(|w| (hwnd_filter == 0 || w.hwnd == hwnd_filter) && w.needs_paint) {
            w.needs_paint = false;
            let m = Msg { hwnd: w.hwnd, message: WM_PAINT, ..Msg::default() };
            if !remove {
                g.queue.push_front(m);
            }
            return Some(m);
        }
        if wait && !g.quit {
            g.poll_awmi_events(16_000_000);
        }
    }
    if let Some(pos) = g.queue.iter().position(|m| hwnd_filter == 0 || m.hwnd == hwnd_filter || m.message == WM_QUIT) {
        if remove {
            g.queue.remove(pos)
        } else {
            g.queue.get(pos).copied()
        }
    } else if g.quit {
        Some(Msg { message: WM_QUIT, wparam: g.quit_code as u64, ..Msg::default() })
    } else {
        None
    }
}

unsafe extern "win64" fn get_message(out: *mut Msg, hwnd: u64, _min: u32, _max: u32) -> i32 {
    if out.is_null() {
        return -1;
    }
    loop {
        if let Some(m) = dequeue_msg(hwnd, true, true) {
            // SAFETY: caller provides writable MSG pointer.
            unsafe { *out = m };
            return if m.message == WM_QUIT { 0 } else { 1 };
        }
    }
}

unsafe extern "win64" fn peek_message(out: *mut Msg, hwnd: u64, _min: u32, _max: u32, remove: u32) -> i32 {
    if out.is_null() {
        return 0;
    }
    if let Some(m) = dequeue_msg(hwnd, (remove & PM_REMOVE) != 0, false) {
        // SAFETY: caller provides writable MSG pointer.
        unsafe { *out = m };
        1
    } else {
        0
    }
}

unsafe extern "win64" fn translate_message(_msg: *const Msg) -> i32 {
    1
}

unsafe extern "win64" fn dispatch_message(msg: *const Msg) -> i64 {
    if msg.is_null() {
        return 0;
    }
    // SAFETY: caller provides MSG pointer.
    let m = unsafe { *msg };
    let proc_addr = {
        let g = GUI.lock();
        g.windows.iter().find(|w| w.hwnd == m.hwnd).map_or(0, |w| w.wnd_proc)
    };
    if proc_addr != 0 {
        // SAFETY: `proc_addr` is the registered Win64 WndProc callback.
        let f: WndProcFn = unsafe { core::mem::transmute(proc_addr) };
        // SAFETY: invoking registered Win64 WndProc callback.
        unsafe { f(m.hwnd, m.message, m.wparam, m.lparam) }
    } else {
        // SAFETY: fallback to default Win32 window procedure.
        unsafe { def_window_proc(m.hwnd, m.message, m.wparam, m.lparam) }
    }
}

unsafe extern "win64" fn def_window_proc(hwnd: u64, msg: u32, _wp: u64, _lp: i64) -> i64 {
    match msg {
        WM_CLOSE => {
            // SAFETY: default WM_CLOSE handler destroys the window.
            let _ = unsafe { destroy_window(hwnd) };
            0
        }
        WM_ERASEBKGND => 1,
        _ => 0,
    }
}

unsafe extern "win64" fn get_dc(hwnd: u64) -> u64 {
    let mut g = GUI.lock();
    let hdc = g.alloc(HDC_BASE);
    g.dcs.push(DcObj {
        hdc,
        hwnd,
        selected_bitmap: 0,
        selected_brush: 0,
        text_color: 0x00FF_FFFF,
        bk_color: 0x0000_0000,
    });
    hdc
}

unsafe extern "win64" fn release_dc(_hwnd: u64, hdc: u64) -> i32 {
    let mut g = GUI.lock();
    let before = g.dcs.len();
    g.dcs.retain(|d| d.hdc != hdc);
    i32::from(g.dcs.len() < before)
}

unsafe extern "win64" fn begin_paint(hwnd: u64, ps: *mut PaintStruct) -> u64 {
    // SAFETY: allocate device context for painting `hwnd`.
    let hdc = unsafe { get_dc(hwnd) };
    let (w, h) = hwnd_dimensions(hwnd);
    if !ps.is_null() {
        // SAFETY: caller provides writable PAINTSTRUCT pointer.
        unsafe {
            *ps = PaintStruct {
                hdc,
                f_erase: 1,
                rc_paint: Rect { left: 0, top: 0, right: w as i32, bottom: h as i32 },
                f_restore: 0,
                f_inc_update: 0,
                rgb_reserved: [0; 32],
            };
        }
    }
    hdc
}

unsafe extern "win64" fn end_paint(hwnd: u64, ps: *const PaintStruct) -> i32 {
    if !ps.is_null() {
        // SAFETY: caller provides PAINTSTRUCT pointer.
        let hdc = unsafe { (*ps).hdc };
        // SAFETY: release device context allocated in BeginPaint.
        let _ = unsafe { release_dc(hwnd, hdc) };
    }
    let mut g = GUI.lock();
    if let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) {
        w.needs_paint = false;
        GuiState::flush_window(w);
    }
    1
}

unsafe extern "win64" fn fill_rect(hdc: u64, rc: *const Rect, hbrush: u64) -> i32 {
    if rc.is_null() {
        return 0;
    }
    // SAFETY: caller provides RECT pointer.
    let r = unsafe { *rc };
    let mut g = GUI.lock();
    let color = colorref_to_xrgb(g.brush_color(hbrush));
    let Some(hwnd) = g.dcs.iter().find(|d| d.hdc == hdc).map(|d| d.hwnd) else {
        return 0;
    };
    let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) else {
        return 0;
    };
    let x0 = r.left.max(0).min(w.width as i32) as usize;
    let y0 = r.top.max(0).min(w.height as i32) as usize;
    let x1 = r.right.max(0).min(w.width as i32) as usize;
    let y1 = r.bottom.max(0).min(w.height as i32) as usize;
    let stride = w.width as usize;
    for y in y0..y1 {
        let row = y * stride;
        if row + x1 <= w.pixels.len() && x1 > x0 {
            w.pixels[row + x0..row + x1].fill(color);
        }
    }
    1
}

unsafe extern "win64" fn get_system_metrics(idx: i32) -> i32 {
    match idx {
        0 => 1280, // SM_CXSCREEN
        1 => 800,  // SM_CYSCREEN
        _ => 0,
    }
}

unsafe extern "win64" fn load_cursor_or_icon(_inst: u64, _name: u64) -> u64 {
    1
}

unsafe extern "win64" fn adjust_window_rect(_rc: *mut Rect, _style: u32, _menu: i32) -> i32 {
    1
}

unsafe extern "win64" fn message_box_a(_hwnd: u64, text: *const u8, caption: *const u8, _ty: u32) -> i32 {
    // SAFETY: `text` is a Win32 ANSI string pointer or NULL.
    let t = unsafe { read_cstr_a(text) };
    // SAFETY: `caption` is a Win32 ANSI string pointer or NULL.
    let c = unsafe { read_cstr_a(caption) };
    libd::println!("dcmpl: MessageBox [{}]: {}", c, t);
    1 // IDOK
}

// ---- gdi32.dll entry points ---------------------------------------------------------------------

unsafe extern "win64" fn create_solid_brush(color: u32) -> u64 {
    let mut g = GUI.lock();
    let h = g.alloc(HGDI_BASE);
    g.gdi_objs.push((h, GdiObj::Brush { color }));
    h
}

unsafe extern "win64" fn get_stock_object(idx: i32) -> u64 {
    idx.max(0) as u64
}

unsafe extern "win64" fn select_object(hdc: u64, hobj: u64) -> u64 {
    let mut g = GUI.lock();
    let is_bmp = g.gdi_objs.iter().any(|(h, o)| *h == hobj && matches!(o, GdiObj::Bitmap { .. }));
    if let Some(dc) = g.dcs.iter_mut().find(|d| d.hdc == hdc) {
        if is_bmp {
            let prev = dc.selected_bitmap;
            dc.selected_bitmap = hobj;
            return prev;
        }
        let prev = dc.selected_brush;
        dc.selected_brush = hobj;
        return prev;
    }
    0
}

unsafe extern "win64" fn delete_object(hobj: u64) -> i32 {
    let mut g = GUI.lock();
    g.gdi_objs.retain(|(h, _)| *h != hobj);
    1
}

unsafe extern "win64" fn create_compatible_dc(_hdc: u64) -> u64 {
    // SAFETY: allocate memory device context not bound to any HWND.
    unsafe { get_dc(0) }
}

unsafe extern "win64" fn delete_dc(hdc: u64) -> i32 {
    // SAFETY: release device context allocated via CreateCompatibleDC.
    unsafe { release_dc(0, hdc) }
}

unsafe extern "win64" fn set_pixel(hdc: u64, x: i32, y: i32, color: u32) -> u32 {
    let mut g = GUI.lock();
    let Some(hwnd) = g.dcs.iter().find(|d| d.hdc == hdc).map(|d| d.hwnd) else {
        return u32::MAX;
    };
    let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) else {
        return u32::MAX;
    };
    if x >= 0 && y >= 0 && (x as u32) < w.width && (y as u32) < w.height {
        w.pixels[(y as usize) * (w.width as usize) + (x as usize)] = colorref_to_xrgb(color);
        color
    } else {
        u32::MAX
    }
}

unsafe extern "win64" fn get_pixel(hdc: u64, x: i32, y: i32) -> u32 {
    let g = GUI.lock();
    let Some(hwnd) = g.dcs.iter().find(|d| d.hdc == hdc).map(|d| d.hwnd) else {
        return u32::MAX;
    };
    let Some(w) = g.windows.iter().find(|w| w.hwnd == hwnd) else {
        return u32::MAX;
    };
    if x >= 0 && y >= 0 && (x as u32) < w.width && (y as u32) < w.height {
        let p = w.pixels[(y as usize) * (w.width as usize) + (x as usize)];
        let r = (p >> 16) & 0xFF;
        let gr = (p >> 8) & 0xFF;
        let b = p & 0xFF;
        r | (gr << 8) | (b << 16)
    } else {
        u32::MAX
    }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn stretch_dibits(
    hdc: u64,
    x_dest: i32,
    y_dest: i32,
    dest_w: i32,
    dest_h: i32,
    _x_src: i32,
    _y_src: i32,
    src_w: i32,
    src_h: i32,
    bits: *const u8,
    lpbmi: *const BitmapInfoHeader,
    _usage: u32,
    _rop: u32,
) -> i32 {
    if bits.is_null() || lpbmi.is_null() || dest_w <= 0 || dest_h <= 0 || src_w <= 0 || src_h <= 0 {
        return 0;
    }
    // SAFETY: caller provides valid BITMAPINFOHEADER and pixel buffer pointers.
    let hdr = unsafe { *lpbmi };
    let top_down = hdr.bi_height < 0;
    let bpp = hdr.bi_bit_count;
    if bpp != 32 {
        return 0;
    }
    let mut g = GUI.lock();
    let Some(hwnd) = g.dcs.iter().find(|d| d.hdc == hdc).map(|d| d.hwnd) else {
        return 0;
    };
    let Some(w) = g.windows.iter_mut().find(|w| w.hwnd == hwnd) else {
        return 0;
    };
    let sw = src_w as usize;
    let sh = src_h as usize;
    for dy in 0..dest_h {
        let py = y_dest + dy;
        if py < 0 || (py as u32) >= w.height {
            continue;
        }
        let sy_raw = ((dy as usize) * sh) / (dest_h as usize);
        let sy = if top_down { sy_raw } else { sh.saturating_sub(1 + sy_raw) };
        for dx in 0..dest_w {
            let px = x_dest + dx;
            if px < 0 || (px as u32) >= w.width {
                continue;
            }
            let sx = ((dx as usize) * sw) / (dest_w as usize);
            let off = (sy * sw + sx) * 4;
            // SAFETY: within `sw * sh * 4` source DIB buffer.
            let px_val = unsafe {
                u32::from_le_bytes([*bits.add(off), *bits.add(off + 1), *bits.add(off + 2), 0xFF])
            };
            w.pixels[(py as usize) * (w.width as usize) + (px as usize)] = px_val;
        }
    }
    GuiState::flush_window(w);
    dest_h
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn bit_blt(
    hdc_dst: u64,
    x: i32,
    y: i32,
    cx: i32,
    cy: i32,
    hdc_src: u64,
    x1: i32,
    y1: i32,
    rop: u32,
) -> i32 {
    if rop != SRCCOPY || cx <= 0 || cy <= 0 {
        return 1;
    }
    let mut g = GUI.lock();
    let dst_hwnd = g.dcs.iter().find(|d| d.hdc == hdc_dst).map(|d| d.hwnd).unwrap_or(0);
    let src_bmp = g.dcs.iter().find(|d| d.hdc == hdc_src).map(|d| d.selected_bitmap).unwrap_or(0);
    let copy_data = g.gdi_objs.iter().find(|(h, _)| *h == src_bmp).and_then(|(_, o)| match o {
        GdiObj::Bitmap { width, height, pixels } => Some((*width, *height, pixels.clone())),
        _ => None,
    });
    if let (Some((sw, sh, spx)), Some(w)) = (copy_data, g.windows.iter_mut().find(|w| w.hwnd == dst_hwnd)) {
        for dy in 0..cy {
            let py = y + dy;
            let sy = y1 + dy;
            if py < 0 || sy < 0 || (py as u32) >= w.height || (sy as u32) >= sh {
                continue;
            }
            for dx in 0..cx {
                let px = x + dx;
                let sx = x1 + dx;
                if px < 0 || sx < 0 || (px as u32) >= w.width || (sx as u32) >= sw {
                    continue;
                }
                w.pixels[(py as usize) * (w.width as usize) + (px as usize)] =
                    spx[(sy as usize) * (sw as usize) + (sx as usize)];
            }
        }
        GuiState::flush_window(w);
    }
    1
}

unsafe extern "win64" fn choose_pixel_format(_hdc: u64, _pfd: *const c_void) -> i32 {
    1
}

unsafe extern "win64" fn set_pixel_format(_hdc: u64, _fmt: i32, _pfd: *const c_void) -> i32 {
    1
}

unsafe extern "win64" fn set_bk_mode(_hdc: u64, _mode: i32) -> i32 {
    1
}

unsafe extern "win64" fn set_text_color(hdc: u64, color: u32) -> u32 {
    let mut g = GUI.lock();
    if let Some(dc) = g.dcs.iter_mut().find(|d| d.hdc == hdc) {
        let prev = dc.text_color;
        dc.text_color = color;
        return prev;
    }
    0
}

unsafe extern "win64" fn set_bk_color(hdc: u64, color: u32) -> u32 {
    let mut g = GUI.lock();
    if let Some(dc) = g.dcs.iter_mut().find(|d| d.hdc == hdc) {
        let prev = dc.bk_color;
        dc.bk_color = color;
        return prev;
    }
    0
}

unsafe extern "win64" fn swap_buffers(hdc: u64) -> i32 {
    super::gfx::opengl_swap_buffers(hdc)
}

pub fn lookup_user32(name: &[u8]) -> Option<u64> {
    let addr = match name {
        b"RegisterClassExA" => register_class_ex_a as *const () as u64,
        b"RegisterClassExW" => register_class_ex_w as *const () as u64,
        b"RegisterClassA" => register_class_a as *const () as u64,
        b"RegisterClassW" => register_class_w as *const () as u64,
        b"CreateWindowExA" => create_window_ex_a as *const () as u64,
        b"CreateWindowExW" => create_window_ex_w as *const () as u64,
        b"DestroyWindow" => destroy_window as *const () as u64,
        b"ShowWindow" => show_window as *const () as u64,
        b"UpdateWindow" => update_window as *const () as u64,
        b"SetWindowTextA" => set_window_text_a as *const () as u64,
        b"SetWindowTextW" => set_window_text_w as *const () as u64,
        b"GetClientRect" | b"GetWindowRect" => get_client_rect as *const () as u64,
        b"InvalidateRect" => invalidate_rect as *const () as u64,
        b"PostQuitMessage" => post_quit_message as *const () as u64,
        b"PostMessageA" | b"PostMessageW" => post_message_a as *const () as u64,
        b"SendMessageA" | b"SendMessageW" => send_message_a as *const () as u64,
        b"GetMessageA" | b"GetMessageW" => get_message as *const () as u64,
        b"PeekMessageA" | b"PeekMessageW" => peek_message as *const () as u64,
        b"TranslateMessage" => translate_message as *const () as u64,
        b"DispatchMessageA" | b"DispatchMessageW" => dispatch_message as *const () as u64,
        b"DefWindowProcA" | b"DefWindowProcW" => def_window_proc as *const () as u64,
        b"GetDC" => get_dc as *const () as u64,
        b"ReleaseDC" => release_dc as *const () as u64,
        b"BeginPaint" => begin_paint as *const () as u64,
        b"EndPaint" => end_paint as *const () as u64,
        b"FillRect" => fill_rect as *const () as u64,
        b"GetSystemMetrics" => get_system_metrics as *const () as u64,
        b"LoadCursorA" | b"LoadCursorW" | b"LoadIconA" | b"LoadIconW" => {
            load_cursor_or_icon as *const () as u64
        }
        b"AdjustWindowRect" | b"AdjustWindowRectEx" => adjust_window_rect as *const () as u64,
        b"MessageBoxA" | b"MessageBoxW" => message_box_a as *const () as u64,
        _ => return None,
    };
    Some(addr)
}

pub fn lookup_gdi32(name: &[u8]) -> Option<u64> {
    let addr = match name {
        b"CreateSolidBrush" => create_solid_brush as *const () as u64,
        b"GetStockObject" => get_stock_object as *const () as u64,
        b"SelectObject" => select_object as *const () as u64,
        b"DeleteObject" => delete_object as *const () as u64,
        b"CreateCompatibleDC" => create_compatible_dc as *const () as u64,
        b"DeleteDC" => delete_dc as *const () as u64,
        b"SetPixel" => set_pixel as *const () as u64,
        b"GetPixel" => get_pixel as *const () as u64,
        b"StretchDIBits" => stretch_dibits as *const () as u64,
        b"BitBlt" => bit_blt as *const () as u64,
        b"ChoosePixelFormat" => choose_pixel_format as *const () as u64,
        b"SetPixelFormat" => set_pixel_format as *const () as u64,
        b"SetBkMode" => set_bk_mode as *const () as u64,
        b"SetTextColor" => set_text_color as *const () as u64,
        b"SetBkColor" => set_bk_color as *const () as u64,
        b"SwapBuffers" => swap_buffers as *const () as u64,
        _ => return None,
    };
    Some(addr)
}
