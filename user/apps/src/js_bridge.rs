//! Safe Rust bridge to the freestanding C17 JavaScript engine (`vendor/dosjs`).
//!
//! - Provides `dosjs_host_alloc` / `dosjs_host_realloc` / `dosjs_host_free` backed by `libd`'s
//!   global allocator.
//! - Enforces strict W^X (zero JIT, zero `vmex`) and hard step + memory budgets per script turn.
//! - Bridges `document`, `window`, `location`, `history`, `localStorage`, DOM queries/mutations,
//!   event dispatch, timers, and `fetch()` into [`dosweb::dom::DomTree`].

use alloc::alloc::{Layout, alloc, dealloc, realloc};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::{CStr, c_char, c_void};
use core::ptr;

use dosweb::dom::DomTree;

const JS_ALIGN: usize = 8;

#[repr(C)]
struct DosJsRuntime {
    _opaque: [u8; 0],
}

type DomOpFn = unsafe extern "C" fn(
    user: *mut c_void,
    op: *const c_char,
    node_id: i64,
    arg1: *const c_char,
    arg2: *const c_char,
    out_buf: *mut c_char,
    out_cap: usize,
) -> i64;

type FetchSyncFn = unsafe extern "C" fn(
    user: *mut c_void,
    method: *const c_char,
    url: *const c_char,
    body: *const c_char,
    out_buf: *mut c_char,
    out_cap: usize,
    out_status: *mut i32,
) -> i64;

type LogMsgFn = unsafe extern "C" fn(user: *mut c_void, msg: *const c_char);
type NowMsFn = unsafe extern "C" fn(user: *mut c_void) -> i64;

#[repr(C)]
struct DosJsHostOps {
    user: *mut c_void,
    dom_op: Option<DomOpFn>,
    fetch_sync: Option<FetchSyncFn>,
    log_msg: Option<LogMsgFn>,
    now_ms: Option<NowMsFn>,
}

unsafe extern "C" {
    fn dosjs_create(ops: *const DosJsHostOps, step_limit: u32, mem_limit: usize) -> *mut DosJsRuntime;
    fn dosjs_destroy(rt: *mut DosJsRuntime);
    fn dosjs_reset_steps(rt: *mut DosJsRuntime, step_limit: u32);
    fn dosjs_eval(
        rt: *mut DosJsRuntime,
        code: *const c_char,
        len: usize,
        out_buf: *mut c_char,
        out_cap: usize,
    ) -> i32;
    fn dosjs_dispatch_event(
        rt: *mut DosJsRuntime,
        node_id: i64,
        event_type: *const c_char,
        detail_val: *const c_char,
    ) -> i32;
    fn dosjs_tick_timers(rt: *mut DosJsRuntime, now_ms: i64, max_run: i32) -> i32;
    fn dosjs_pending_timers(rt: *const DosJsRuntime) -> u32;
}

/// Host allocator callback invoked by `vendor/dosjs`.
#[unsafe(no_mangle)]
pub extern "C" fn dosjs_host_alloc(size: usize) -> *mut c_void {
    let sz = size.max(1);
    let Ok(layout) = Layout::from_size_align(sz, JS_ALIGN) else {
        return ptr::null_mut();
    };
    // SAFETY: `layout` has non-zero size and power-of-two alignment.
    unsafe { alloc(layout).cast::<c_void>() }
}

/// Host reallocator callback invoked by `vendor/dosjs`.
#[unsafe(no_mangle)]
pub extern "C" fn dosjs_host_realloc(
    ptr_in: *mut c_void,
    old_size: usize,
    new_size: usize,
) -> *mut c_void {
    if ptr_in.is_null() {
        return dosjs_host_alloc(new_size);
    }
    if new_size == 0 {
        dosjs_host_free(ptr_in, old_size);
        return ptr::null_mut();
    }
    let old_sz = old_size.max(1);
    let Ok(old_layout) = Layout::from_size_align(old_sz, JS_ALIGN) else {
        return ptr::null_mut();
    };
    // SAFETY: `ptr_in` was allocated by `dosjs_host_alloc` with `old_layout`.
    unsafe { realloc(ptr_in.cast::<u8>(), old_layout, new_size).cast::<c_void>() }
}

/// Host deallocator callback invoked by `vendor/dosjs`.
#[unsafe(no_mangle)]
pub extern "C" fn dosjs_host_free(ptr_in: *mut c_void, size: usize) {
    if ptr_in.is_null() {
        return;
    }
    let sz = size.max(1);
    if let Ok(layout) = Layout::from_size_align(sz, JS_ALIGN) {
        // SAFETY: `ptr_in` was allocated by `dosjs_host_alloc` / `dosjs_host_realloc` with `layout`.
        unsafe { dealloc(ptr_in.cast::<u8>(), layout) };
    }
}

pub type FetchCallback<'a> = &'a mut dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>);
type RawFetchCb = *mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + 'static);

/// Side-effects recorded during a JS execution turn.
#[derive(Default)]
pub struct JsTurnEffects {
    pub navigate: Option<String>,
    pub reload: bool,
    pub back: bool,
    pub forward: bool,
    pub submit_form: Option<usize>,
    pub set_cookies: Vec<String>,
}

struct HostState {
    dom: *mut DomTree,
    page_url: String,
    cookie_header: String,
    storage: Vec<(String, String)>,
    logs: Vec<String>,
    effects: JsTurnEffects,
    fetch_cb: Option<RawFetchCb>,
}

/// Safe wrapper owning a `vendor/dosjs` runtime and its pinned host bridge state.
pub struct JsEngine {
    rt: *mut DosJsRuntime,
    state: Box<HostState>,
}

impl Drop for JsEngine {
    fn drop(&mut self) {
        if !self.rt.is_null() {
            // SAFETY: `self.rt` was returned by `dosjs_create` and is destroyed once here.
            unsafe { dosjs_destroy(self.rt) };
            self.rt = ptr::null_mut();
        }
    }
}

impl JsEngine {
    pub fn new(page_url: String, cookie_header: String) -> Option<Self> {
        let mut state = Box::new(HostState {
            dom: ptr::null_mut(),
            page_url,
            cookie_header,
            storage: Vec::new(),
            logs: Vec::new(),
            effects: JsTurnEffects::default(),
            fetch_cb: None,
        });
        let user_ptr: *mut c_void = (&mut *state as *mut HostState).cast::<c_void>();
        let ops = DosJsHostOps {
            user: user_ptr,
            dom_op: Some(host_dom_op),
            fetch_sync: Some(host_fetch_sync),
            log_msg: Some(host_log_msg),
            now_ms: Some(host_now_ms),
        };
        // SAFETY: `ops.user` points to heap-allocated `state` whose address stays stable until `Drop`
        // destroys `rt` before `state` is dropped.
        let rt = unsafe { dosjs_create(&ops, 250_000, 6 * 1024 * 1024) };
        if rt.is_null() {
            return None;
        }
        Some(Self { rt, state })
    }

    pub fn eval(
        &mut self,
        dom: &mut DomTree,
        code: &str,
        step_limit: u32,
        fetch: Option<FetchCallback<'_>>,
    ) -> (bool, JsTurnEffects) {
        self.state.dom = dom as *mut DomTree;
        self.state.effects = JsTurnEffects::default();
        self.state.fetch_cb = fetch.map(|f| {
            // SAFETY: Lifetime-erased pointer is cleared unconditionally before `eval` returns.
            unsafe { core::mem::transmute::<*mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + '_), *mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + 'static)>(f as *mut _) }
        });
        let mut out = [0u8; 256];
        // SAFETY: `self.rt` is valid, `code` bytes are valid for `code.len()`, and `out` is writable.
        let rc = unsafe {
            dosjs_reset_steps(self.rt, step_limit);
            dosjs_eval(
                self.rt,
                code.as_ptr().cast::<c_char>(),
                code.len(),
                out.as_mut_ptr().cast::<c_char>(),
                out.len(),
            )
        };
        self.state.dom = ptr::null_mut();
        self.state.fetch_cb = None;
        (rc == 0, core::mem::take(&mut self.state.effects))
    }

    /// Dispatch a DOM event (e.g., `"click"`, `"input"`, `"submit"`, `"DOMContentLoaded"`, `"load"`).
    /// Returns `(handled, prevent_default, effects)`.
    pub fn dispatch_event(
        &mut self,
        dom: &mut DomTree,
        node_id: i64,
        event_type: &str,
        detail: Option<&str>,
        fetch: Option<FetchCallback<'_>>,
    ) -> (bool, bool, JsTurnEffects) {
        let mut ev_buf = Vec::with_capacity(event_type.len() + 1);
        ev_buf.extend_from_slice(event_type.as_bytes());
        ev_buf.push(0);

        let mut det_buf = Vec::new();
        let det_ptr = if let Some(d) = detail {
            det_buf.extend_from_slice(d.as_bytes());
            det_buf.push(0);
            det_buf.as_ptr().cast::<c_char>()
        } else {
            ptr::null()
        };

        self.state.dom = dom as *mut DomTree;
        self.state.effects = JsTurnEffects::default();
        self.state.fetch_cb = fetch.map(|f| {
            // SAFETY: Pointer is cleared unconditionally before `dispatch_event` returns.
            unsafe { core::mem::transmute::<*mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + '_), *mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + 'static)>(f as *mut _) }
        });

        // SAFETY: `self.rt` is valid and C strings are NUL-terminated.
        let mask = unsafe {
            dosjs_reset_steps(self.rt, 180_000);
            dosjs_dispatch_event(self.rt, node_id, ev_buf.as_ptr().cast::<c_char>(), det_ptr)
        };

        self.state.dom = ptr::null_mut();
        self.state.fetch_cb = None;
        (
            (mask & 1) != 0,
            (mask & 2) != 0,
            core::mem::take(&mut self.state.effects),
        )
    }

    pub fn tick_timers(
        &mut self,
        dom: &mut DomTree,
        now_ms: i64,
        max_run: i32,
        fetch: Option<FetchCallback<'_>>,
    ) -> (i32, JsTurnEffects) {
        self.state.dom = dom as *mut DomTree;
        self.state.effects = JsTurnEffects::default();
        self.state.fetch_cb = fetch.map(|f| {
            // SAFETY: Pointer is cleared unconditionally before `tick_timers` returns.
            unsafe { core::mem::transmute::<*mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + '_), *mut (dyn FnMut(&str, &str, &str) -> (i32, Vec<u8>) + 'static)>(f as *mut _) }
        });

        // SAFETY: `self.rt` is valid.
        let ran = unsafe {
            dosjs_reset_steps(self.rt, 180_000);
            dosjs_tick_timers(self.rt, now_ms, max_run)
        };

        self.state.dom = ptr::null_mut();
        self.state.fetch_cb = None;
        (ran, core::mem::take(&mut self.state.effects))
    }

    pub fn pending_timers(&self) -> u32 {
        if self.rt.is_null() {
            return 0;
        }
        // SAFETY: `self.rt` is valid.
        unsafe { dosjs_pending_timers(self.rt) }
    }
}

unsafe fn cstr_opt<'a>(p: *const c_char) -> &'a str {
    if p.is_null() {
        return "";
    }
    // SAFETY: Caller guarantees `p` is a valid NUL-terminated C string when non-null.
    unsafe { CStr::from_ptr(p).to_str().unwrap_or("") }
}

unsafe fn write_out(out_buf: *mut c_char, out_cap: usize, s: &str) -> i64 {
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(out_cap - 1);
    // SAFETY: `out_buf` is valid for `out_cap` writable bytes.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf.cast::<u8>(), n);
        *out_buf.add(n) = 0;
    }
    n as i64
}

unsafe extern "C" fn host_dom_op(
    user: *mut c_void,
    op: *const c_char,
    node_id: i64,
    arg1: *const c_char,
    arg2: *const c_char,
    out_buf: *mut c_char,
    out_cap: usize,
) -> i64 {
    if user.is_null() || op.is_null() {
        return -1;
    }
    // SAFETY: `user` points to `HostState` alive during this synchronous JS call.
    let st = unsafe { &mut *(user.cast::<HostState>()) };
    if st.dom.is_null() {
        return -1;
    }
    // SAFETY: `st.dom` was borrowed mutably by the enclosing `JsEngine` method.
    let dom = unsafe { &mut *st.dom };
    // SAFETY: `op`, `arg1`, `arg2` are NUL-terminated C strings (or NULL).
    let (op_s, a1, a2) = unsafe { (cstr_opt(op), cstr_opt(arg1), cstr_opt(arg2)) };
    let nid = if node_id >= 0 { node_id as usize } else { 0 };
    let put = |s: &str| -> i64 {
        // SAFETY: `out_buf` is valid for `out_cap` writable bytes (or NULL) for the duration of `dom_op`.
        unsafe { write_out(out_buf, out_cap, s) }
    };

    match op_s {
        "get_title" => put(&dom.title),
        "set_title" => {
            dom.title = String::from(a1);
            dom.dirty = true;
            0
        }
        "get_url" => put(&st.page_url),
        "navigate" => {
            if !a1.is_empty() {
                st.effects.navigate = Some(String::from(a1));
            }
            0
        }
        "reload" => {
            st.effects.reload = true;
            0
        }
        "history_back" => {
            st.effects.back = true;
            0
        }
        "history_forward" => {
            st.effects.forward = true;
            0
        }
        "get_cookie" => put(&st.cookie_header),
        "set_cookie" => {
            if !a1.is_empty() && st.effects.set_cookies.len() < 16 {
                st.effects.set_cookies.push(String::from(a1));
            }
            0
        }
        "get_body" => dom.body_id() as i64,
        "get_head" => dom.head_id().map_or(-1, |id| id as i64),
        "get_root" => dom.root_id() as i64,
        "get_by_id" => dom.get_by_id(a1).map_or(-1, |id| id as i64),
        "query" => {
            let root = if node_id >= 0 { nid } else { 0 };
            dom.query_selector(root, a1).map_or(-1, |id| id as i64)
        }
        "query_all" => {
            let root = if node_id >= 0 { nid } else { 0 };
            let ids = dom.query_selector_all(root, a1);
            let mut joined = String::new();
            for (i, id) in ids.iter().enumerate() {
                if i > 0 {
                    joined.push(',');
                }
                joined.push_str(&format!("{id}"));
            }
            put(&joined)
        }
        "create_el" => dom.create_element(a1) as i64,
        "create_text" => dom.create_text(a1) as i64,
        "append_child" => {
            let Ok(cid) = a1.parse::<usize>() else { return -1 };
            if dom.append_child(nid, cid) { cid as i64 } else { -1 }
        }
        "remove_child" => {
            let Ok(cid) = a1.parse::<usize>() else { return -1 };
            if dom.remove_child(nid, cid) { 0 } else { -1 }
        }
        "insert_before" => {
            let Ok(cid) = a1.parse::<usize>() else { return -1 };
            let ref_id = a2.parse::<usize>().ok();
            if dom.insert_before(nid, cid, ref_id) { cid as i64 } else { -1 }
        }
        "get_parent" => dom.parent_of(nid).map_or(-1, |p| p as i64),
        "get_children" => {
            let ids = dom.element_children(nid);
            let mut joined = String::new();
            for (i, id) in ids.iter().enumerate() {
                if i > 0 {
                    joined.push(',');
                }
                joined.push_str(&format!("{id}"));
            }
            put(&joined)
        }
        "get_tag" => match dom.tag_of(nid) {
            Some(t) => put(t),
            None => -1,
        },
        "get_attr" => match dom.get_attr(nid, a1) {
            Some(v) => put(v),
            None => -1,
        },
        "set_attr" => {
            dom.set_attr(nid, a1, a2);
            0
        }
        "rem_attr" => {
            dom.remove_attr(nid, a1);
            0
        }
        "get_text" => {
            let txt = dom.text_content(nid);
            put(&txt)
        }
        "set_text" => {
            dom.set_text_content(nid, a1);
            0
        }
        "get_html" => {
            let html = dom.inner_html(nid);
            put(&html)
        }
        "set_html" => {
            dom.set_inner_html(nid, a1);
            0
        }
        "get_style" => {
            let val = dom.get_style_prop(nid, a1);
            put(&val)
        }
        "set_style" => {
            dom.set_style_prop(nid, a1, a2);
            0
        }
        "get_value" => {
            let val = dom.get_value(nid);
            put(&val)
        }
        "set_value" => {
            dom.set_value(nid, a1);
            0
        }
        "get_checked" => if dom.get_checked(nid) { 1 } else { 0 },
        "set_checked" => {
            dom.set_checked(nid, a1 == "1" || a1.eq_ignore_ascii_case("true"));
            0
        }
        "class_op" => if dom.class_op(nid, a1, a2) { 1 } else { 0 },
        "doc_write" => {
            dom.doc_write(a1);
            0
        }
        "submit_form" => {
            if let Some(fid) = dom.find_form(nid) {
                st.effects.submit_form = Some(fid);
            }
            0
        }
        "storage_get" => {
            if let Some((_, v)) = st.storage.iter().find(|(k, _)| k == a1) {
                put(v)
            } else {
                -1
            }
        }
        "storage_set" => {
            if let Some(ex) = st.storage.iter_mut().find(|(k, _)| k == a1) {
                ex.1 = String::from(a2);
            } else if st.storage.len() < 64 {
                st.storage.push((String::from(a1), String::from(a2)));
            }
            0
        }
        "storage_rem" => {
            st.storage.retain(|(k, _)| k != a1);
            0
        }
        _ => -1,
    }
}

unsafe extern "C" fn host_fetch_sync(
    user: *mut c_void,
    method: *const c_char,
    url: *const c_char,
    body: *const c_char,
    out_buf: *mut c_char,
    out_cap: usize,
    out_status: *mut i32,
) -> i64 {
    if user.is_null() || url.is_null() {
        return -1;
    }
    // SAFETY: `user` points to `HostState` alive during this synchronous JS call.
    let st = unsafe { &mut *(user.cast::<HostState>()) };
    let Some(cb_ptr) = st.fetch_cb else {
        return -1;
    };
    // SAFETY: `method`, `url`, `body` are NUL-terminated C strings (or NULL).
    let (m, u, b) = unsafe { (cstr_opt(method), cstr_opt(url), cstr_opt(body)) };
    // SAFETY: `cb_ptr` is alive for the duration of the enclosing `JsEngine` call.
    let cb = unsafe { &mut *cb_ptr };
    let (status, bytes) = cb(if m.is_empty() { "GET" } else { m }, u, b);
    if !out_status.is_null() {
        // SAFETY: `out_status` is a valid caller pointer.
        unsafe { *out_status = status };
    }
    if out_buf.is_null() || out_cap == 0 {
        return 0;
    }
    let n = bytes.len().min(out_cap - 1);
    // SAFETY: `out_buf` is writable for `out_cap` bytes.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf.cast::<u8>(), n);
        *out_buf.add(n) = 0;
    }
    n as i64
}

unsafe extern "C" fn host_log_msg(user: *mut c_void, msg: *const c_char) {
    if user.is_null() || msg.is_null() {
        return;
    }
    // SAFETY: `user` points to `HostState` and `msg` is a NUL-terminated C string.
    let (st, s) = unsafe { (&mut *(user.cast::<HostState>()), cstr_opt(msg)) };
    if st.logs.len() >= 32 {
        st.logs.remove(0);
    }
    st.logs.push(String::from(s));
}

unsafe extern "C" fn host_now_ms(_user: *mut c_void) -> i64 {
    (libd::sys::clock_ns() / 1_000_000) as i64
}
