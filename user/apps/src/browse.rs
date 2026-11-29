//! **Browser** (`browse.dapp`): Fast, minimal, secure native D-OS web browser.
//!
//! - Persistent **HTTP/1.1 Keep-Alive + TLS 1.3** connection pool with 0 ms non-blocking
//!   liveness probes, fast stale-socket failover, post-quantum `X25519MLKEM768`,
//!   ChaCha20-Poly1305 preference, and shared `/sys/certs/roots.der`.
//! - Sandboxed strict-W^X **ES6+ JavaScript** engine (`vendor/dosjs`, zero JIT, zero `vmex`)
//!   wired to `dosweb`'s mutable DOM tree, CSS box/flex cascade, and 2D layout engine.
//! - Clean, minimal direct-canvas UI: top tab bar (`+` and `×` geometrically centered), top
//!   navigation/address bar (back, forward, refresh, search/URL omnibox, search engine switcher),
//!   centered webpage viewport, hover URL pill, and streaming `/home/Downloads`.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use dosawmi::{Canvas, Rect, Theme, UiSettings};
use doscrypt::sha2::Sha256;
use dosfont::{Clip, Face, Style as FontStyle, Target as FontTarget, Text as FontEngine};
use dosnet::tls::{TlsClient, TlsState};
use dosui::fonts;
use dosweb::css::Stylesheet;
use dosweb::dom::{DomTree, ScriptEntry};
use dosweb::http::{
    ChunkedDecoder, CookieJar, MAX_REDIRECTS, Method, ResponseHead, build_request_ex,
    parse_response_head,
};
use dosweb::img::decode_image;
use dosweb::inflate::{gunzip, inflate_zlib};
use dosweb::layout::{HitBox, HitKind, LayoutResult, PaintCmd, layout_dom};
use dosweb::url::{Scheme, Url, percent_encode_query};
use libd::appmgr;
use libd::awmi::{self as wire, Event, Window};
use libd::fs::{self as fp, Namespace, Node as FsNode};
use libd::net::{self, TcpStream};
use libd::proto::key;
use libd::sys::{self, Handle};
use libd::{Mapping, Port, Startup, Timer, println, svc, time};

use crate::js_bridge::{JsEngine, JsTurnEffects};

const MAX_HTML_BYTES: usize = 2 << 20;
const MAX_CSS_BYTES: usize = 192 * 1024;
const MAX_JS_BYTES: usize = 256 * 1024;
const MAX_IMAGE_BYTES: usize = 512 * 1024;
const MAX_DOWNLOAD_BYTES: u64 = 64 << 20;
const MAX_TABS: usize = 8;
const MAX_POOL_CONNS: usize = 8;
const POOL_IDLE_TTL_NS: u64 = 10_000_000_000; // 10 s: avoid Cloudflare/nginx idle close stalls
const PAGE_IO_TIMEOUT_MS: u32 = 10_000;
const POOLED_FIRST_BYTE_MS: u32 = 1_500;
const ASSET_IO_TIMEOUT_MS: u32 = 1_500;
const ASSET_TOTAL_BUDGET_NS: u64 = 1_800_000_000; // 1.8 s max total sub-resource budget per page
const MAX_IMAGE_CACHE: usize = 48;

const KEY_WIN: u64 = 1;
const KEY_TICK: u64 = 2;

// Clean, minimal 2-row top chrome (78 px total).
const TAB_BAR_H: i32 = 36;
const NAV_BAR_H: i32 = 42;
const CHROME_TOP: i32 = TAB_BAR_H + NAV_BAR_H;

// ---------------------------------------------------------------------------
// Search Engines
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SearchEngine {
    DuckDuckGo,
    Brave,
    Wikipedia,
}

impl SearchEngine {
    fn label(self) -> &'static str {
        match self {
            Self::DuckDuckGo => "DuckDuckGo",
            Self::Brave => "Brave",
            Self::Wikipedia => "Wikipedia",
        }
    }

    fn next(self) -> Self {
        match self {
            Self::DuckDuckGo => Self::Brave,
            Self::Brave => Self::Wikipedia,
            Self::Wikipedia => Self::DuckDuckGo,
        }
    }

    fn resolve_input(self, input: &str) -> Url {
        let s = input.trim();
        if let Some(u) = Url::parse(s) {
            return u;
        }
        if !s.contains(' ') && (s.contains('.') || s.starts_with("localhost") || s.contains(':')) {
            let cand = format!("https://{s}");
            if let Some(u) = Url::parse(&cand) {
                return u;
            }
        }
        let q = percent_encode_query(s);
        match self {
            Self::DuckDuckGo => Url {
                scheme: Scheme::Https,
                host: String::from("lite.duckduckgo.com"),
                port: 443,
                path_and_query: format!("/lite/?q={q}"),
            },
            Self::Brave => Url {
                scheme: Scheme::Https,
                host: String::from("search.brave.com"),
                port: 443,
                path_and_query: format!("/search?q={q}"),
            },
            Self::Wikipedia => Url {
                scheme: Scheme::Https,
                host: String::from("en.wikipedia.org"),
                port: 443,
                path_and_query: format!("/w/index.php?search={q}"),
            },
        }
    }
}

/// Unwrap DuckDuckGo redirect links (`//duckduckgo.com/l/?uddg=https%3A%2F%2F...`) directly
/// into the real destination URL for faster 1-hop navigation.
fn unwrap_search_redirect(href: &str) -> Option<String> {
    let pos = href.find("uddg=")?;
    let rest = &href[pos + 5..];
    let end = rest.find('&').unwrap_or(rest.len());
    let decoded = percent_decode(&rest[..end]);
    if decoded.starts_with("https://") || decoded.starts_with("http://") {
        Some(decoded)
    } else {
        None
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Persistent HTTP/1.1 Keep-Alive + TLS 1.3 Connection Pool
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum SecurityState {
    Local,
    Tls13,
    HttpPlain,
    Error,
}

enum Transport {
    Plain(TcpStream),
    Tls { stream: TcpStream, tls: Box<TlsClient> },
}

impl Transport {
    fn write_all(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Self::Plain(s) => s.write_all(data).map_err(|e| format!("TCP write: {}", sys::status(e))),
            Self::Tls { stream, tls } => {
                tls.write_app(data).map_err(|e| format!("TLS encrypt: {:?}", e))?;
                let out = tls.take_tx();
                if !out.is_empty() {
                    stream.write_all(&out).map_err(|e| format!("TLS write: {}", sys::status(e)))?;
                }
                Ok(())
            }
        }
    }

    fn read(&mut self, out: &mut [u8], timeout_ms: u32) -> Result<usize, String> {
        match self {
            Self::Plain(s) => s.read(out, timeout_ms).map_err(|e| format!("TCP read: {}", sys::status(e))),
            Self::Tls { stream, tls } => {
                let mut tmp = [0u8; 16_384];
                loop {
                    let avail = tls.read_app(out);
                    if avail > 0 {
                        return Ok(avail);
                    }
                    if tls.state() == TlsState::Closed {
                        return Ok(0);
                    }
                    let n = match stream.read(&mut tmp, timeout_ms) {
                        Ok(0) => return Ok(0),
                        Ok(n) => n,
                        Err(e) => return Err(format!("TLS read: {}", sys::status(e))),
                    };
                    tls.feed_rx(&tmp[..n]).map_err(|e| format!("TLS record: {:?}", e))?;
                    let tx = tls.take_tx();
                    if !tx.is_empty() {
                        let _ = stream.write_all(&tx);
                    }
                    let got = tls.read_app(out);
                    if got > 0 {
                        return Ok(got);
                    }
                    if tls.state() == TlsState::Closed {
                        return Ok(0);
                    }
                }
            }
        }
    }

    /// 0 ms non-blocking liveness probe before reusing a pooled idle connection.
    /// Drains any idle post-handshake TLS records (like `NewSessionTicket`) and immediately
    /// detects peer `FIN` / `RST` / `close_notify` so we never stall on a dead pooled socket.
    fn probe_alive(&mut self) -> bool {
        let mut tmp = [0u8; 4096];
        match self {
            Self::Plain(s) => matches!(s.read(&mut tmp, 0), Err(sys::ERR_SHOULD_WAIT)),
            Self::Tls { stream, tls } => {
                if !tls.is_connected() || tls.app_rx_available() > 0 {
                    return false;
                }
                for _ in 0..4 {
                    match stream.read(&mut tmp, 0) {
                        Err(sys::ERR_SHOULD_WAIT) => return tls.is_connected(),
                        Ok(0) | Err(_) => return false,
                        Ok(n) => {
                            if tls.feed_rx(&tmp[..n]).is_err() {
                                return false;
                            }
                            let tx = tls.take_tx();
                            if !tx.is_empty() && stream.write_all(&tx).is_err() {
                                return false;
                            }
                            if !tls.is_connected() || tls.app_rx_available() > 0 {
                                return false;
                            }
                        }
                    }
                }
                tls.is_connected()
            }
        }
    }

    fn is_reusable(&self) -> bool {
        match self {
            Self::Plain(_) => true,
            Self::Tls { tls, .. } => tls.is_connected() && tls.app_rx_available() == 0,
        }
    }

    fn close(self) {
        match self {
            Self::Plain(s) => s.close(),
            Self::Tls { stream, .. } => stream.close(),
        }
    }
}

struct PooledConn {
    scheme: Scheme,
    host: String,
    port: u16,
    tr: Transport,
    sec: SecurityState,
    last_used_ns: u64,
}

struct ConnPool {
    net_ep: Handle,
    clock_ep: Handle,
    roots: Option<Arc<Vec<Vec<u8>>>>,
    conns: Vec<PooledConn>,
}

impl ConnPool {
    fn new(net_ep: Handle, clock_ep: Handle) -> Self {
        Self {
            net_ep,
            clock_ep,
            roots: None,
            conns: Vec::with_capacity(MAX_POOL_CONNS),
        }
    }

    fn evict_expired(&mut self) {
        let now = sys::clock_ns();
        let mut i = 0;
        while i < self.conns.len() {
            if now.saturating_sub(self.conns[i].last_used_ns) > POOL_IDLE_TTL_NS {
                let old = self.conns.remove(i);
                old.tr.close();
            } else {
                i += 1;
            }
        }
    }

    fn take(&mut self, url: &Url) -> Option<(Transport, SecurityState)> {
        self.evict_expired();
        while let Some(pos) = self
            .conns
            .iter()
            .position(|c| c.scheme == url.scheme && c.port == url.port && c.host == url.host)
        {
            let mut c = self.conns.remove(pos);
            if c.tr.probe_alive() {
                return Some((c.tr, c.sec));
            }
            c.tr.close();
        }
        None
    }

    fn put(&mut self, url: &Url, tr: Transport, sec: SecurityState) {
        if !tr.is_reusable() {
            tr.close();
            return;
        }
        self.evict_expired();
        if self.conns.len() >= MAX_POOL_CONNS {
            let old = self.conns.remove(0);
            old.tr.close();
        }
        self.conns.push(PooledConn {
            scheme: url.scheme,
            host: url.host.clone(),
            port: url.port,
            tr,
            sec,
            last_used_ns: sys::clock_ns(),
        });
    }

    fn connect_fresh(&mut self, url: &Url, timeout_ms: u32) -> Result<(Transport, SecurityState), String> {
        if self.net_ep == 0 {
            return Err(String::from("net:client permission not granted"));
        }
        let ip = if let Some(lit) = dosnet::parse_ipv4(&url.host) {
            lit
        } else {
            net::resolve(self.net_ep, &url.host)
                .map_err(|e| format!("DNS lookup '{}' failed: {}", url.host, sys::status(e)))?
        };
        let mut stream = TcpStream::connect(self.net_ep, ip, url.port, timeout_ms)
            .map_err(|e| format!("TCP connect {}:{} failed: {}", url.host, url.port, sys::status(e)))?;

        if url.scheme == Scheme::Http {
            return Ok((Transport::Plain(stream), SecurityState::HttpPlain));
        }

        if self.roots.is_none() {
            self.roots = Some(Arc::new(load_system_roots()?));
        }
        let roots = Arc::clone(self.roots.as_ref().unwrap());
        let now_unix = if self.clock_ep != 0
            && let Some(b) = time::query(self.clock_ep)
            && b.now().0 > 0
        {
            b.now().to_unix_secs()
        } else {
            1_760_000_000
        };
        let mut rand160 = [0u8; 160];
        net::random_bytes(&mut rand160).map_err(|e| format!("CSPRNG failed: {}", sys::status(e)))?;
        let mut tls = TlsClient::new_with_shared_roots(
            &url.host,
            roots,
            Vec::new(),
            Some(b"http/1.1"),
            now_unix,
            &rand160,
        );
        let mut buf = [0u8; 16_384];
        let dl = sys::clock_ns() + u64::from(timeout_ms) * 1_000_000;
        while !tls.is_connected() {
            let out = tls.take_tx();
            if !out.is_empty()
                && let Err(e) = stream.write_all(&out)
            {
                stream.close();
                return Err(format!("TLS handshake write failed: {}", sys::status(e)));
            }
            if sys::clock_ns() >= dl {
                stream.close();
                return Err(format!("TLS handshake with {} timed out", url.host));
            }
            let rem_ms = ((dl.saturating_sub(sys::clock_ns())) / 1_000_000).clamp(50, u64::from(timeout_ms)) as u32;
            match stream.read(&mut buf, rem_ms) {
                Ok(0) => {
                    stream.close();
                    return Err(format!("TLS handshake closed by {}", url.host));
                }
                Ok(n) => {
                    if let Err(e) = tls.feed_rx(&buf[..n]) {
                        let alert = tls.take_tx();
                        if !alert.is_empty() {
                            let _ = stream.write_all(&alert);
                        }
                        stream.close();
                        return Err(format!("TLS verification failed ({}): {:?}", url.host, e));
                    }
                }
                Err(e) => {
                    stream.close();
                    return Err(format!("TLS handshake read error: {}", sys::status(e)));
                }
            }
        }
        let tail = tls.take_tx();
        if !tail.is_empty() {
            let _ = stream.write_all(&tail);
        }
        Ok((Transport::Tls { stream, tls: Box::new(tls) }, SecurityState::Tls13))
    }

    /// Execute an HTTP/1.1 request over a live pooled GET connection (with fast 1.5 s failover
    /// to a fresh connection on stale EOF/timeout) or a fresh connection for POST.
    #[allow(clippy::too_many_arguments)]
    fn send_and_read_head(
        &mut self,
        url: &Url,
        method: Method,
        accept_gzip: bool,
        accept: Option<&str>,
        cookie_hdr: Option<&str>,
        referer: Option<&str>,
        post_body: Option<&str>,
        timeout_ms: u32,
    ) -> Result<(Transport, SecurityState, ResponseHead, Vec<u8>), String> {
        let req = build_request_ex(
            method,
            url,
            accept_gzip,
            true,
            accept,
            cookie_hdr,
            referer,
            post_body,
        );
        let allow_pool = method == Method::Get;
        for attempt in 0..2 {
            let (mut tr, sec, from_pool) = if attempt == 0
                && allow_pool
                && let Some((tr, sec)) = self.take(url)
            {
                (tr, sec, true)
            } else {
                let (tr, sec) = self.connect_fresh(url, timeout_ms)?;
                (tr, sec, false)
            };

            if let Err(e) = tr.write_all(req.as_bytes()) {
                tr.close();
                if from_pool {
                    continue;
                }
                return Err(e);
            }

            let mut raw = Vec::with_capacity(4096);
            let mut tmp = [0u8; 16_384];
            let head_opt: Option<ResponseHead> = loop {
                if let Some(parsed) = parse_response_head(&raw) {
                    match parsed {
                        Ok(h) => break Some(h),
                        Err(e) => {
                            tr.close();
                            return Err(String::from(e));
                        }
                    }
                }
                if raw.len() > 32 * 1024 {
                    tr.close();
                    return Err(String::from("HTTP response headers too large"));
                }
                let wait_ms = if from_pool && raw.is_empty() {
                    timeout_ms.min(POOLED_FIRST_BYTE_MS)
                } else {
                    timeout_ms
                };
                match tr.read(&mut tmp, wait_ms) {
                    Ok(0) => {
                        if from_pool && raw.is_empty() {
                            break None;
                        }
                        tr.close();
                        return Err(String::from("Connection closed before HTTP headers"));
                    }
                    Ok(n) => raw.extend_from_slice(&tmp[..n]),
                    Err(e) => {
                        if from_pool && raw.is_empty() {
                            break None;
                        }
                        tr.close();
                        return Err(e);
                    }
                }
            };
            let Some(head) = head_opt else {
                tr.close();
                continue;
            };
            let initial = raw[head.header_bytes..].to_vec();
            return Ok((tr, sec, head, initial));
        }
        Err(String::from("HTTP connection failed after retry"))
    }
}

fn load_system_roots() -> Result<Vec<Vec<u8>>, String> {
    let ns = Namespace::get();
    let Some((dir_h, rest)) = ns.resolve(b"/sys/certs/roots.der") else {
        return Err(String::from("/sys/certs/roots.der is not in this app's namespace"));
    };
    let dir = ManuallyDrop::new(FsNode::from(dir_h));
    let (f, _, sz) = dir
        .open(rest, 0, fp::R_READ)
        .map_err(|e| format!("cannot open roots.der: {}", fp::message(e)))?;
    let len = sz as usize;
    if len == 0 || len > 512 * 1024 {
        return Err(String::from("roots.der has invalid size"));
    }
    let mut buf = vec![0u8; len];
    let mut off = 0usize;
    while off < len {
        let n = f
            .read(off as u64, &mut buf[off..])
            .map_err(|e| format!("cannot read roots.der: {}", fp::message(e)))?;
        if n == 0 {
            break;
        }
        off += n;
    }
    let roots = dosnet::roots::parse_der_bundle(&buf[..off])
        .ok_or_else(|| String::from("roots.der is malformed"))?;
    if roots.is_empty() {
        return Err(String::from("roots.der contained no valid root certificates"));
    }
    Ok(roots)
}

/// Read an HTTP response body, returning `(decoded_bytes, keep_alive_clean)`.
fn read_response_body(
    tr: &mut Transport,
    head: &ResponseHead,
    initial: &[u8],
    limit: usize,
    timeout_ms: u32,
) -> Result<(Vec<u8>, bool), String> {
    let mut body = Vec::new();
    let mut chunked = ChunkedDecoder::new();
    let mut raw_len: u64 = 0;

    if head.chunked {
        chunked.push(initial, &mut body).map_err(String::from)?;
    } else {
        let take = match head.content_length {
            Some(cl) => (initial.len() as u64).min(cl) as usize,
            None => initial.len(),
        };
        let room = limit.saturating_sub(body.len());
        body.extend_from_slice(&initial[..take.min(room)]);
        raw_len += take as u64;
    }

    let mut tmp = [0u8; 16_384];
    let mut eof = false;
    while body.len() < limit
        && (!head.chunked || !chunked.done)
        && head.content_length.is_none_or(|cl| raw_len < cl)
    {
        // For close-delimited responses (neither chunked nor Content-Length), avoid waiting 10 s
        // once we already have bytes and the peer pauses.
        let read_to = if !head.chunked && head.content_length.is_none() && !body.is_empty() {
            timeout_ms.min(2_000)
        } else {
            timeout_ms
        };
        let n = match tr.read(&mut tmp, read_to) {
            Ok(n) => n,
            Err(_) if !head.chunked && head.content_length.is_none() && !body.is_empty() => {
                eof = true;
                break;
            }
            Err(e) => return Err(e),
        };
        if n == 0 {
            eof = true;
            break;
        }
        if head.chunked {
            chunked.push(&tmp[..n], &mut body).map_err(String::from)?;
        } else {
            let take = match head.content_length {
                Some(cl) => (n as u64).min(cl.saturating_sub(raw_len)) as usize,
                None => n,
            };
            let room = limit.saturating_sub(body.len());
            body.extend_from_slice(&tmp[..take.min(room)]);
            raw_len += take as u64;
        }
    }

    let clean_framing = !eof
        && !head.connection_close
        && ((head.chunked && chunked.done)
            || head.content_length.is_some_and(|cl| raw_len == cl));

    let decoded = if head.content_encoding.contains("gzip") {
        gunzip(&body, limit).map_err(|e| format!("gzip decode error: {:?}", e))?
    } else if head.content_encoding.contains("deflate") {
        inflate_zlib(&body, limit).map_err(|e| format!("deflate decode error: {:?}", e))?
    } else {
        body
    };
    Ok((decoded, clean_framing))
}

fn open_download_file(filename: &str) -> Result<(FsNode, String), String> {
    let ns = Namespace::get();
    for base in ["/home", "/data"] {
        let Some((dir_h, _)) = ns.resolve(base.as_bytes()) else { continue };
        let dir = ManuallyDrop::new(FsNode::from(dir_h));
        if dir.stat().is_ok_and(|st| (st.rights & fp::R_WRITE) != 0) {
            let _ = dir.open(b"Downloads", fp::O_DIRECTORY | fp::O_CREATE, fp::R_READ | fp::R_WRITE);
            let rel = format!("Downloads/{filename}");
            if let Ok((f, _, _)) = dir.open(rel.as_bytes(), fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE) {
                return Ok((f, format!("{base}/{rel}")));
            }
        }
    }
    Err(String::from("No writable Downloads directory (grant files:write permission)"))
}

fn hex_short(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(16);
    for &b in &digest[..8] {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xF) as usize] as char);
    }
    s
}

#[derive(Clone)]
struct DownloadRecord {
    filename: String,
    full_path: String,
    bytes: u64,
    sha256_short: String,
    is_foreign_app: bool,
    kept: bool,
}

#[derive(Clone)]
struct CachedImage {
    url: String,
    width: u32,
    height: u32,
    pixels: Arc<Vec<u32>>,
}

enum FetchOutcome {
    Page {
        final_url: Url,
        security: SecurityState,
        dom: alloc::boxed::Box<DomTree>,
        info: String,
    },
    ImagePage {
        final_url: Url,
        security: SecurityState,
        width: u32,
        height: u32,
        pixels: Arc<Vec<u32>>,
        info: String,
    },
    Downloaded {
        security: SecurityState,
        record: DownloadRecord,
    },
}

#[allow(clippy::too_many_arguments)]
fn fetch_url(
    pool: &mut ConnPool,
    cookies: &mut CookieJar,
    start_url: Url,
    mut method: Method,
    mut post_body: Option<String>,
    referer: Option<String>,
    force_download: bool,
) -> Result<FetchOutcome, String> {
    let mut cur = start_url;
    let mut cur_referer = referer;
    for _hop in 0..=MAX_REDIRECTS {
        let cookie_hdr = cookies.header_for(&cur);
        let (mut tr, sec, head, initial_body) = pool.send_and_read_head(
            &cur,
            method,
            !force_download,
            None,
            cookie_hdr.as_deref(),
            cur_referer.as_deref(),
            post_body.as_deref(),
            PAGE_IO_TIMEOUT_MS,
        )?;

        for sc in &head.set_cookies {
            cookies.store_from_header(&cur, sc);
        }

        if head.is_redirect()
            && let Some(ref loc) = head.location
            && let Some(next) = cur.resolve(loc)
        {
            let can_reuse = !head.connection_close
                && head.content_length.is_some_and(|cl| cl <= 8192);
            if can_reuse {
                if let Ok((_, true)) = read_response_body(&mut tr, &head, &initial_body, 8192, 800) {
                    pool.put(&cur, tr, sec);
                } else {
                    tr.close();
                }
            } else {
                tr.close();
            }
            cur_referer = Some(cur.to_string_url());
            cur = next;
            if matches!(head.status, 301..=303) {
                method = Method::Get;
                post_body = None;
            }
            continue;
        }

        let do_download = force_download || head.should_download(&cur);
        if do_download {
            let fname = head.download_filename(&cur);
            let (file, full_path) = open_download_file(&fname)?;
            let mut hasher = Sha256::new();
            let mut written: u64 = 0;
            let mut magic = [0u8; 4];
            let mut magic_len = 0usize;
            let mut chunked = ChunkedDecoder::new();

            let write_piece = |bytes: &[u8],
                               written: &mut u64,
                               magic: &mut [u8; 4],
                               magic_len: &mut usize,
                               hasher: &mut Sha256|
             -> Result<(), String> {
                if bytes.is_empty() {
                    return Ok(());
                }
                if written.saturating_add(bytes.len() as u64) > MAX_DOWNLOAD_BYTES {
                    return Err(String::from("download exceeded 64 MiB safety limit"));
                }
                for &b in bytes {
                    if *magic_len < 4 {
                        magic[*magic_len] = b;
                        *magic_len += 1;
                    } else {
                        break;
                    }
                }
                hasher.update(bytes);
                let mut off = 0usize;
                while off < bytes.len() {
                    let w = file
                        .write(*written, &bytes[off..])
                        .map_err(|e| format!("disk write failed: {}", fp::message(e)))?;
                    if w == 0 {
                        return Err(String::from("disk write stalled"));
                    }
                    *written += w as u64;
                    off += w;
                }
                Ok(())
            };

            let mut dec_buf = Vec::new();
            if head.chunked {
                chunked.push(&initial_body, &mut dec_buf).map_err(String::from)?;
                write_piece(&dec_buf, &mut written, &mut magic, &mut magic_len, &mut hasher)?;
                dec_buf.clear();
            } else {
                write_piece(&initial_body, &mut written, &mut magic, &mut magic_len, &mut hasher)?;
            }

            let mut tmp = [0u8; 16_384];
            while (!head.chunked || !chunked.done)
                && head.content_length.is_none_or(|cl| written < cl)
            {
                let n = tr.read(&mut tmp, PAGE_IO_TIMEOUT_MS)?;
                if n == 0 {
                    break;
                }
                if head.chunked {
                    chunked.push(&tmp[..n], &mut dec_buf).map_err(String::from)?;
                    write_piece(&dec_buf, &mut written, &mut magic, &mut magic_len, &mut hasher)?;
                    dec_buf.clear();
                } else {
                    let take = match head.content_length {
                        Some(cl) => (n as u64).min(cl.saturating_sub(written)) as usize,
                        None => n,
                    };
                    write_piece(&tmp[..take], &mut written, &mut magic, &mut magic_len, &mut hasher)?;
                }
            }
            let _ = file.sync();
            tr.close();
            let digest = hasher.finish();
            let is_foreign_app = (magic_len >= 2 && &magic[..2] == b"MZ")
                || (magic_len >= 4 && &magic[..4] == b"\x7FELF");
            return Ok(FetchOutcome::Downloaded {
                security: sec,
                record: DownloadRecord {
                    filename: fname,
                    full_path,
                    bytes: written,
                    sha256_short: hex_short(&digest),
                    is_foreign_app,
                    kept: false,
                },
            });
        }

        if head.is_image() {
            let (decoded, reusable) = read_response_body(&mut tr, &head, &initial_body, MAX_IMAGE_BYTES, PAGE_IO_TIMEOUT_MS)?;
            if reusable { pool.put(&cur, tr, sec); } else { tr.close(); }
            if let Some(img) = decode_image(&decoded, 960, 640) {
                let info = format!("HTTP {} {}x{}", head.status, img.width, img.height);
                return Ok(FetchOutcome::ImagePage {
                    final_url: cur,
                    security: sec,
                    width: img.width,
                    height: img.height,
                    pixels: Arc::new(img.pixels),
                    info,
                });
            }
            return Err(String::from("unsupported or corrupted image"));
        }

        let (decoded, reusable) = read_response_body(&mut tr, &head, &initial_body, MAX_HTML_BYTES, PAGE_IO_TIMEOUT_MS)?;
        if reusable { pool.put(&cur, tr, sec); } else { tr.close(); }

        let text_body = String::from_utf8_lossy(&decoded);
        let dom = if head.content_type.to_ascii_lowercase().contains("text/plain")
            || head.content_type.to_ascii_lowercase().contains("application/json")
        {
            DomTree::from_plain_text(&cur.host, &text_body)
        } else {
            DomTree::parse(&text_body)
        };
        if let Some(ref refresh) = dom.meta_refresh
            && let Some(next) = cur.resolve(refresh)
            && next != cur
        {
            cur_referer = Some(cur.to_string_url());
            cur = next;
            method = Method::Get;
            post_body = None;
            continue;
        }
        let info = format!("HTTP {} {} B", head.status, decoded.len());
        return Ok(FetchOutcome::Page {
            final_url: cur,
            security: sec,
            dom: alloc::boxed::Box::new(dom),
            info,
        });
    }
    Err(String::from("Too many HTTP redirects"))
}

fn fetch_subresource(
    pool: &mut ConnPool,
    cookies: &mut CookieJar,
    url: &Url,
    method: Method,
    body: Option<&str>,
    accept: &str,
    limit: usize,
) -> Option<(i32, Vec<u8>)> {
    let mut cur = url.clone();
    for _ in 0..2 {
        let ck = cookies.header_for(&cur);
        let (mut tr, sec, head, initial) = pool
            .send_and_read_head(
                &cur,
                method,
                true,
                Some(accept),
                ck.as_deref(),
                None,
                body,
                ASSET_IO_TIMEOUT_MS,
            )
            .ok()?;
        for sc in &head.set_cookies {
            cookies.store_from_header(&cur, sc);
        }
        if head.is_redirect()
            && let Some(ref loc) = head.location
            && let Some(next) = cur.resolve(loc)
        {
            tr.close();
            cur = next;
            continue;
        }
        let (bytes, reusable) = read_response_body(&mut tr, &head, &initial, limit, ASSET_IO_TIMEOUT_MS).ok()?;
        if reusable { pool.put(&cur, tr, sec); } else { tr.close(); }
        return Some((i32::from(head.status), bytes));
    }
    None
}

fn is_blocked_script_host(host: &str) -> bool {
    const BLOCKED: &[&str] = &[
        "googletagmanager.com",
        "google-analytics.com",
        "doubleclick.net",
        "connect.facebook.net",
        "analytics.",
        "hotjar.com",
        "segment.com",
        "sentry.io",
        "clarity.ms",
        "adsbygoogle",
    ];
    BLOCKED.iter().any(|b| host.contains(b))
}

fn start_page_html(engine: SearchEngine) -> String {
    let (action, qname) = match engine {
        SearchEngine::DuckDuckGo => ("https://lite.duckduckgo.com/lite/", "q"),
        SearchEngine::Brave => ("https://search.brave.com/search", "q"),
        SearchEngine::Wikipedia => ("https://en.wikipedia.org/w/index.php", "search"),
    };
    format!(
        "<!doctype html><html><head><title>New Tab</title>\
        <style>\
          body {{ margin: 0; padding: 20px; background: #ffffff; color: #1a202c; }}\
          .hero {{ max-width: 660px; margin: 72px auto 24px auto; text-align: center; }}\
          .hero h1 {{ font-size: 32px; margin: 0 0 20px 0; color: #0f172a; }}\
          .search-wrap {{ max-width: 620px; margin: 0 auto 28px auto; padding: 14px 16px; background: #f8fafc; border: 1px solid #d8dee9; border-radius: 12px; text-align: center; }}\
          .links {{ display: flex; justify-content: center; gap: 14px; max-width: 640px; margin: 0 auto; }}\
          .card {{ background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; padding: 12px; text-align: center; }}\
          .card a {{ font-size: 14px; font-weight: bold; text-decoration: none; }}\
        </style></head>\
        <body>\
          <div class=\"hero\"><h1>{}</h1></div>\
          <div class=\"search-wrap\">\
            <form action=\"{action}\" method=\"get\">\
              <input type=\"search\" name=\"{qname}\" placeholder=\"Search the web...\" style=\"width: 400px\">\
              <button type=\"submit\">Search</button>\
            </form>\
          </div>\
          <div class=\"links\">\
            <div class=\"card\"><a href=\"https://lite.duckduckgo.com/lite/\">DuckDuckGo</a></div>\
            <div class=\"card\"><a href=\"https://search.brave.com/\">Brave</a></div>\
            <div class=\"card\"><a href=\"https://en.wikipedia.org/wiki/Main_Page\">Wikipedia</a></div>\
            <div class=\"card\"><a href=\"https://news.ycombinator.com/\">Hacker News</a></div>\
            <div class=\"card\"><a href=\"https://github.com/\">GitHub</a></div>\
          </div>\
        </body></html>",
        engine.label()
    )
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn error_page_html(url: &str, err: &str) -> String {
    let url = html_escape(url);
    let err = html_escape(err);
    format!(
        "<!doctype html><html><head><title>Unable to Load</title>\
        <style>\
          .box {{ max-width: 600px; margin: 56px auto; padding: 24px; background: #fef2f2; border: 1px solid #fca5a5; border-radius: 12px; }}\
          .box h2 {{ color: #b91c1c; margin: 0 0 10px 0; }}\
          .url {{ color: #475569; font-family: monospace; font-size: 13px; }}\
        </style></head>\
        <body><div class=\"box\">\
          <h2>Can't reach this page</h2>\
          <p class=\"url\">{url}</p>\
          <p>{err}</p>\
        </div></body></html>"
    )
}

// ---------------------------------------------------------------------------
// Direct-Canvas Browser State
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum FocusTarget {
    None,
    Omnibox,
    PageInput(usize),
}

struct Tab {
    addr: String,
    current_url: Option<Url>,
    security: SecurityState,
    dom: DomTree,
    sheet: Stylesheet,
    js: Option<JsEngine>,
    layout: Option<LayoutResult>,
    layout_w: i32,
    standalone_image: Option<(u32, u32, Arc<Vec<u32>>)>,
    scroll_y: i32,
    history: Vec<String>,
    hist_idx: usize,
}

impl Tab {
    fn new_home(engine: SearchEngine) -> Self {
        let html = start_page_html(engine);
        let dom = DomTree::parse(&html);
        let mut sheet = Stylesheet::default();
        for s in &dom.inline_styles {
            sheet.parse_into(s);
        }
        Self {
            addr: String::new(),
            current_url: None,
            security: SecurityState::Local,
            dom,
            sheet,
            js: None,
            layout: None,
            layout_w: 0,
            standalone_image: None,
            scroll_y: 0,
            history: Vec::new(),
            hist_idx: 0,
        }
    }

    fn short_title(&self) -> String {
        let raw = if !self.dom.title.is_empty() {
            self.dom.title.as_str()
        } else if let Some(ref u) = self.current_url {
            u.host.as_str()
        } else {
            "New Tab"
        };
        raw.chars().take(18).collect()
    }

    fn invalidate_layout(&mut self) {
        self.layout = None;
    }
}

#[derive(Clone, Copy)]
struct ChromeRect {
    rect: Rect,
    action: ChromeAction,
}

#[derive(Clone, Copy)]
enum ChromeAction {
    SelectTab(usize),
    CloseTab(usize),
    NewTab,
    Back,
    Forward,
    Reload,
    Omnibox,
    CycleSearch,
    ToggleDownloads,
    RunDownload(usize),
    KeepDownload(usize),
    CloseDownloads,
}

struct Browser {
    pool: ConnPool,
    appmgr_ep: Handle,
    cookies: CookieJar,
    downloads: Vec<DownloadRecord>,
    image_cache: Vec<CachedImage>,
    tabs: Vec<Tab>,
    active_tab: usize,
    search_engine: SearchEngine,
    show_downloads: bool,
    focus: FocusTarget,
    omni_selected: bool,
    omni_rect: Rect,
    caret: usize,
    hover_x: i32,
    hover_y: i32,
    hover_url: Option<String>,
    chrome_hits: Vec<ChromeRect>,
    prev_buttons: u8,
    scrollbar_drag: bool,
    theme: Theme,
    dirty: bool,
}

impl Browser {
    fn new(theme: Theme) -> Self {
        let net_ep = net::client_endpoint();
        let clock_ep = svc::endpoint(b"clock.time");
        let appmgr_ep = svc::endpoint(b"appmgr.admin");
        let search_engine = SearchEngine::DuckDuckGo;
        Self {
            pool: ConnPool::new(net_ep, clock_ep),
            appmgr_ep,
            cookies: CookieJar::new(),
            downloads: Vec::new(),
            image_cache: Vec::new(),
            tabs: vec![Tab::new_home(search_engine)],
            active_tab: 0,
            search_engine,
            show_downloads: false,
            focus: FocusTarget::Omnibox,
            omni_selected: false,
            omni_rect: Rect::new(0, 0, 0, 0),
            caret: 0,
            hover_x: -1,
            hover_y: -1,
            hover_url: None,
            chrome_hits: Vec::with_capacity(32),
            prev_buttons: 0,
            scrollbar_drag: false,
            theme,
            dirty: true,
        }
    }

    fn tab(&self) -> &Tab {
        &self.tabs[self.active_tab]
    }

    fn tab_mut(&mut self) -> &mut Tab {
        &mut self.tabs[self.active_tab]
    }

    fn ensure_layout(&mut self, view_w: i32, font: &FontEngine<'_>) {
        let img_sizes: Vec<(String, u32, u32)> = self
            .image_cache
            .iter()
            .map(|c| (c.url.clone(), c.width, c.height))
            .collect();
        let tab = &mut self.tabs[self.active_tab];
        if tab.standalone_image.is_some() {
            return;
        }
        if tab.layout.is_some() && tab.layout_w == view_w && !tab.dom.dirty {
            return;
        }
        tab.dom.dirty = false;
        let laid = layout_dom(&tab.dom, &tab.sheet, view_w, false, &img_sizes, |text, sz, bold, mono| {
            let face = if mono {
                Face::Mono
            } else if bold {
                Face::SansSemiBold
            } else {
                Face::Sans
            };
            font.measure(FontStyle::px(face, u32::from(sz)), text) as i32
        });
        tab.layout_w = view_w;
        tab.layout = Some(laid);
    }

    fn navigate_input(&mut self, raw: &str, force_dl: bool) {
        let t = raw.trim();
        if t.is_empty() {
            return;
        }
        let url = self.search_engine.resolve_input(t);
        self.navigate_url(url, Method::Get, None, force_dl, true);
    }

    fn navigate_link(&mut self, href: &str) {
        if let Some(direct) = unwrap_search_redirect(href)
            && let Some(u) = Url::parse(&direct)
        {
            self.navigate_url(u, Method::Get, None, false, true);
            return;
        }
        let resolved = if let Some(ref base) = self.tab().current_url {
            base.resolve(href)
        } else {
            Url::parse(href)
        };
        if let Some(u) = resolved {
            self.navigate_url(u, Method::Get, None, false, true);
        }
    }

    fn navigate_url(
        &mut self,
        url: Url,
        method: Method,
        post_body: Option<String>,
        force_dl: bool,
        push_history: bool,
    ) {
        self.navigate_url_inner(url, method, post_body, force_dl, push_history, 0);
    }

    fn navigate_url_inner(
        &mut self,
        url: Url,
        method: Method,
        post_body: Option<String>,
        force_dl: bool,
        push_history: bool,
        js_depth: u8,
    ) {
        let referer = self.tab().current_url.as_ref().map(Url::to_string_url);
        let url_s = url.to_string_url();
        self.tab_mut().addr = url_s.clone();
        self.show_downloads = false;
        self.focus = FocusTarget::None;
        self.omni_selected = false;

        match fetch_url(
            &mut self.pool,
            &mut self.cookies,
            url,
            method,
            post_body,
            referer,
            force_dl,
        ) {
            Ok(FetchOutcome::Page { final_url, security, dom, .. }) => {
                let mut dom = *dom;
                let final_str = final_url.to_string_url();
                let asset_dl = sys::clock_ns().saturating_add(ASSET_TOTAL_BUDGET_NS);

                // 1. Parse inline CSS + up to 3 external stylesheets within the fast time budget.
                let mut sheet = Stylesheet::default();
                for css_href in dom.external_css.clone().into_iter().take(3) {
                    if sys::clock_ns() >= asset_dl {
                        break;
                    }
                    if let Some(css_url) = final_url.resolve(&css_href)
                        && let Some((st, bytes)) = fetch_subresource(
                            &mut self.pool,
                            &mut self.cookies,
                            &css_url,
                            Method::Get,
                            None,
                            "text/css,*/*;q=0.1",
                            MAX_CSS_BYTES,
                        )
                        && (200..400).contains(&st)
                    {
                        sheet.parse_into(&String::from_utf8_lossy(&bytes));
                    }
                }
                for inline in &dom.inline_styles {
                    sheet.parse_into(inline);
                }

                // 2. Run sandboxed JS (inline + up to 3 external non-tracker scripts within budget).
                let ck = self.cookies.header_for(&final_url).unwrap_or_default();
                let mut js_opt = JsEngine::new(final_str.clone(), ck);
                let mut pending_nav: Option<String> = None;
                if let Some(ref mut engine) = js_opt {
                    let mut fetched_ext = 0usize;
                    let scripts = dom.scripts.clone();
                    for sc in scripts {
                        let code = match sc {
                            ScriptEntry::Inline(c) => c,
                            ScriptEntry::External(src) => {
                                if fetched_ext >= 3 || sys::clock_ns() >= asset_dl {
                                    continue;
                                }
                                let Some(js_url) = final_url.resolve(&src) else { continue };
                                if is_blocked_script_host(&js_url.host) {
                                    continue;
                                }
                                fetched_ext += 1;
                                let Some((st, bytes)) = fetch_subresource(
                                    &mut self.pool,
                                    &mut self.cookies,
                                    &js_url,
                                    Method::Get,
                                    None,
                                    "application/javascript,text/javascript,*/*;q=0.1",
                                    MAX_JS_BYTES,
                                ) else {
                                    continue;
                                };
                                if !(200..400).contains(&st) {
                                    continue;
                                }
                                String::from_utf8_lossy(&bytes).into_owned()
                            }
                        };
                        let pool = &mut self.pool;
                        let cookies = &mut self.cookies;
                        let base = final_url.clone();
                        let mut fetcher = |m: &str, u: &str, b: &str| -> (i32, Vec<u8>) {
                            let Some(tu) = base.resolve(u).or_else(|| Url::parse(u)) else {
                                return (0, Vec::new());
                            };
                            let meth = if m.eq_ignore_ascii_case("POST") { Method::Post } else { Method::Get };
                            fetch_subresource(
                                pool,
                                cookies,
                                &tu,
                                meth,
                                if b.is_empty() { None } else { Some(b) },
                                "*/*",
                                MAX_HTML_BYTES / 4,
                            )
                            .unwrap_or((0, Vec::new()))
                        };
                        let (_, eff) = engine.eval(&mut dom, &code, 200_000, Some(&mut fetcher));
                        for sc_hdr in eff.set_cookies {
                            self.cookies.store_from_header(&final_url, &sc_hdr);
                        }
                        if let Some(nav) = eff.navigate {
                            pending_nav = Some(nav);
                            break;
                        }
                    }
                    if pending_nav.is_none() {
                        let (_, _, eff1) = engine.dispatch_event(&mut dom, -1, "DOMContentLoaded", None, None);
                        let (_, _, eff2) = engine.dispatch_event(&mut dom, -1, "load", None, None);
                        let now_ms = (sys::clock_ns() / 1_000_000) as i64;
                        let (_, eff3) = engine.tick_timers(&mut dom, now_ms, 8, None);
                        if let Some(nav) = eff1.navigate.or(eff2.navigate).or(eff3.navigate) {
                            pending_nav = Some(nav);
                        }
                    }
                }

                // 3. Fetch up to 4 visible images while time budget remains.
                let mut imgs_to_fetch: Vec<(String, Url)> = Vec::new();
                for node in &dom.nodes {
                    if imgs_to_fetch.len() >= 4 {
                        break;
                    }
                    if let dosweb::dom::NodeKind::Element { tag, attrs, .. } = &node.kind
                        && tag == "img"
                        && let Some((_, src)) = attrs.iter().find(|(k, _)| k == "src")
                        && !src.is_empty()
                        && !src.starts_with("data:")
                        && let Some(iu) = final_url.resolve(src)
                    {
                        let abs = iu.to_string_url();
                        if !self.image_cache.iter().any(|c| c.url == *src || c.url == abs)
                            && !imgs_to_fetch.iter().any(|(s, _)| s == src)
                        {
                            imgs_to_fetch.push((src.clone(), iu));
                        }
                    }
                }
                for (raw_src, iu) in imgs_to_fetch {
                    if sys::clock_ns() >= asset_dl {
                        break;
                    }
                    if let Some((st, bytes)) = fetch_subresource(
                        &mut self.pool,
                        &mut self.cookies,
                        &iu,
                        Method::Get,
                        None,
                        "image/png,image/jpeg,image/gif,image/bmp,*/*;q=0.5",
                        MAX_IMAGE_BYTES,
                    ) && (200..400).contains(&st)
                        && let Some(img) = decode_image(&bytes, 640, 420)
                    {
                        if self.image_cache.len() >= MAX_IMAGE_CACHE {
                            self.image_cache.remove(0);
                        }
                        self.image_cache.push(CachedImage {
                            url: raw_src,
                            width: img.width,
                            height: img.height,
                            pixels: Arc::new(img.pixels),
                        });
                    }
                }

                let tab = self.tab_mut();
                tab.addr = final_str.clone();
                tab.current_url = Some(final_url.clone());
                tab.security = security;
                tab.dom = dom;
                tab.sheet = sheet;
                tab.js = js_opt;
                tab.standalone_image = None;
                tab.scroll_y = 0;
                tab.invalidate_layout();
                if push_history {
                    if tab.hist_idx + 1 < tab.history.len() {
                        tab.history.truncate(tab.hist_idx + 1);
                    }
                    if tab.history.last() != Some(&final_str) {
                        tab.history.push(final_str);
                        tab.hist_idx = tab.history.len() - 1;
                    }
                }
                self.dirty = true;

                if js_depth < 5
                    && let Some(nav) = pending_nav
                    && let Some(next_u) = final_url.resolve(&nav)
                    && next_u != final_url
                {
                    self.navigate_url_inner(next_u, Method::Get, None, false, true, js_depth + 1);
                }
            }
            Ok(FetchOutcome::ImagePage { final_url, security, width, height, pixels, .. }) => {
                let final_str = final_url.to_string_url();
                let tab = self.tab_mut();
                tab.addr = final_str.clone();
                tab.current_url = Some(final_url);
                tab.security = security;
                tab.dom = DomTree::new();
                tab.dom.title = String::from("Image");
                tab.js = None;
                tab.standalone_image = Some((width, height, pixels));
                tab.scroll_y = 0;
                tab.invalidate_layout();
                if push_history {
                    if tab.hist_idx + 1 < tab.history.len() {
                        tab.history.truncate(tab.hist_idx + 1);
                    }
                    if tab.history.last() != Some(&final_str) {
                        tab.history.push(final_str);
                        tab.hist_idx = tab.history.len() - 1;
                    }
                }
                self.dirty = true;
            }
            Ok(FetchOutcome::Downloaded { security, record }) => {
                self.tab_mut().security = security;
                self.downloads.insert(0, record);
                self.show_downloads = true;
                self.dirty = true;
            }
            Err(e) => {
                let err_html = error_page_html(&url_s, &e);
                let dom = DomTree::parse(&err_html);
                let mut sheet = Stylesheet::default();
                for s in &dom.inline_styles {
                    sheet.parse_into(s);
                }
                let tab = self.tab_mut();
                tab.security = SecurityState::Error;
                tab.dom = dom;
                tab.sheet = sheet;
                tab.js = None;
                tab.standalone_image = None;
                tab.scroll_y = 0;
                tab.invalidate_layout();
                self.dirty = true;
            }
        }
    }

    fn apply_js_effects(&mut self, eff: JsTurnEffects) {
        if let Some(ref cur) = self.tab().current_url.clone() {
            for sc in eff.set_cookies {
                self.cookies.store_from_header(cur, &sc);
            }
        }
        if let Some(nav) = eff.navigate {
            self.navigate_link(&nav);
            return;
        }
        if eff.reload {
            if let Some(u) = self.tab().current_url.clone() {
                self.navigate_url(u, Method::Get, None, false, false);
            }
            return;
        }
        if eff.back {
            self.go_back();
            return;
        }
        if eff.forward {
            self.go_forward();
            return;
        }
        if let Some(fid) = eff.submit_form {
            self.submit_form(fid);
        }
    }

    fn submit_form(&mut self, form_id: usize) {
        if self.dispatch_tab_event(form_id as i64, "submit", None) {
            return;
        }
        let Some((action, method, fields)) = self.tab().dom.collect_form_data(form_id) else {
            return;
        };
        let mut pairs = String::new();
        for (k, v) in fields {
            if !pairs.is_empty() {
                pairs.push('&');
            }
            pairs.push_str(&percent_encode_query(&k));
            pairs.push('=');
            pairs.push_str(&percent_encode_query(&v));
        }
        let resolved = if action.is_empty() {
            self.tab()
                .current_url
                .clone()
                .unwrap_or_else(|| self.search_engine.resolve_input(""))
        } else if let Some(ref base) = self.tab().current_url {
            base.resolve(&action).unwrap_or_else(|| self.search_engine.resolve_input(&action))
        } else {
            Url::parse(&action).unwrap_or_else(|| self.search_engine.resolve_input(&action))
        };

        if method == Method::Post {
            self.navigate_url(resolved, Method::Post, Some(pairs), false, true);
        } else {
            let base_s = resolved.to_string_url();
            let sep = if base_s.contains('?') { '&' } else { '?' };
            let full = format!("{base_s}{sep}{pairs}");
            if let Some(u) = Url::parse(&full) {
                self.navigate_url(u, Method::Get, None, false, true);
            }
        }
    }

    fn dispatch_tab_event(&mut self, node_id: i64, ev: &str, detail: Option<&str>) -> bool {
        let base_url = self.tabs[self.active_tab].current_url.clone();
        let tab = &mut self.tabs[self.active_tab];
        let Some(mut engine) = tab.js.take() else {
            return false;
        };
        let pool = &mut self.pool;
        let cookies = &mut self.cookies;
        let mut fetcher = |m: &str, u: &str, b: &str| -> (i32, Vec<u8>) {
            let tu = base_url
                .as_ref()
                .and_then(|base| base.resolve(u))
                .or_else(|| Url::parse(u));
            let Some(tu) = tu else { return (0, Vec::new()) };
            let meth = if m.eq_ignore_ascii_case("POST") { Method::Post } else { Method::Get };
            fetch_subresource(pool, cookies, &tu, meth, if b.is_empty() { None } else { Some(b) }, "*/*", MAX_HTML_BYTES / 4)
                .unwrap_or((0, Vec::new()))
        };
        let (_, prevented, eff) = engine.dispatch_event(&mut tab.dom, node_id, ev, detail, Some(&mut fetcher));
        tab.js = Some(engine);
        if tab.dom.dirty {
            tab.invalidate_layout();
            self.dirty = true;
        }
        self.apply_js_effects(eff);
        prevented
    }

    fn tick_js_timers(&mut self) -> bool {
        let tab = &mut self.tabs[self.active_tab];
        let Some(mut engine) = tab.js.take() else {
            return false;
        };
        if engine.pending_timers() == 0 {
            tab.js = Some(engine);
            return false;
        }
        let now_ms = (sys::clock_ns() / 1_000_000) as i64;
        let (ran, eff) = engine.tick_timers(&mut tab.dom, now_ms, 8, None);
        tab.js = Some(engine);
        if ran > 0 && tab.dom.dirty {
            tab.invalidate_layout();
            self.dirty = true;
        }
        self.apply_js_effects(eff);
        ran > 0
    }

    fn go_back(&mut self) {
        let target = {
            let t = self.tab_mut();
            if t.hist_idx > 0 {
                t.hist_idx -= 1;
                Some(t.history[t.hist_idx].clone())
            } else {
                None
            }
        };
        if let Some(u) = target
            && let Some(parsed) = Url::parse(&u)
        {
            self.navigate_url(parsed, Method::Get, None, false, false);
        }
    }

    fn go_forward(&mut self) {
        let target = {
            let t = self.tab_mut();
            if t.hist_idx + 1 < t.history.len() {
                t.hist_idx += 1;
                Some(t.history[t.hist_idx].clone())
            } else {
                None
            }
        };
        if let Some(u) = target
            && let Some(parsed) = Url::parse(&u)
        {
            self.navigate_url(parsed, Method::Get, None, false, false);
        }
    }

    // -----------------------------------------------------------------------
    // Painting: Minimal, Pixel-Centered Top Tabs + Address Bar + Viewport
    // -----------------------------------------------------------------------

    fn paint(&mut self, c: &mut Canvas<'_>, font: &mut FontEngine<'_>) {
        let w = c.width as i32;
        let h = c.height as i32;
        let full = c.bounds();
        self.chrome_hits.clear();

        let bg_chrome = self.theme.surface_raised;
        let bg_bar = self.theme.client_bg;
        let fg = self.theme.text_primary;
        let muted = self.theme.text_muted;
        let border = self.theme.border_inactive;
        let accent = self.theme.accent_ring;

        // 1. Minimal Tab Strip (36 px) — geometrically centered `+` and `×` icons
        c.fill_rect(full, Rect::new(0, 0, w as u32, TAB_BAR_H as u32), bg_chrome);
        let mut tx = 8i32;
        let max_tab_w = ((w - 48) / (self.tabs.len().max(1) as i32)).clamp(110, 210);
        for i in 0..self.tabs.len() {
            let active = i == self.active_tab;
            let tw = max_tab_w - 4;
            let tr = Rect::new(tx, 5, tw as u32, (TAB_BAR_H - 5) as u32);
            let fill = if active { bg_bar } else { blend_tint(bg_chrome, bg_bar, 75) };
            let bdr = if active { accent } else { border };
            c.fill_rounded_rect(full, tr, 7, fill, bdr);

            let title = self.tabs[i].short_title();
            let title_max_x = if self.tabs.len() > 1 { tr.x + tw - 28 } else { tr.x + tw - 10 };
            draw_text_vcenter(
                c,
                font,
                tr,
                tr.x + 12,
                13,
                active,
                false,
                if active { fg } else { muted },
                &title,
                title_max_x,
            );
            let select_w = if self.tabs.len() > 1 { (tw - 28).max(24) } else { tw };
            self.chrome_hits.push(ChromeRect {
                rect: Rect::new(tr.x, tr.y, select_w as u32, tr.h),
                action: ChromeAction::SelectTab(i),
            });

            if self.tabs.len() > 1 {
                let xr = Rect::new(tr.x + tw - 24, tr.y + ((tr.h as i32 - 20) / 2), 20, 20);
                let xhov = point_in(self.hover_x, self.hover_y, xr);
                if xhov {
                    c.fill_rounded_rect(full, xr, 5, bg_chrome, 0);
                }
                draw_icon_close(c, full, xr, if xhov { fg } else { muted });
                self.chrome_hits.push(ChromeRect { rect: xr, action: ChromeAction::CloseTab(i) });
            }
            tx += max_tab_w;
        }
        if self.tabs.len() < MAX_TABS {
            let nr = Rect::new(tx + 2, (TAB_BAR_H - 26) / 2 + 1, 26, 26);
            let nhov = point_in(self.hover_x, self.hover_y, nr);
            c.fill_rounded_rect(full, nr, 7, if nhov { bg_bar } else { bg_chrome }, if nhov { border } else { 0 });
            draw_icon_plus(c, full, nr, if nhov { fg } else { muted });
            self.chrome_hits.push(ChromeRect { rect: nr, action: ChromeAction::NewTab });
        }

        // 2. Clean Address Bar Row (42 px): Back, Forward, Refresh, Omnibox, Search Engine
        let ny = TAB_BAR_H;
        c.fill_rect(full, Rect::new(0, ny, w as u32, NAV_BAR_H as u32), bg_bar);
        let mut nx = 10i32;
        let btn_y = ny + (NAV_BAR_H - 28) / 2;

        let can_back = self.tab().hist_idx > 0;
        let can_fwd = self.tab().hist_idx + 1 < self.tab().history.len();
        for (idx, act, enabled) in [
            (0u8, ChromeAction::Back, can_back),
            (1u8, ChromeAction::Forward, can_fwd),
            (2u8, ChromeAction::Reload, true),
        ] {
            let r = Rect::new(nx, btn_y, 28, 28);
            let hov = enabled && point_in(self.hover_x, self.hover_y, r);
            if hov {
                c.fill_rounded_rect(full, r, 7, bg_chrome, border);
            }
            let col = if !enabled { blend_tint(bg_bar, muted, 110) } else if hov { fg } else { muted };
            match idx {
                0 => draw_icon_back(c, full, r, col),
                1 => draw_icon_fwd(c, full, r, col),
                _ => draw_icon_refresh(c, full, r, col),
            }
            if enabled {
                self.chrome_hits.push(ChromeRect { rect: r, action: act });
            }
            nx += 32;
        }
        nx += 4;

        // Right-side Search Engine switcher (+ Downloads pill only if user has downloads)
        let se_lbl = self.search_engine.label();
        let se_w = (font.measure(FontStyle::px(Face::SansMedium, 13), se_lbl) as i32 + 22).clamp(64, 116);
        let dl_w = if self.downloads.is_empty() { 0 } else { 78 };
        let right_reserve = se_w + (if dl_w > 0 { dl_w + 8 } else { 0 }) + 16;

        let omni_w = (w - nx - right_reserve).max(160);
        let omni_r = Rect::new(nx, ny + 6, omni_w as u32, 30);
        self.omni_rect = omni_r;
        let omni_focused = self.focus == FocusTarget::Omnibox;
        c.fill_rounded_rect(
            full,
            omni_r,
            15,
            bg_chrome,
            if omni_focused { accent } else { border },
        );

        // Subtle 7px security dot inside left edge of address bar (no noisy text badge).
        let dot_col = match self.tab().security {
            SecurityState::Tls13 => 0xFF22_C55E,
            SecurityState::HttpPlain => 0xFFF5_9E0B,
            SecurityState::Error => 0xFFEF_4444,
            SecurityState::Local => muted,
        };
        c.fill_rounded_rect(full, Rect::new(omni_r.x + 11, omni_r.y + 11, 8, 8), 4, dot_col, 0);

        let text_x = omni_r.x + 26;
        let text_max_x = omni_r.x + omni_w - 12;
        let text_box_w = (text_max_x - text_x).max(40);
        let text_clip = Rect::new(text_x, omni_r.y, text_box_w as u32, omni_r.h);

        let addr_empty = self.tab().addr.is_empty();
        if addr_empty && !omni_focused {
            let ph = format!("Search with {} or enter URL", self.search_engine.label());
            draw_text_vcenter(c, font, text_clip, text_x, 14, false, false, muted, &ph, text_max_x);
        } else {
            let addr = self.tab().addr.clone();
            let mut caret_pos = self.caret.min(addr.len());
            while caret_pos > 0 && !addr.is_char_boundary(caret_pos) {
                caret_pos -= 1;
            }
            self.caret = caret_pos;
            let caret_px = font.measure(FontStyle::px(Face::Sans, 14), &addr[..caret_pos]) as i32;
            let scroll_x = if caret_px > text_box_w - 6 {
                caret_px - (text_box_w - 6)
            } else {
                0
            };
            if omni_focused && self.omni_selected && !addr.is_empty() {
                let aw = (font.measure(FontStyle::px(Face::Sans, 14), &addr) as i32).min(text_box_w);
                c.fill_rounded_rect(
                    text_clip,
                    Rect::new(text_x - 2, omni_r.y + 5, (aw + 4) as u32, 20),
                    4,
                    blend_tint(bg_chrome, accent, 90),
                    0,
                );
            }
            draw_text_vcenter(c, font, text_clip, text_x - scroll_x, 14, false, false, fg, &addr, text_max_x);
            if omni_focused && !self.omni_selected {
                let cx = (text_x + caret_px - scroll_x).clamp(text_x, text_max_x - 2);
                c.fill_rect(full, Rect::new(cx, omni_r.y + 6, 2, 18), accent);
            }
        }
        self.chrome_hits.push(ChromeRect { rect: omni_r, action: ChromeAction::Omnibox });

        let mut rx = nx + omni_w + 8;
        let se_r = Rect::new(rx, btn_y, se_w as u32, 28);
        let se_hov = point_in(self.hover_x, self.hover_y, se_r);
        c.fill_rounded_rect(full, se_r, 8, if se_hov { bg_chrome } else { bg_bar }, border);
        let se_tw = font.measure(FontStyle::px(Face::SansMedium, 13), se_lbl) as i32;
        draw_text_vcenter(c, font, se_r, se_r.x + (se_w - se_tw) / 2, 13, true, false, fg, se_lbl, se_r.x + se_w - 4);
        self.chrome_hits.push(ChromeRect { rect: se_r, action: ChromeAction::CycleSearch });
        rx += se_w + 8;

        if dl_w > 0 {
            let dl_r = Rect::new(rx, btn_y, dl_w as u32, 28);
            let dl_hov = point_in(self.hover_x, self.hover_y, dl_r);
            c.fill_rounded_rect(
                full,
                dl_r,
                8,
                if dl_hov || self.show_downloads { bg_chrome } else { bg_bar },
                if self.show_downloads { accent } else { border },
            );
            let dl_lbl = format!("Files ({})", self.downloads.len());
            let tw = font.measure(FontStyle::px(Face::SansMedium, 12), &dl_lbl) as i32;
            draw_text_vcenter(c, font, dl_r, dl_r.x + (dl_w - tw) / 2, 12, true, false, fg, &dl_lbl, dl_r.x + dl_w - 4);
            self.chrome_hits.push(ChromeRect { rect: dl_r, action: ChromeAction::ToggleDownloads });
        }

        c.fill_rect(full, Rect::new(0, CHROME_TOP - 1, w as u32, 1), border);

        // 3. Full-Height Webpage Viewport (zero bottom status bar clutter!)
        let vp_y = CHROME_TOP;
        let vp_h = (h - CHROME_TOP).max(60);
        let vp_w = w - 10; // slim 10px scrollbar
        let vp_rect = Rect::new(0, vp_y, w as u32, vp_h as u32);

        if self.show_downloads {
            self.paint_downloads(c, font, vp_rect);
        } else {
            self.ensure_layout(vp_w, font);
            self.paint_viewport(c, font, vp_rect, vp_w, vp_h);

            // Subtle floating URL preview pill ONLY while hovering a link.
            if let Some(ref hu) = self.hover_url {
                let shown: String = hu.chars().take(72).collect();
                let pw = (font.measure(FontStyle::px(Face::Sans, 12), &shown) as i32 + 18).min(vp_w - 16);
                let pr = Rect::new(8, h - 28, pw.max(40) as u32, 22);
                c.fill_rounded_rect(vp_rect, pr, 6, bg_chrome, border);
                draw_text_vcenter(c, font, pr, pr.x + 9, 12, false, false, muted, &shown, pr.x + pw - 6);
            }
        }
    }

    fn paint_viewport(
        &mut self,
        c: &mut Canvas<'_>,
        font: &mut FontEngine<'_>,
        vp_rect: Rect,
        vp_w: i32,
        vp_h: i32,
    ) {
        let tab = &mut self.tabs[self.active_tab];
        if let Some((iw, ih, ref px)) = tab.standalone_image {
            c.fill_rect(vp_rect, vp_rect, 0xFFF8_FAFC);
            let dx = ((vp_w - iw as i32) / 2).max(12);
            let dy = vp_rect.y + ((vp_h - ih as i32) / 2).max(12);
            blit_scaled(c, vp_rect, dx, dy, iw as i32, ih as i32, iw, ih, px);
            return;
        }
        let Some(ref layout) = tab.layout else {
            c.fill_rect(vp_rect, vp_rect, 0xFFFF_FFFF);
            return;
        };
        let max_scroll = (layout.doc_height - vp_h).max(0);
        tab.scroll_y = tab.scroll_y.clamp(0, max_scroll);
        let scroll_y = tab.scroll_y;

        c.fill_rect(vp_rect, vp_rect, layout.page_bg);

        let vis_top = scroll_y - 64;
        let vis_bot = scroll_y + vp_h + 64;
        let active_input = match self.focus {
            FocusTarget::PageInput(id) => Some(id),
            _ => None,
        };
        let accent = 0xFF25_63EB;

        for cmd in &layout.cmds {
            match cmd {
                PaintCmd::FillRect { x, y, w, h, color, radius } => {
                    if *y + *h < vis_top || *y > vis_bot || *w <= 0 || *h <= 0 {
                        continue;
                    }
                    let r = Rect::new(*x, vp_rect.y + *y - scroll_y, *w as u32, *h as u32);
                    if *radius > 0 {
                        c.fill_rounded_rect(vp_rect, r, *radius as u32, *color, 0);
                    } else {
                        c.fill_rect(vp_rect, r, *color);
                    }
                }
                PaintCmd::StrokeRect { x, y, w, h, color, radius } => {
                    if *y + *h < vis_top || *y > vis_bot || *w <= 0 || *h <= 0 {
                        continue;
                    }
                    let r = Rect::new(*x, vp_rect.y + *y - scroll_y, *w as u32, *h as u32);
                    if *radius > 0 {
                        c.fill_rounded_rect(vp_rect, r, *radius as u32, 0, *color);
                    } else {
                        c.stroke_rect(vp_rect, r, *color);
                    }
                }
                PaintCmd::HLine { x, y, w, color } => {
                    if *y < vis_top || *y > vis_bot || *w <= 0 {
                        continue;
                    }
                    c.fill_rect(vp_rect, Rect::new(*x, vp_rect.y + *y - scroll_y, *w as u32, 1), *color);
                }
                PaintCmd::Text { x, y, text, size_px, color, bold, mono, underline } => {
                    if *y + i32::from(*size_px) + 8 < vis_top || *y > vis_bot {
                        continue;
                    }
                    let sy = vp_rect.y + *y - scroll_y;
                    let adv = draw_text_clip(c, font, vp_rect, *x, sy, *size_px, *bold, *mono, *color, text, vp_w);
                    if *underline && adv > 0 {
                        c.fill_rect(
                            vp_rect,
                            Rect::new(*x, sy + i32::from(*size_px) + 2, adv, 1),
                            *color,
                        );
                    }
                }
                PaintCmd::Image { x, y, w, h, src, alt } => {
                    if *y + *h < vis_top || *y > vis_bot || *w <= 0 || *h <= 0 {
                        continue;
                    }
                    let sy = vp_rect.y + *y - scroll_y;
                    if let Some(ci) = self.image_cache.iter().find(|im| im.url == *src) {
                        blit_scaled(c, vp_rect, *x, sy, *w, *h, ci.width, ci.height, &ci.pixels);
                    } else if !alt.is_empty() {
                        let r = Rect::new(*x, sy, *w as u32, *h as u32);
                        c.fill_rounded_rect(vp_rect, r, 4, 0xFFEF_F3F8, 0xFFCB_D5E1);
                        draw_text_vcenter(c, font, r, *x + 6, 12, false, false, 0xFF47_5569, alt, *x + *w - 4);
                    }
                }
                PaintCmd::InputBox { x, y, w, h, node_id, value, placeholder, is_password, is_checkbox, checked } => {
                    if *y + *h < vis_top || *y > vis_bot {
                        continue;
                    }
                    let sy = vp_rect.y + *y - scroll_y;
                    let r = Rect::new(*x, sy, (*w).max(1) as u32, (*h).max(1) as u32);
                    let focused = active_input == Some(*node_id);
                    if *is_checkbox {
                        c.fill_rounded_rect(vp_rect, r, 4, if *checked { accent } else { 0xFFFF_FFFF }, if focused { accent } else { 0xFF94_A3B8 });
                        if *checked {
                            draw_text_vcenter(c, font, r, *x + 5, 12, true, false, 0xFFFF_FFFF, "v", *x + *w);
                        }
                    } else {
                        c.fill_rounded_rect(vp_rect, r, 7, 0xFFFF_FFFF, if focused { accent } else { 0xFF94_A3B8 });
                        let live_val = tab.dom.get_value(*node_id);
                        let shown = if !live_val.is_empty() {
                            if *is_password {
                                "*".repeat(live_val.chars().count())
                            } else {
                                live_val
                            }
                        } else if !value.is_empty() {
                            value.clone()
                        } else {
                            placeholder.clone()
                        };
                        let is_ph = tab.dom.get_value(*node_id).is_empty() && value.is_empty();
                        let col = if is_ph { 0xFF94_A3B8 } else { 0xFF11_1827 };
                        draw_text_vcenter(c, font, r, *x + 10, 14, false, false, col, &shown, *x + *w - 8);
                        if focused {
                            let cur_v = tab.dom.get_value(*node_id);
                            let cw = if *is_password {
                                font.measure(FontStyle::px(Face::Sans, 14), &"*".repeat(cur_v.chars().count())) as i32
                            } else {
                                font.measure(FontStyle::px(Face::Sans, 14), &cur_v) as i32
                            };
                            let cx = (*x + 10 + cw).min(*x + *w - 6);
                            c.fill_rect(vp_rect, Rect::new(cx, sy + 7, 2, (*h - 14).max(12) as u32), accent);
                        }
                    }
                }
                PaintCmd::Button { x, y, w, h, label, bg, fg, border, .. } => {
                    if *y + *h < vis_top || *y > vis_bot {
                        continue;
                    }
                    let sy = vp_rect.y + *y - scroll_y;
                    let r = Rect::new(*x, sy, (*w).max(1) as u32, (*h).max(1) as u32);
                    c.fill_rounded_rect(vp_rect, r, 7, *bg, *border);
                    let tw = font.measure(FontStyle::px(Face::SansSemiBold, 14), label) as i32;
                    draw_text_vcenter(c, font, r, *x + ((*w - tw) / 2).max(6), 14, true, false, *fg, label, *x + *w - 4);
                }
            }
        }

        // Slim 10 px scrollbar
        let sb_x = vp_w;
        c.fill_rect(vp_rect, Rect::new(sb_x, vp_rect.y, 10, vp_h as u32), 0xFFF1_F5F9);
        if max_scroll > 0 {
            let thumb_h = ((vp_h as i64 * vp_h as i64) / layout.doc_height.max(1) as i64)
                .clamp(28, vp_h as i64) as i32;
            let track = (vp_h - thumb_h).max(1);
            let thumb_y = vp_rect.y + ((scroll_y as i64 * track as i64) / max_scroll as i64) as i32;
            c.fill_rounded_rect(
                vp_rect,
                Rect::new(sb_x + 2, thumb_y + 2, 6, (thumb_h - 4).max(16) as u32),
                3,
                0xFF94_A3B8,
                0,
            );
        }
    }

    fn paint_downloads(&mut self, c: &mut Canvas<'_>, font: &mut FontEngine<'_>, vp: Rect) {
        c.fill_rect(vp, vp, self.theme.client_bg);
        let x = vp.x + 28;
        let mut y = vp.y + 22;
        draw_text_clip(c, font, vp, x, y, 20, true, false, self.theme.text_primary, "Downloads", vp.x + vp.w as i32 - 120);
        let close_r = Rect::new(vp.x + vp.w as i32 - 108, y - 2, 80, 28);
        c.fill_rounded_rect(vp, close_r, 7, self.theme.surface_raised, self.theme.border_inactive);
        let tw = font.measure(FontStyle::px(Face::SansSemiBold, 13), "Close") as i32;
        draw_text_vcenter(c, font, close_r, close_r.x + (80 - tw) / 2, 13, true, false, self.theme.text_primary, "Close", close_r.x + 76);
        self.chrome_hits.push(ChromeRect { rect: close_r, action: ChromeAction::CloseDownloads });
        y += 44;

        for (i, d) in self.downloads.iter().enumerate().take(12) {
            let card = Rect::new(x, y, (vp.w as i32 - 56).max(200) as u32, 56);
            c.fill_rounded_rect(vp, card, 8, self.theme.surface_raised, self.theme.border_inactive);
            draw_text_clip(c, font, card, x + 12, y + 8, 15, true, false, self.theme.text_primary, &d.filename, x + card.w as i32 - 200);
            let meta = format!("{} ({} B, sha256:{})", d.full_path, d.bytes, d.sha256_short);
            draw_text_clip(c, font, card, x + 12, y + 30, 12, false, true, self.theme.text_muted, &meta, x + card.w as i32 - 200);
            if d.is_foreign_app {
                let run_r = Rect::new(x + card.w as i32 - 186, y + 14, 72, 28);
                c.fill_rounded_rect(vp, run_r, 6, self.theme.accent, 0);
                let rtw = font.measure(FontStyle::px(Face::SansSemiBold, 13), "Run") as i32;
                draw_text_vcenter(c, font, run_r, run_r.x + (72 - rtw) / 2, 13, true, false, 0xFFFF_FFFF, "Run", run_r.x + 70);
                self.chrome_hits.push(ChromeRect { rect: run_r, action: ChromeAction::RunDownload(i) });

                let keep_r = Rect::new(x + card.w as i32 - 106, y + 14, 94, 28);
                c.fill_rounded_rect(vp, keep_r, 6, self.theme.client_bg, self.theme.border_inactive);
                let kl = if d.kept { "Kept" } else { "Keep App" };
                let ktw = font.measure(FontStyle::px(Face::SansSemiBold, 13), kl) as i32;
                draw_text_vcenter(c, font, keep_r, keep_r.x + (94 - ktw) / 2, 13, true, false, self.theme.text_primary, kl, keep_r.x + 90);
                self.chrome_hits.push(ChromeRect { rect: keep_r, action: ChromeAction::KeepDownload(i) });
            }
            y += 66;
        }
    }

    // -----------------------------------------------------------------------
    // Input Handling
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn on_pointer(
        &mut self,
        kind: u32,
        x: i32,
        y: i32,
        buttons: u8,
        wheel: i8,
        win_w: i32,
        win_h: i32,
        font: &FontEngine<'_>,
    ) {
        self.hover_x = x;
        self.hover_y = y;

        let vp_h = (win_h - CHROME_TOP).max(60);
        let vp_w = win_w - 10;

        if wheel != 0 && y >= CHROME_TOP && !self.show_downloads {
            let tab = self.tab_mut();
            let max_s = tab.layout.as_ref().map_or(0, |l| (l.doc_height - vp_h).max(0));
            tab.scroll_y = (tab.scroll_y - i32::from(wheel) * 48).clamp(0, max_s);
            self.dirty = true;
            return;
        }

        if self.scrollbar_drag {
            if (buttons & 1) == 0 {
                self.scrollbar_drag = false;
            } else {
                self.scroll_to_thumb(y, vp_h);
            }
            return;
        }

        if kind == wire::PTR_MOVE {
            let prev = self.hover_url.clone();
            self.hover_url = self.hit_test_viewport(x, y, vp_w).and_then(|hb| match hb.kind {
                HitKind::Link(u) => Some(unwrap_search_redirect(&u).unwrap_or(u)),
                _ => None,
            });
            if prev != self.hover_url || y < CHROME_TOP {
                self.dirty = true;
            }
            return;
        }

        let left_down = (buttons & 1) != 0 && (self.prev_buttons & 1) == 0;
        self.prev_buttons = buttons;

        if kind == wire::PTR_BUTTON && left_down {
            for ch in self.chrome_hits.clone() {
                if point_in(x, y, ch.rect) {
                    if matches!(ch.action, ChromeAction::Omnibox) {
                        if self.focus != FocusTarget::Omnibox {
                            self.focus = FocusTarget::Omnibox;
                            self.caret = self.tab().addr.len();
                            self.omni_selected = !self.tab().addr.is_empty();
                        } else {
                            self.omni_selected = false;
                            let addr = &self.tab().addr;
                            let mut caret_pos = self.caret.min(addr.len());
                            while caret_pos > 0 && !addr.is_char_boundary(caret_pos) {
                                caret_pos -= 1;
                            }
                            let text_box_w = (self.omni_rect.w as i32 - 38).max(40);
                            let caret_px = font.measure(FontStyle::px(Face::Sans, 14), &addr[..caret_pos]) as i32;
                            let scroll_x = if caret_px > text_box_w - 6 {
                                caret_px - (text_box_w - 6)
                            } else {
                                0
                            };
                            let rel_x = (x - (self.omni_rect.x + 26) + scroll_x).max(0);
                            self.caret = font.index_at(FontStyle::px(Face::Sans, 14), addr, rel_x);
                        }
                        self.dirty = true;
                        return;
                    }
                    self.handle_chrome_action(ch.action);
                    return;
                }
            }
            if y >= CHROME_TOP && x >= vp_w && !self.show_downloads {
                self.scrollbar_drag = true;
                self.scroll_to_thumb(y, vp_h);
                return;
            }
            if y >= CHROME_TOP && !self.show_downloads {
                self.omni_selected = false;
                if let Some(hb) = self.hit_test_viewport(x, y, vp_w) {
                    match hb.kind {
                        HitKind::Input => {
                            self.focus = FocusTarget::PageInput(hb.node_id);
                            self.dirty = true;
                            let _ = self.dispatch_tab_event(hb.node_id as i64, "click", None);
                        }
                        HitKind::Checkbox => {
                            let cur = self.tab().dom.get_checked(hb.node_id);
                            self.tab_mut().dom.set_checked(hb.node_id, !cur);
                            self.tab_mut().invalidate_layout();
                            self.dirty = true;
                            let _ = self.dispatch_tab_event(hb.node_id as i64, "click", None);
                            let _ = self.dispatch_tab_event(hb.node_id as i64, "change", None);
                        }
                        HitKind::Submit(form_id) => {
                            self.focus = FocusTarget::None;
                            let prevented = self.dispatch_tab_event(hb.node_id as i64, "click", None);
                            if !prevented
                                && let Some(fid) = form_id
                            {
                                self.submit_form(fid);
                            }
                        }
                        HitKind::Button | HitKind::Clickable => {
                            self.focus = FocusTarget::None;
                            let _ = self.dispatch_tab_event(hb.node_id as i64, "click", None);
                        }
                        HitKind::Link(href) => {
                            self.focus = FocusTarget::None;
                            let prevented = self.dispatch_tab_event(hb.node_id as i64, "click", None);
                            if !prevented {
                                self.navigate_link(&href);
                            }
                        }
                    }
                } else {
                    self.focus = FocusTarget::None;
                    self.dirty = true;
                }
            }
        }
    }

    fn scroll_to_thumb(&mut self, y: i32, vp_h: i32) {
        let tab = self.tab_mut();
        let Some(ref layout) = tab.layout else { return };
        let max_s = (layout.doc_height - vp_h).max(0);
        if max_s <= 0 {
            return;
        }
        let frac = ((y - CHROME_TOP).clamp(0, vp_h) as i64 * max_s as i64) / vp_h.max(1) as i64;
        tab.scroll_y = (frac as i32).clamp(0, max_s);
        self.dirty = true;
    }

    fn hit_test_viewport(&self, x: i32, y: i32, vp_w: i32) -> Option<HitBox> {
        if y < CHROME_TOP || x >= vp_w || self.show_downloads {
            return None;
        }
        let tab = self.tab();
        let layout = tab.layout.as_ref()?;
        let doc_y = (y - CHROME_TOP) + tab.scroll_y;
        layout
            .hits
            .iter()
            .rev()
            .find(|h| x >= h.x && x < h.x + h.w && doc_y >= h.y && doc_y < h.y + h.h)
            .cloned()
    }

    fn handle_chrome_action(&mut self, act: ChromeAction) {
        self.omni_selected = false;
        match act {
            ChromeAction::SelectTab(i) => {
                if i < self.tabs.len() {
                    self.active_tab = i;
                    self.show_downloads = false;
                    self.focus = FocusTarget::None;
                    self.caret = self.tab().addr.len();
                }
            }
            ChromeAction::CloseTab(i) => {
                if self.tabs.len() > 1 && i < self.tabs.len() {
                    self.tabs.remove(i);
                    if i < self.active_tab {
                        self.active_tab -= 1;
                    } else if self.active_tab >= self.tabs.len() {
                        self.active_tab = self.tabs.len() - 1;
                    }
                    self.caret = self.tab().addr.len();
                }
            }
            ChromeAction::NewTab => {
                if self.tabs.len() < MAX_TABS {
                    self.tabs.push(Tab::new_home(self.search_engine));
                    self.active_tab = self.tabs.len() - 1;
                    self.show_downloads = false;
                    self.focus = FocusTarget::Omnibox;
                    self.caret = 0;
                }
            }
            ChromeAction::Back => self.go_back(),
            ChromeAction::Forward => self.go_forward(),
            ChromeAction::Reload => {
                if let Some(u) = self.tab().current_url.clone() {
                    self.navigate_url(u, Method::Get, None, false, false);
                } else {
                    self.tabs[self.active_tab] = Tab::new_home(self.search_engine);
                }
            }
            ChromeAction::Omnibox => {
                self.focus = FocusTarget::Omnibox;
                self.caret = self.tab().addr.len();
                self.omni_selected = !self.tab().addr.is_empty();
            }
            ChromeAction::CycleSearch => {
                self.search_engine = self.search_engine.next();
                if self.tab().current_url.is_none() {
                    self.tabs[self.active_tab] = Tab::new_home(self.search_engine);
                }
            }
            ChromeAction::ToggleDownloads => {
                self.show_downloads = !self.show_downloads;
            }
            ChromeAction::CloseDownloads => {
                self.show_downloads = false;
            }
            ChromeAction::RunDownload(idx) => {
                if let Some(d) = self.downloads.get(idx).cloned()
                    && self.appmgr_ep != 0
                {
                    let prefix = d.full_path.rsplit_once('/').map_or("/home", |(dir, _)| dir);
                    let _ = appmgr::run_foreign(self.appmgr_ep, &d.full_path, prefix);
                }
            }
            ChromeAction::KeepDownload(idx) => {
                if let Some(d) = self.downloads.get_mut(idx)
                    && self.appmgr_ep != 0
                {
                    let stem: String = d
                        .filename
                        .split('.')
                        .next()
                        .unwrap_or("app")
                        .chars()
                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                        .map(|c| c.to_ascii_lowercase())
                        .take(20)
                        .collect();
                    let name = if stem.is_empty() { String::from("keptapp") } else { stem };
                    let prefix = format!("/home/apps/{name}");
                    if appmgr::keep_foreign(self.appmgr_ep, &name, &d.filename, &d.full_path, &prefix).is_ok() {
                        d.kept = true;
                    }
                }
            }
        }
        self.dirty = true;
    }

    fn on_key(&mut self, raw: u32, win_h: i32) {
        if raw & key::RELEASE != 0 {
            return;
        }
        let code = raw & key::MASK;
        let ctrl = raw & key::CTRL != 0;

        if code == 0x0C || (ctrl && (code == b'l' as u32 || code == b'L' as u32)) {
            self.focus = FocusTarget::Omnibox;
            self.caret = self.tab().addr.len();
            self.omni_selected = !self.tab().addr.is_empty();
            self.dirty = true;
            return;
        }
        if code == 0x14 || (ctrl && (code == b't' as u32 || code == b'T' as u32)) {
            self.handle_chrome_action(ChromeAction::NewTab);
            return;
        }
        if code == 0x12 || (ctrl && (code == b'r' as u32 || code == b'R' as u32)) {
            self.handle_chrome_action(ChromeAction::Reload);
            return;
        }
        if code == 0x1B {
            self.focus = FocusTarget::None;
            self.omni_selected = false;
            self.show_downloads = false;
            self.dirty = true;
            return;
        }

        match self.focus {
            FocusTarget::Omnibox => {
                let mut addr = self.tab().addr.clone();
                self.caret = self.caret.min(addr.len());
                match code {
                    0x01 => {
                        // Ctrl+A select all
                        self.omni_selected = !addr.is_empty();
                        self.caret = addr.len();
                    }
                    0x0A | 0x0D => {
                        self.omni_selected = false;
                        self.navigate_input(&addr, false);
                        return;
                    }
                    0x08 | 0x7F => {
                        if self.omni_selected {
                            addr.clear();
                            self.caret = 0;
                            self.omni_selected = false;
                        } else if self.caret > 0 {
                            let prev = prev_char_boundary(&addr, self.caret);
                            addr.drain(prev..self.caret);
                            self.caret = prev;
                        }
                    }
                    key::DELETE => {
                        if self.omni_selected {
                            addr.clear();
                            self.caret = 0;
                            self.omni_selected = false;
                        } else if self.caret < addr.len() {
                            let next = next_char_boundary(&addr, self.caret);
                            addr.drain(self.caret..next);
                        }
                    }
                    key::LEFT => {
                        self.omni_selected = false;
                        self.caret = prev_char_boundary(&addr, self.caret);
                    }
                    key::RIGHT => {
                        self.omni_selected = false;
                        self.caret = next_char_boundary(&addr, self.caret);
                    }
                    key::HOME => {
                        self.omni_selected = false;
                        self.caret = 0;
                    }
                    key::END => {
                        self.omni_selected = false;
                        self.caret = addr.len();
                    }
                    0x15 => {
                        addr.clear();
                        self.caret = 0;
                        self.omni_selected = false;
                    }
                    c if (0x20..0x7F).contains(&c) => {
                        if self.omni_selected {
                            addr.clear();
                            self.caret = 0;
                            self.omni_selected = false;
                        }
                        let ch = c as u8 as char;
                        addr.insert(self.caret, ch);
                        self.caret += ch.len_utf8();
                    }
                    _ => return,
                }
                self.tab_mut().addr = addr;
                self.dirty = true;
            }
            FocusTarget::PageInput(nid) => {
                let mut val = self.tab().dom.get_value(nid);
                match code {
                    0x0A | 0x0D => {
                        if let Some(fid) = self.tab().dom.find_form(nid) {
                            self.submit_form(fid);
                        }
                        return;
                    }
                    0x08 | 0x7F => {
                        val.pop();
                    }
                    0x15 => {
                        val.clear();
                    }
                    c if (0x20..0x7F).contains(&c) => {
                        val.push(c as u8 as char);
                    }
                    _ => return,
                }
                self.tab_mut().dom.set_value(nid, &val);
                self.tab_mut().invalidate_layout();
                self.dirty = true;
                let _ = self.dispatch_tab_event(nid as i64, "input", Some(&val));
            }
            FocusTarget::None => {
                let vp_h = (win_h - CHROME_TOP).max(60);
                let tab = self.tab_mut();
                let max_s = tab.layout.as_ref().map_or(0, |l| (l.doc_height - vp_h).max(0));
                let delta = match code {
                    key::DOWN | 0x6A => 64,
                    key::UP | 0x6B => -64,
                    key::PAGE_DOWN | 0x20 => (vp_h - 60).max(120),
                    key::PAGE_UP => -((vp_h - 60).max(120)),
                    key::HOME => -max_s,
                    key::END => max_s,
                    _ => return,
                };
                tab.scroll_y = (tab.scroll_y + delta).clamp(0, max_s);
                self.dirty = true;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Crisp Pixel-Centered Geometric Icons & Text Helpers
// ---------------------------------------------------------------------------

fn draw_icon_plus(c: &mut Canvas<'_>, clip: Rect, r: Rect, col: u32) {
    let cx = r.x + (r.w as i32) / 2;
    let cy = r.y + (r.h as i32) / 2;
    c.fill_rect(clip, Rect::new(cx - 5, cy - 1, 10, 2), col);
    c.fill_rect(clip, Rect::new(cx - 1, cy - 5, 2, 10), col);
}

fn draw_icon_close(c: &mut Canvas<'_>, clip: Rect, r: Rect, col: u32) {
    let cx = r.x + (r.w as i32) / 2;
    let cy = r.y + (r.h as i32) / 2;
    for d in -3..=3i32 {
        c.put_pixel(clip, cx + d, cy + d, col);
        c.put_pixel(clip, cx + d + 1, cy + d, col);
        c.put_pixel(clip, cx + d, cy - d, col);
        c.put_pixel(clip, cx + d + 1, cy - d, col);
    }
}

fn draw_icon_back(c: &mut Canvas<'_>, clip: Rect, r: Rect, col: u32) {
    let cx = r.x + (r.w as i32) / 2;
    let cy = r.y + (r.h as i32) / 2;
    c.fill_rect(clip, Rect::new(cx - 4, cy - 1, 10, 2), col);
    for d in 0..=4i32 {
        c.put_pixel(clip, cx - 5 + d, cy - d, col);
        c.put_pixel(clip, cx - 4 + d, cy - d, col);
        c.put_pixel(clip, cx - 5 + d, cy + d, col);
        c.put_pixel(clip, cx - 4 + d, cy + d, col);
    }
}

fn draw_icon_fwd(c: &mut Canvas<'_>, clip: Rect, r: Rect, col: u32) {
    let cx = r.x + (r.w as i32) / 2;
    let cy = r.y + (r.h as i32) / 2;
    c.fill_rect(clip, Rect::new(cx - 5, cy - 1, 10, 2), col);
    for d in 0..=4i32 {
        c.put_pixel(clip, cx + 5 - d, cy - d, col);
        c.put_pixel(clip, cx + 4 - d, cy - d, col);
        c.put_pixel(clip, cx + 5 - d, cy + d, col);
        c.put_pixel(clip, cx + 4 - d, cy + d, col);
    }
}

fn draw_icon_refresh(c: &mut Canvas<'_>, clip: Rect, r: Rect, col: u32) {
    let cx = r.x + (r.w as i32) / 2;
    let cy = r.y + (r.h as i32) / 2;
    // Crisp circular refresh arc + top-right arrowhead.
    c.fill_rect(clip, Rect::new(cx - 3, cy - 5, 7, 2), col);
    c.fill_rect(clip, Rect::new(cx - 3, cy + 4, 7, 2), col);
    c.fill_rect(clip, Rect::new(cx - 5, cy - 3, 2, 7), col);
    c.fill_rect(clip, Rect::new(cx + 4, cy + 1, 2, 3), col);
    // Arrowhead at top-right
    c.fill_rect(clip, Rect::new(cx + 2, cy - 6, 4, 2), col);
    c.fill_rect(clip, Rect::new(cx + 4, cy - 6, 2, 4), col);
}

#[allow(clippy::too_many_arguments)]
fn draw_text_vcenter(
    c: &mut Canvas<'_>,
    font: &mut FontEngine<'_>,
    rect: Rect,
    x: i32,
    size_px: u16,
    bold: bool,
    mono: bool,
    color: u32,
    text: &str,
    max_x: i32,
) -> u32 {
    if text.is_empty() || x >= max_x {
        return 0;
    }
    let face = if mono {
        Face::Mono
    } else if bold {
        Face::SansSemiBold
    } else {
        Face::Sans
    };
    let style = FontStyle::px(face, u32::from(size_px));
    let m = font.metrics(style);
    let baseline = rect.y + ((rect.h as i32) + m.ascent - m.descent) / 2;
    let mut dst = FontTarget {
        px: c.pixels,
        w: c.width,
        h: c.height,
        stride: c.stride_px,
    };
    let clip = Clip::new(rect.x, rect.y, rect.w, rect.h);
    font.draw(&mut dst, clip, x, baseline, style, text, color, max_x)
}

#[allow(clippy::too_many_arguments)]
fn draw_text_clip(
    c: &mut Canvas<'_>,
    font: &mut FontEngine<'_>,
    clip_r: Rect,
    x: i32,
    y: i32,
    size_px: u16,
    bold: bool,
    mono: bool,
    color: u32,
    text: &str,
    max_x: i32,
) -> u32 {
    if text.is_empty() || x >= max_x {
        return 0;
    }
    let face = if mono {
        Face::Mono
    } else if bold {
        Face::SansSemiBold
    } else {
        Face::Sans
    };
    let style = FontStyle::px(face, u32::from(size_px));
    let m = font.metrics(style);
    let baseline = y + m.ascent;
    let mut dst = FontTarget {
        px: c.pixels,
        w: c.width,
        h: c.height,
        stride: c.stride_px,
    };
    let clip = Clip::new(clip_r.x, clip_r.y, clip_r.w, clip_r.h);
    font.draw(&mut dst, clip, x, baseline, style, text, color, max_x)
}

#[allow(clippy::too_many_arguments)]
fn blit_scaled(
    c: &mut Canvas<'_>,
    clip: Rect,
    dx: i32,
    dy: i32,
    dw: i32,
    dh: i32,
    sw: u32,
    sh: u32,
    src: &[u32],
) {
    if dw <= 0 || dh <= 0 || sw == 0 || sh == 0 || src.len() < (sw as usize) * (sh as usize) {
        return;
    }
    let dst_r = Rect::new(dx, dy, dw as u32, dh as u32)
        .intersect(clip)
        .intersect(c.bounds());
    if dst_r.is_empty() {
        return;
    }
    let stride = c.stride_px as usize;
    let sw_us = sw as usize;
    for py in dst_r.y..(dst_r.y + dst_r.h as i32) {
        let sy = (((py - dy) as i64 * i64::from(sh)) / i64::from(dh)).clamp(0, i64::from(sh - 1)) as usize;
        let srow = sy * sw_us;
        let drow = (py as usize) * stride;
        for px in dst_r.x..(dst_r.x + dst_r.w as i32) {
            let sx = (((px - dx) as i64 * i64::from(sw)) / i64::from(dw)).clamp(0, i64::from(sw - 1)) as usize;
            let sp = src[srow + sx];
            let a = (sp >> 24) & 0xFF;
            if a == 255 {
                c.pixels[drow + px as usize] = sp;
            } else if a > 0 {
                c.pixels[drow + px as usize] = dosawmi::blend_over(c.pixels[drow + px as usize], sp);
            }
        }
    }
}

fn point_in(x: i32, y: i32, r: Rect) -> bool {
    x >= r.x && y >= r.y && i64::from(x) < r.right() && i64::from(y) < r.bottom()
}

fn blend_tint(a: u32, b: u32, alpha: u32) -> u32 {
    dosawmi::blend_over(a, (b & 0x00FF_FFFF) | (alpha << 24))
}

fn prev_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    if i == 0 {
        return 0;
    }
    i -= 1;
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    if i >= s.len() {
        return s.len();
    }
    i += 1;
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn canvas_of(win: &mut Window) -> Option<Canvas<'_>> {
    let (w, h) = (win.width, win.height);
    let bytes = win.pixels();
    let px = (w as usize) * (h as usize);
    if bytes.len() < px * 4 || !(bytes.as_ptr() as usize).is_multiple_of(4) {
        return None;
    }
    // SAFETY: `win.pixels()` is a page-aligned VMO mapping of size >= `px * 4`.
    let slice = unsafe { core::slice::from_raw_parts_mut(bytes.as_mut_ptr().cast::<u32>(), px) };
    Canvas::new(slice, w, h, w)
}

// ---------------------------------------------------------------------------
// Direct Event Loop & CLI Entry
// ---------------------------------------------------------------------------

fn run_browser() -> i32 {
    let ep = wire::window_endpoint();
    if ep == 0 {
        println!("browse: window permission not granted");
        return 1;
    }
    let Ok(port) = Port::new(16) else { return 1 };
    let mut font = match wire::fonts(ep) {
        Ok(map) => {
            let map: &'static Mapping = Box::leak(Box::new(map));
            fonts::engine(map.bytes())
        }
        Err(_) => FontEngine::new(),
    };
    let mut theme = Theme::DARK_SLATE;
    let mut settings = UiSettings::DEFAULT;
    while let Ok(Some(ev)) = wire::next_event(ep, 0) {
        if let Event::Settings { settings: s, theme: th } = ev {
            settings = UiSettings::unpack(s);
            theme = Theme::decode(&th).unwrap_or(settings.theme.builtin());
        }
    }

    let sc = u32::from(settings.text_scale);
    let mut win = match Window::new(ep, 1080 * sc / 100, 720 * sc / 100, wire::FLAGS_DEFAULT, b"Browser") {
        Ok(w) => w,
        Err(e) => {
            println!("browse: cannot open window ({})", sys::status(e));
            return 1;
        }
    };
    let mut app = Browser::new(theme);
    let mut back: Vec<u32> = vec![theme.client_bg; (win.width as usize) * (win.height as usize)];
    let mut in_flight = false;

    let present = |win: &mut Window,
                   back: &mut Vec<u32>,
                   app: &mut Browser,
                   font: &mut FontEngine<'_>,
                   in_flight: &mut bool| {
        if !app.dirty || *in_flight {
            return;
        }
        app.dirty = false;
        let (w, h) = (win.width, win.height);
        let need = (w as usize) * (h as usize);
        if back.len() != need {
            back.resize(need, app.theme.client_bg);
        }
        let Some(mut c) = Canvas::new(back, w, h, w) else { return };
        app.paint(&mut c, font);
        if let Some(front) = canvas_of(win) {
            front.pixels[..need].copy_from_slice(&back[..need]);
        }
        if win.commit(&[(0, 0, w, h)]).is_ok() {
            *in_flight = true;
        }
    };

    present(&mut win, &mut back, &mut app, &mut font, &mut in_flight);
    println!("browse: window {} open", win.id);

    port.arm(ep, sys::READABLE | sys::PEER_CLOSED, KEY_WIN);
    let timer = Timer::new().ok();
    let mut timer_armed = false;

    loop {
        if !timer_armed
            && app.tab().js.as_ref().is_some_and(|j| j.pending_timers() > 0)
            && let Some(t) = timer.as_ref()
        {
            t.set(50_000_000);
            port.arm(t.0.raw(), sys::SIGNALED, KEY_TICK);
            timer_armed = true;
        }

        let Some((k, _)) = port.wait(sys::WAIT_FOREVER) else { continue };
        if k == KEY_TICK {
            timer_armed = false;
            if app.tick_js_timers() {
                present(&mut win, &mut back, &mut app, &mut font, &mut in_flight);
            }
            continue;
        }

        loop {
            let ev = match wire::next_event(ep, 0) {
                Ok(Some(e)) => e,
                Ok(None) => {
                    present(&mut win, &mut back, &mut app, &mut font, &mut in_flight);
                    port.arm(ep, sys::READABLE | sys::PEER_CLOSED, KEY_WIN);
                    break;
                }
                Err(_) => return 0,
            };
            match ev {
                Event::Settings { settings: s, theme: th } => {
                    settings = UiSettings::unpack(s);
                    app.theme = Theme::decode(&th).unwrap_or(settings.theme.builtin());
                    app.dirty = true;
                }
                Event::Session { active: false, .. } => return 0,
                Event::Close { window } if window == win.id => return 0,
                Event::Configure { window, width, height, .. } if window == win.id => {
                    if win.resize(width, height).is_ok() {
                        back.resize((win.width as usize) * (win.height as usize), app.theme.client_bg);
                        app.tab_mut().invalidate_layout();
                        app.dirty = true;
                    }
                }
                Event::Key { window, key } if window == win.id => {
                    app.on_key(key, win.height as i32);
                }
                Event::Pointer { window, kind, x, y, buttons, wheel } if window == win.id => {
                    app.on_pointer(kind, x, y, buttons, wheel, win.width as i32, win.height as i32, &font);
                }
                Event::FrameDone { window, .. } if window == win.id => {
                    in_flight = false;
                    if app.dirty {
                        present(&mut win, &mut back, &mut app, &mut font, &mut in_flight);
                    }
                }
                _ => {}
            }
        }
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "browse") } {
        return 1;
    }
    if let Ok(args) = core::str::from_utf8(libd::args()) {
        let parts: Vec<&str> = args.split_whitespace().collect();
        if parts.first() == Some(&"--fetch")
            && let Some(&target) = parts.get(1)
        {
            let force_dl = parts.contains(&"--download");
            let net_ep = net::client_endpoint();
            let clock_ep = svc::endpoint(b"clock.time");
            let url = Url::from_user_input(target);
            let mut pool = ConnPool::new(net_ep, clock_ep);
            let mut cookies = CookieJar::new();
            return match fetch_url(&mut pool, &mut cookies, url, Method::Get, None, None, force_dl) {
                Ok(FetchOutcome::Page { final_url, dom, info, .. }) => {
                    println!("browse: page {} '{}' ({})", final_url.to_string_url(), dom.title, info);
                    0
                }
                Ok(FetchOutcome::ImagePage { final_url, width, height, info, .. }) => {
                    println!("browse: image {} {}x{} ({})", final_url.to_string_url(), width, height, info);
                    0
                }
                Ok(FetchOutcome::Downloaded { record, .. }) => {
                    println!(
                        "browse: downloaded {} -> {} ({} B, sha256:{})",
                        record.filename, record.full_path, record.bytes, record.sha256_short
                    );
                    0
                }
                Err(e) => {
                    println!("browse: fetch failed: {}", e);
                    1
                }
            };
        }
    }
    run_browser()
}
