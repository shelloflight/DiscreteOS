//! Strict HTTP/1.1 request builder (GET & POST), response header parser, session cookie jar,
//! chunked transfer decoder, and download/image detector.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::url::{Scheme, Url, sanitize_filename};

pub const USER_AGENT: &str =
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
pub const MAX_REDIRECTS: usize = 8;
const MAX_COOKIES: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    Get,
    Post,
}

#[derive(Clone, Debug)]
pub struct Cookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
}

/// Session-only, bounded in-memory cookie jar (zero disk persistence for privacy).
#[derive(Clone, Debug, Default)]
pub struct CookieJar {
    cookies: Vec<Cookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn store_from_header(&mut self, url: &Url, raw: &str) {
        let mut parts = raw.split(';');
        let Some(nv) = parts.next() else { return };
        let Some((name, val)) = nv.split_once('=') else { return };
        let name = name.trim();
        let val = val.trim();
        if name.is_empty() || name.len() > 128 || val.len() > 2048 {
            return;
        }
        let mut domain = url.host.clone();
        let mut path = String::from("/");
        let mut secure = false;
        let mut delete = false;

        for attr in parts {
            let a = attr.trim();
            if a.eq_ignore_ascii_case("secure") {
                secure = true;
            } else if let Some((k, v)) = a.split_once('=') {
                let k = k.trim();
                let v = v.trim();
                if k.eq_ignore_ascii_case("domain") {
                    let d = v.trim_start_matches('.').to_ascii_lowercase();
                    // Only allow setting cookies for the request host or a parent domain (never sibling/TLD).
                    if !d.is_empty() && d.contains('.') && domain_matches(&url.host, &d) {
                        domain = d;
                    }
                } else if k.eq_ignore_ascii_case("path") && v.starts_with('/') {
                    path = String::from(v);
                } else if k.eq_ignore_ascii_case("max-age") && v.parse::<i64>().is_ok_and(|s| s <= 0) {
                    delete = true;
                }
            }
        }

        if let Some(pos) = self
            .cookies
            .iter()
            .position(|c| c.name == name && c.domain == domain && c.path == path)
        {
            if delete {
                self.cookies.remove(pos);
            } else {
                self.cookies[pos].value = String::from(val);
                self.cookies[pos].secure = secure;
            }
            return;
        }
        if delete {
            return;
        }
        if self.cookies.len() >= MAX_COOKIES {
            self.cookies.remove(0);
        }
        self.cookies.push(Cookie {
            name: String::from(name),
            value: String::from(val),
            domain,
            path,
            secure,
        });
    }

    pub fn header_for(&self, url: &Url) -> Option<String> {
        let mut out = String::new();
        let req_path = url.path_only();
        for c in &self.cookies {
            if c.secure && url.scheme != Scheme::Https {
                continue;
            }
            if !domain_matches(&url.host, &c.domain) {
                continue;
            }
            if !req_path.starts_with(c.path.as_str()) {
                continue;
            }
            if !out.is_empty() {
                out.push_str("; ");
            }
            out.push_str(&c.name);
            out.push('=');
            out.push_str(&c.value);
        }
        if out.is_empty() { None } else { Some(out) }
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn is_empty(&self) -> bool {
        self.cookies.is_empty()
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    if host.eq_ignore_ascii_case(domain) {
        return true;
    }
    host.len() > domain.len()
        && host[host.len() - domain.len()..].eq_ignore_ascii_case(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

#[derive(Clone, Debug)]
pub struct ResponseHead {
    pub status: u16,
    pub reason: String,
    pub content_type: String,
    pub content_encoding: String,
    pub content_length: Option<u64>,
    pub chunked: bool,
    pub connection_close: bool,
    pub location: Option<String>,
    pub disposition_filename: Option<String>,
    pub is_attachment: bool,
    pub set_cookies: Vec<String>,
    pub header_bytes: usize,
}

impl ResponseHead {
    pub fn is_redirect(&self) -> bool {
        matches!(self.status, 301 | 302 | 303 | 307 | 308) && self.location.is_some()
    }

    pub fn is_image(&self) -> bool {
        let ct = self.content_type.to_ascii_lowercase();
        ct.starts_with("image/png")
            || ct.starts_with("image/jpeg")
            || ct.starts_with("image/jpg")
            || ct.starts_with("image/gif")
            || ct.starts_with("image/bmp")
    }

    /// True if this response should be streamed to `/home/Downloads` rather than rendered as a page.
    pub fn should_download(&self, url: &Url) -> bool {
        if self.is_attachment {
            return true;
        }
        let ct = self.content_type.to_ascii_lowercase();
        if ct.contains("text/html")
            || ct.contains("text/plain")
            || ct.contains("application/xhtml")
            || ct.contains("application/json")
            || ct.contains("text/xml")
            || self.is_image()
        {
            return false;
        }
        if !ct.is_empty()
            && (ct.contains("octet-stream")
                || ct.contains("application/x-msdownload")
                || ct.contains("application/x-executable")
                || ct.contains("application/zip")
                || ct.contains("application/gzip")
                || ct.contains("application/x-tar")
                || ct.contains("application/pdf"))
        {
            return true;
        }
        let p = url.path_only().to_ascii_lowercase();
        p.ends_with(".exe")
            || p.ends_with(".dll")
            || p.ends_with(".msi")
            || p.ends_with(".zip")
            || p.ends_with(".tar.gz")
            || p.ends_with(".tgz")
            || p.ends_with(".so")
            || p.ends_with(".dapp")
            || p.ends_with(".bin")
    }

    pub fn download_filename(&self, url: &Url) -> String {
        if let Some(ref f) = self.disposition_filename {
            return sanitize_filename(f);
        }
        url.suggested_filename()
    }
}

/// Build an HTTP/1.1 GET request for `url`.
pub fn build_get_request(url: &Url, accept_gzip: bool) -> String {
    build_request(Method::Get, url, accept_gzip, None, None, None)
}

/// Build an HTTP/1.1 GET or POST request with optional cookies, referer, and form body
/// (uses `Connection: keep-alive` by default for fast connection reuse).
pub fn build_request(
    method: Method,
    url: &Url,
    accept_gzip: bool,
    cookie_header: Option<&str>,
    referer: Option<&str>,
    post_body: Option<&str>,
) -> String {
    build_request_ex(
        method,
        url,
        accept_gzip,
        true,
        None,
        cookie_header,
        referer,
        post_body,
    )
}

/// Build an HTTP/1.1 request with explicit Keep-Alive and `Accept` header control.
#[allow(clippy::too_many_arguments)]
pub fn build_request_ex(
    method: Method,
    url: &Url,
    accept_gzip: bool,
    keep_alive: bool,
    accept: Option<&str>,
    cookie_header: Option<&str>,
    referer: Option<&str>,
    post_body: Option<&str>,
) -> String {
    let enc = if accept_gzip { "gzip, deflate, identity" } else { "identity" };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let accept_val = accept.unwrap_or(
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/png,image/jpeg,image/gif,*/*;q=0.8",
    );
    let verb = match method {
        Method::Get => "GET",
        Method::Post => "POST",
    };
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: {}\r\nAccept-Language: en-US,en;q=0.9\r\nAccept-Encoding: {}\r\nConnection: {}\r\n",
        verb,
        url.path_and_query,
        url.host_header(),
        USER_AGENT,
        accept_val,
        enc,
        conn
    );
    if accept.is_none() {
        req.push_str("Upgrade-Insecure-Requests: 1\r\nSec-Fetch-Dest: document\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Site: none\r\n");
    }
    if let Some(c) = cookie_header {
        req.push_str("Cookie: ");
        req.push_str(c);
        req.push_str("\r\n");
    }
    if let Some(r) = referer {
        req.push_str("Referer: ");
        req.push_str(r);
        req.push_str("\r\n");
    }
    if method == Method::Post {
        let body = post_body.unwrap_or("");
        req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        req.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        req.push_str(body);
    } else {
        req.push_str("\r\n");
    }
    req
}

/// Find `\r\n\r\n` header terminator and parse the HTTP/1.1 response status line and headers.
pub fn parse_response_head(buf: &[u8]) -> Option<Result<ResponseHead, &'static str>> {
    let end = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head_bytes = &buf[..end];
    let text = String::from_utf8_lossy(head_bytes);
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    let ver = parts.next().unwrap_or("");
    if !ver.starts_with("HTTP/1.") {
        return Some(Err("unsupported HTTP version"));
    }
    let http10 = ver == "HTTP/1.0";
    let Ok(status) = parts.next().unwrap_or("").parse::<u16>() else {
        return Some(Err("bad HTTP status code"));
    };
    let reason = String::from(parts.next().unwrap_or(""));

    let mut head = ResponseHead {
        status,
        reason,
        content_type: String::new(),
        content_encoding: String::new(),
        content_length: None,
        chunked: false,
        connection_close: http10,
        location: None,
        disposition_filename: None,
        is_attachment: false,
        set_cookies: Vec::new(),
        header_bytes: end + 4,
    };

    for line in lines {
        let Some((k, v)) = line.split_once(':') else { continue };
        let val = v.trim();
        if k.eq_ignore_ascii_case("content-type") {
            head.content_type = String::from(val);
        } else if k.eq_ignore_ascii_case("content-encoding") {
            head.content_encoding = val.to_ascii_lowercase();
        } else if k.eq_ignore_ascii_case("content-length") {
            if let Ok(n) = val.parse::<u64>() {
                head.content_length = Some(n);
            }
        } else if k.eq_ignore_ascii_case("transfer-encoding") {
            if val.to_ascii_lowercase().contains("chunked") {
                head.chunked = true;
            }
        } else if k.eq_ignore_ascii_case("connection") {
            let low = val.to_ascii_lowercase();
            if low.contains("close") {
                head.connection_close = true;
            } else if low.contains("keep-alive") {
                head.connection_close = false;
            }
        } else if k.eq_ignore_ascii_case("location") {
            head.location = Some(String::from(val));
        } else if k.eq_ignore_ascii_case("set-cookie") {
            if head.set_cookies.len() < 16 {
                head.set_cookies.push(String::from(val));
            }
        } else if k.eq_ignore_ascii_case("content-disposition") {
            let low = val.to_ascii_lowercase();
            if low.starts_with("attachment") {
                head.is_attachment = true;
            }
            if let Some(fname) = extract_disposition_filename(val) {
                head.disposition_filename = Some(fname);
            }
        }
    }
    Some(Ok(head))
}

fn extract_disposition_filename(val: &str) -> Option<String> {
    for part in val.split(';') {
        let p = part.trim();
        if p.len() > 9 && p[..9].eq_ignore_ascii_case("filename=") {
            let mut v = p[9..].trim();
            if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
                v = &v[1..v.len() - 1];
            }
            if !v.is_empty() {
                return Some(String::from(v));
            }
        }
    }
    None
}

/// Incremental HTTP/1.1 chunked transfer-encoding decoder (safe for streaming multi-MiB downloads
/// and Keep-Alive connection reuse).
#[derive(Default)]
pub struct ChunkedDecoder {
    buf: Vec<u8>,
    rem: usize,
    in_chunk: bool,
    eat_crlf: bool,
    in_trailer: bool,
    pub done: bool,
}

impl ChunkedDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
        if self.done {
            return Ok(());
        }
        self.buf.extend_from_slice(data);
        loop {
            if self.in_trailer {
                // Consume optional trailer headers ending with an empty CRLF line.
                loop {
                    let Some(eol) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                        if self.buf.len() > 4096 {
                            return Err("oversized chunk trailer");
                        }
                        return Ok(());
                    };
                    self.buf.drain(..eol + 2);
                    if eol == 0 {
                        self.in_trailer = false;
                        self.done = true;
                        return Ok(());
                    }
                }
            }
            if self.eat_crlf {
                if self.buf.len() < 2 {
                    return Ok(());
                }
                if &self.buf[..2] != b"\r\n" {
                    return Err("bad chunk CRLF");
                }
                self.buf.drain(..2);
                self.eat_crlf = false;
            }
            if self.in_chunk {
                let take = self.rem.min(self.buf.len());
                if take == 0 {
                    return Ok(());
                }
                out.extend_from_slice(&self.buf[..take]);
                self.buf.drain(..take);
                self.rem -= take;
                if self.rem == 0 {
                    self.in_chunk = false;
                    self.eat_crlf = true;
                }
                continue;
            }
            let Some(eol) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                if self.buf.len() > 1024 {
                    return Err("oversized chunk header");
                }
                return Ok(());
            };
            let line = core::str::from_utf8(&self.buf[..eol]).map_err(|_| "bad chunk size")?;
            let hex = line.split(';').next().unwrap_or("").trim();
            let sz = usize::from_str_radix(hex, 16).map_err(|_| "invalid chunk hex")?;
            self.buf.drain(..eol + 2);
            if sz == 0 {
                self.in_trailer = true;
                continue;
            }
            self.rem = sz;
            self.in_chunk = true;
        }
    }
}
