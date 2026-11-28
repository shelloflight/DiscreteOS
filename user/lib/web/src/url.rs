//! Strict URL parser, relative resolver, query encoder, and safe download filename sanitizer.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Always starts with `/`, includes `?query` if present (fragment stripped).
    pub path_and_query: String,
}

impl Url {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        let (scheme, rest) = if let Some(r) = strip_ascii_prefix(trimmed, "https://") {
            (Scheme::Https, r)
        } else {
            let r = strip_ascii_prefix(trimmed, "http://")?;
            (Scheme::Http, r)
        };
        // Strip fragment `#...`
        let rest = match rest.find('#') {
            Some(i) => &rest[..i],
            None => rest,
        };
        let (authority, path_raw) = match rest.find(['/', '?']) {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let (host, port) = if let Some(colon) = authority.rfind(':') {
            let h = &authority[..colon];
            let p: u16 = authority[colon + 1..].parse().ok()?;
            if p == 0 {
                return None;
            }
            (h, p)
        } else {
            (authority, scheme.default_port())
        };
        if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-') {
            return None;
        }
        let path_and_query = if path_raw.is_empty() {
            String::from("/")
        } else if path_raw.starts_with('?') {
            encode_url_spaces(&format!("/{}", path_raw))
        } else {
            encode_url_spaces(path_raw)
        };
        Some(Self {
            scheme,
            host: host.to_ascii_lowercase(),
            port,
            path_and_query,
        })
    }

    /// Resolve a user-typed address bar input: full URL, bare `host.tld/path`, or search query.
    pub fn from_user_input(input: &str) -> Self {
        let s = input.trim();
        if let Some(u) = Self::parse(s) {
            return u;
        }
        if !s.contains(' ') && (s.contains('.') || s.starts_with("localhost") || s.contains(':')) {
            let candidate = format!("https://{}", s);
            if let Some(u) = Self::parse(&candidate) {
                return u;
            }
        }
        let encoded = percent_encode_query(s);
        Self {
            scheme: Scheme::Https,
            host: String::from("lite.duckduckgo.com"),
            port: 443,
            path_and_query: format!("/lite/?q={}", encoded),
        }
    }

    /// Resolve a relative or absolute `href`/`Location` against this base URL.
    pub fn resolve(&self, href: &str) -> Option<Self> {
        let h = href.trim();
        if h.is_empty() || h.starts_with('#') || strip_ascii_prefix(h, "javascript:").is_some() || strip_ascii_prefix(h, "mailto:").is_some() {
            return None;
        }
        if let Some(u) = Self::parse(h) {
            return Some(u);
        }
        if let Some(rest) = h.strip_prefix("//") {
            return Self::parse(&format!("{}://{}", self.scheme.as_str(), rest));
        }
        let h = match h.find('#') {
            Some(i) => &h[..i],
            None => h,
        };
        let path_and_query = if h.starts_with('/') {
            encode_url_spaces(&normalize_path_query(h))
        } else if h.starts_with('?') {
            let base_path = self.path_only();
            encode_url_spaces(&format!("{}{}", base_path, h))
        } else {
            let base_path = self.path_only();
            let dir = match base_path.rfind('/') {
                Some(i) => &base_path[..=i],
                None => "/",
            };
            encode_url_spaces(&normalize_path_query(&format!("{}{}", dir, h)))
        };
        Some(Self {
            scheme: self.scheme,
            host: self.host.clone(),
            port: self.port,
            path_and_query,
        })
    }

    pub fn path_only(&self) -> &str {
        match self.path_and_query.find('?') {
            Some(i) => &self.path_and_query[..i],
            None => &self.path_and_query,
        }
    }

    pub fn host_header(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn to_string_url(&self) -> String {
        format!("{}://{}{}", self.scheme.as_str(), self.host_header(), self.path_and_query)
    }

    /// Suggest a safe download filename derived from the URL path.
    pub fn suggested_filename(&self) -> String {
        let leaf = self.path_only().rsplit('/').next().unwrap_or("");
        sanitize_filename(leaf)
    }
}

fn encode_url_spaces(raw: &str) -> String {
    if !raw.contains([' ', '\t', '\r', '\n']) {
        return String::from(raw);
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for c in raw.chars() {
        match c {
            ' ' => out.push_str("%20"),
            '\t' | '\r' | '\n' => {}
            _ => out.push(c),
        }
    }
    out
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn normalize_path_query(raw: &str) -> String {
    let (p, q) = match raw.find('?') {
        Some(i) => (&raw[..i], Some(&raw[i..])),
        None => (raw, None),
    };
    let mut segs: Vec<&str> = Vec::new();
    for seg in p.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segs.pop();
            }
            s => segs.push(s),
        }
    }
    let mut out = String::from("/");
    for (i, s) in segs.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(s);
    }
    if p.ends_with('/') && out.len() > 1 {
        out.push('/');
    }
    if let Some(qs) = q {
        out.push_str(qs);
    }
    out
}

pub fn percent_encode_query(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len() * 2);
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0xF) as usize] as char);
        }
    }
    out
}

/// Strictly sanitize an untrusted download filename from `Content-Disposition` or URL path:
/// strips directory traversal (`..`, `/`, `\`), control bytes, and leading dots.
pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let mut clean = String::new();
    for c in base.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+') {
            clean.push(c);
        } else if c == ' ' {
            clean.push('_');
        }
        if clean.len() >= 96 {
            break;
        }
    }
    while clean.starts_with('.') {
        clean.remove(0);
    }
    if clean.is_empty() || clean == "." || clean == ".." {
        String::from("download.bin")
    } else {
        clean
    }
}
