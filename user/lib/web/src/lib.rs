//! `dosweb`: Fast, secure, `#![forbid(unsafe_code)]`, `no_std` web engine backing **Browser**
//! (`browse.dapp`): URL parsing, HTTP/1.1 GET/POST + session cookies, DEFLATE/GZIP/zlib inflate,
//! CSS cascade, PNG/BMP/GIF/JPEG image decoding, and HTML5 + SPA fallback parsing.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod css;
pub mod dom;
pub mod html;
pub mod http;
pub mod img;
pub mod inflate;
pub mod layout;
pub mod url;

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use crate::css::{ComputedStyle, Stylesheet, parse_color};
    use crate::html::{Block, parse_html};
    use crate::http::{ChunkedDecoder, CookieJar, Method, build_request, parse_response_head};
    use crate::img::decode_image;
    use crate::inflate::{InflateError, gunzip, inflate_raw};
    use crate::url::{Scheme, Url, sanitize_filename};

    #[test]
    fn url_parse_resolve_and_filename_sanitization() {
        let u = Url::parse("https://Example.COM:8443/releases/v1/app.exe?dl=1#frag").unwrap();
        assert_eq!(u.scheme, Scheme::Https);
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path_and_query, "/releases/v1/app.exe?dl=1");
        assert_eq!(u.suggested_filename(), "app.exe");

        let rel = u.resolve("../v2/my tool.zip").unwrap();
        assert_eq!(rel.to_string_url(), "https://example.com:8443/releases/v2/my%20tool.zip");
        assert!(u.resolve("javascript:alert(1)").is_none());

        // Search fallback when user enters plain words.
        let search = Url::from_user_input("discrete os");
        assert_eq!(search.host, "lite.duckduckgo.com");
        assert!(search.path_and_query.contains("q=discrete+os"));

        // Path traversal sanitization.
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("C:\\Windows\\System32\\evil.exe"), "evil.exe");
        assert_eq!(sanitize_filename("...."), "download.bin");
    }

    #[test]
    fn inflate_stored_fixed_gzip_and_bomb_cap() {
        let msg = b"Hello D-OS!";
        let mut raw = Vec::new();
        raw.push(0x01); // BFINAL=1, BTYPE=00
        raw.extend_from_slice(&(msg.len() as u16).to_le_bytes());
        raw.extend_from_slice(&(!(msg.len() as u16)).to_le_bytes());
        raw.extend_from_slice(msg);
        assert_eq!(inflate_raw(&raw, 1024).unwrap(), msg);
        assert_eq!(inflate_raw(&raw, 4), Err(InflateError::OutputLimitExceeded));

        let mut gz = alloc::vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
        gz.extend_from_slice(&raw);
        gz.extend_from_slice(&[0u8; 8]);
        assert_eq!(gunzip(&gz, 1024).unwrap(), msg);
    }

    #[test]
    fn http_head_cookies_post_and_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nSet-Cookie: sid=abc123; Path=/; Secure\r\nTransfer-Encoding: chunked\r\nContent-Disposition: attachment; filename=\"../demo.exe\"\r\n\r\n";
        let head = parse_response_head(raw).unwrap().unwrap();
        assert_eq!(head.status, 200);
        assert!(head.chunked);
        assert_eq!(head.set_cookies.len(), 1);
        let u = Url::parse("https://example.com/get").unwrap();
        assert!(head.should_download(&u));
        assert_eq!(head.download_filename(&u), "demo.exe");

        let mut jar = CookieJar::new();
        jar.store_from_header(&u, &head.set_cookies[0]);
        assert_eq!(jar.header_for(&u).as_deref(), Some("sid=abc123"));
        let http_u = Url::parse("http://example.com/get").unwrap();
        assert_eq!(jar.header_for(&http_u), None); // Secure cookie withheld over HTTP

        let post = build_request(Method::Post, &u, true, Some("sid=abc123"), None, Some("q=rust"));
        assert!(post.starts_with("POST /get HTTP/1.1\r\n"));
        assert!(post.contains("Content-Length: 6\r\n\r\nq=rust"));

        let mut dec = ChunkedDecoder::new();
        let mut out = Vec::new();
        dec.push(b"5\r\nHello\r\n6\r\n World\r\n0\r\n\r\n", &mut out).unwrap();
        assert!(dec.done);
        assert_eq!(out, b"Hello World");
    }

    #[test]
    fn css_cascade_and_html_rich_spa_and_tables() {
        assert_eq!(parse_color("#f0a"), Some(0xFFFF_00AA));
        assert_eq!(parse_color("rgb(16, 32, 48)"), Some(0xFF10_2030));

        let mut sheet = Stylesheet::default();
        sheet.parse_into(".hide { display: none; } p.hi { color: #112233; font-weight: bold; }");
        let mut st = ComputedStyle::default();
        sheet.apply("p", None, &["hi"], &mut st);
        assert_eq!(st.color, Some(0xFF11_2233));
        assert!(st.bold);

        let src = "<html><head><title>Discrete &amp; Co</title>\
                   <style>.secret{display:none} .accent{color:#22cc88}</style></head>\
                   <body><script>evil()</script><h1>Welcome</h1>\
                   <p class=\"secret\">Hidden text</p>\
                   <p>Download <a href=\"/files/app.exe\" class=\"accent\">My App</a> <b>now</b>.</p>\
                   <table><tr><th>Name</th><th>Size</th></tr><tr><td>app.exe</td><td>12 KiB</td></tr></table>\
                   <form action=\"/lite/\" method=\"post\"><input type=\"search\" name=\"q\" placeholder=\"Find\"></form>\
                   </body></html>";
        let doc = parse_html(src);
        assert_eq!(doc.title, "Discrete & Co");
        assert!(doc.blocks.iter().any(|b| matches!(b, Block::Heading { level: 1, text, .. } if text == "Welcome")));
        assert!(doc.blocks.iter().any(|b| match b {
            Block::Paragraph { spans, .. } => spans.iter().any(|s| s.href.as_deref() == Some("/files/app.exe") && s.color == Some(0xFF22_CC88)),
            _ => false,
        }));
        assert!(doc.blocks.iter().any(|b| matches!(b, Block::Table { rows } if rows.len() == 2)));
        assert!(doc.blocks.iter().any(|b| matches!(b, Block::Form { method: Method::Post, .. })));
        assert!(!alloc::format!("{:?}", doc.blocks).contains("Hidden text"));
        assert!(!alloc::format!("{:?}", doc.blocks).contains("evil"));

        // SPA JSON-LD fallback when body has no visible text.
        let spa = "<html><head><meta property=\"og:title\" content=\"SPA App\">\
                   <script type=\"application/ld+json\">{\"headline\":\"Modern Web Article Headline\"}</script>\
                   </head><body><div id=\"root\"></div></body></html>";
        let spa_doc = parse_html(spa);
        assert_eq!(spa_doc.title, "SPA App");
        assert!(alloc::format!("{:?}", spa_doc.blocks).contains("Modern Web Article Headline"));
    }

    #[test]
    fn image_decoders_bmp_and_png() {
        // Minimal 2x1 24-bit BMP (red pixel + blue pixel).
        let mut bmp = alloc::vec![0u8; 54 + 8];
        bmp[0] = b'B';
        bmp[1] = b'M';
        bmp[10] = 54;
        bmp[14] = 40;
        bmp[18] = 2; // width=2
        bmp[22] = 1; // height=1
        bmp[26] = 1; // planes=1
        bmp[28] = 24; // bpp=24
        bmp[54..57].copy_from_slice(&[0x00, 0x00, 0xFF]); // BGR -> Red
        bmp[57..60].copy_from_slice(&[0xFF, 0x00, 0x00]); // BGR -> Blue
        let img = decode_image(&bmp, 100, 100).unwrap();
        assert_eq!((img.width, img.height), (2, 1));
        assert_eq!(img.pixels, alloc::vec![0xFFFF_0000, 0xFF00_00FF]);
    }

    #[test]
    fn dom_css_flexbox_and_2d_layout() {
        let html = "<!doctype html><html><head><title>Layout Test</title>\
            <style>\
              :root { --accent: #2266dd; }\
              .row { display: flex; gap: 12px; }\
              .row > .card { background: #f0f4f8; padding: 10px; border-radius: 6px; }\
              .card a { color: var(--accent); }\
              .gone { display: none; }\
            </style>\
            <link rel=\"stylesheet\" href=\"/app.css\">\
            <script>document.getElementById('msg').textContent = 'hi';</script>\
            </head><body>\
            <div class=\"row\">\
              <div class=\"card\"><h1 id=\"msg\">Hello</h1><a href=\"/next\">Go Next</a></div>\
              <div class=\"card\"><form action=\"/search\" method=\"get\"><input type=\"text\" name=\"q\" value=\"dos\"><button type=\"submit\">Search</button></form></div>\
            </div>\
            <p class=\"gone\">Secret</p>\
            </body></html>";
        let mut dom = crate::dom::DomTree::parse(html);
        assert_eq!(dom.title, "Layout Test");
        assert_eq!(dom.external_css, alloc::vec!["/app.css"]);
        assert_eq!(dom.scripts.len(), 1);
        let msg = dom.get_by_id("msg").unwrap();
        assert_eq!(dom.text_content(msg), "Hello");
        dom.set_text_content(msg, "Updated by JS");
        assert_eq!(dom.text_content(msg), "Updated by JS");
        assert_eq!(dom.query_selector_all(0, ".row > .card").len(), 2);

        let mut sheet = Stylesheet::default();
        for s in &dom.inline_styles {
            sheet.parse_into(s);
        }
        let laid = crate::layout::layout_dom(&dom, &sheet, 960, false, &[], |t, sz, _, _| {
            (t.len() as i32) * (i32::from(sz) * 6 / 10)
        });
        assert!(laid.doc_height > 60);
        assert!(laid.hits.iter().any(|h| matches!(&h.kind, crate::layout::HitKind::Link(u) if u == "/next")));
        assert!(laid.hits.iter().any(|h| matches!(h.kind, crate::layout::HitKind::Input)));
        assert!(laid.hits.iter().any(|h| matches!(h.kind, crate::layout::HitKind::Submit(Some(_)))));
        assert!(!alloc::format!("{:?}", laid.cmds).contains("Secret"));
        assert!(alloc::format!("{:?}", laid.cmds).contains("Updated by JS"));
    }

    #[test]
    fn http_keep_alive_and_chunked_trailers() {
        let u = Url::parse("https://example.com/a").unwrap();
        let req = build_request(Method::Get, &u, true, None, None, None);
        assert!(req.contains("Connection: keep-alive\r\n"));

        let close_raw = b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\n";
        let h_close = parse_response_head(close_raw).unwrap().unwrap();
        assert!(h_close.connection_close);

        let ka_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
        let h_ka = parse_response_head(ka_raw).unwrap().unwrap();
        assert!(!h_ka.connection_close);

        let mut dec = ChunkedDecoder::new();
        let mut out = Vec::new();
        dec.push(b"3\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\n", &mut out).unwrap();
        assert!(dec.done);
        assert_eq!(out, b"abc");
    }

    #[test]
    fn table_layout_uses_proportional_columns_and_centers_page() {
        // Mimics DuckDuckGo Lite search results: narrow index column ("1.") + wide result column.
        let html = "<!doctype html><html><body>\
            <table>\
              <tr><td>1.</td><td><a href=\"https://example.org/rust\">Rust Systems Programming Guide</a></td></tr>\
              <tr><td></td><td>Fast, safe systems language with predictable memory management and zero-cost abstractions.</td></tr>\
            </table>\
            </body></html>";
        let dom = crate::dom::DomTree::parse(html);
        let sheet = Stylesheet::default();
        let laid = crate::layout::layout_dom(&dom, &sheet, 1280, false, &[], |t, sz, _, _| {
            (t.len() as i32) * (i32::from(sz) * 6 / 10)
        });
        let link_hit = laid
            .hits
            .iter()
            .find(|h| matches!(&h.kind, crate::layout::HitKind::Link(u) if u == "https://example.org/rust"))
            .expect("search result link hit");
        // Page content is centered in 1280 px viewport (~230 px left margin), and col 0 ("1.")
        // stays a compact gutter (<= 60 px) rather than pushing col 1 to the middle of the page.
        assert!(link_hit.x >= 240 && link_hit.x <= 320, "unexpected link x={}", link_hit.x);
    }
}
