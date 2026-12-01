//! Compatible Apps (`compat.dapp`): pick a Linux program from the catalog and it is downloaded,
//! verified, installed and added to the Launcher in one step, with no browser and no files to
//! handle by hand.
//!
//! - Source: the Alpine Linux repositories of one release (`dl-cdn.alpinelinux.org`, HTTPS).
//!   Every package is verified before a byte of it is used (`dospkg`): the repository index is
//!   signed with one of Alpine's keys built into D-OS, the index names the SHA-1 of each
//!   package's control part, which names the SHA-256 of its data part.
//! - Install: the program and every dependency go into its own prefix, `/home/apps/<id>`
//!   (a separate Linux tree per app); symbolic links go into the prefix's link table, which
//!   D-CMPL resolves. Install scripts of the packages are not run (they set up system users,
//!   caches and services that a per-app tree does not have); the catalog entry adds what the
//!   program needs instead (settings files, environment, resource limits).
//! - Run: through the app manager (`apps:admin`), as a kept foreign app with its prefix and the
//!   limits from `<prefix>/.dcmpl/quota`; the Linux program gets a window, the network and its
//!   own files, nothing else.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use dosapp::Permission;
use dosnet::tls::{TlsClient, TlsState};
use dospkg::Source;
use dospkg::apk;
use dospkg::index::{self, Repo, safe_token};
use dospkg::tar::{Entry, Kind, TarSink};
use dosui::{Length, Node, Tone, badge, button, caption, column, divider, heading, label, mono, panel, progress, row, scroll, spacer, text};
use dosweb::http::{ChunkedDecoder, parse_response_head};
use libd::appmgr;
use libd::fs::{self as fp, Namespace, Node as FsNode};
use libd::net::{self, TcpStream};
use libd::sync::Mutex;
use libd::sys::{self, Handle};
use libd::thread::Builder as ThreadBuilder;
use libd::{Startup, println, svc, time};

use crate::common::{App, run_app};

const MIRROR: &str = "dl-cdn.alpinelinux.org";
const ARCH: &str = "x86_64";
const TIMEOUT_MS: u32 = 20_000;
const MAX_INDEX: usize = 16 << 20;

/// One program of the catalog.
struct CatalogApp {
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    release: &'static str,
    repos: &'static [&'static str],
    packages: &'static [&'static str],
    /// The program to run, inside the prefix.
    exe: &'static str,
    args: &'static [&'static str],
    env: &'static [&'static str],
    /// Extra files written into the prefix (path, contents).
    files: &'static [(&'static str, &'static [u8])],
    /// `<prefix>/.dcmpl/quota`.
    quota: &'static str,
    size_hint: &'static str,
}

/// Minimal FreeDesktop `shared-mime-info` magic database so GLib/gdk-pixbuf can recognize
/// common image and web formats without running `update-mime-database` install scripts.
const MIME_MAGIC: &[u8] = b"MIME-Magic\0\n\
[50:image/png]\n>0=\x00\x08\x89PNG\r\n\x1a\n\n\
[50:image/jpeg]\n>0=\x00\x03\xff\xd8\xff\n\
[50:image/gif]\n>0=\x00\x06GIF87a\n>0=\x00\x06GIF89a\n\
[50:image/bmp]\n>0=\x00\x02BM\n\
[50:image/vnd.microsoft.icon]\n>0=\x00\x04\x00\x00\x01\x00\n\
[50:image/tiff]\n>0=\x00\x04II*\x00\n>0=\x00\x04MM\x00*\n\
[50:image/svg+xml]\n>0=\x00\x04<svg+256\n\
[40:application/xml]\n>0=\x00\x05<?xml\n";

const MIME_GLOBS2: &[u8] = b"50:image/png:*.png\n\
50:image/jpeg:*.jpg\n\
50:image/jpeg:*.jpeg\n\
50:image/gif:*.gif\n\
50:image/bmp:*.bmp\n\
50:image/svg+xml:*.svg\n\
50:image/vnd.microsoft.icon:*.ico\n\
50:image/tiff:*.tif\n\
50:image/tiff:*.tiff\n\
50:image/webp:*.webp\n\
50:image/x-xpixmap:*.xpm\n\
50:image/x-xbitmap:*.xbm\n\
50:text/html:*.html\n\
50:text/html:*.htm\n\
50:text/plain:*.txt\n\
50:text/css:*.css\n\
50:application/javascript:*.js\n\
50:application/json:*.json\n\
50:application/xml:*.xml\n";

const GDK_PIXBUF_LOADERS: &[u8] = b"# GdkPixbuf Image Loader Modules file (PNG and JPEG are built-in on Alpine)\n\
\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-gif.so\"\n\
\"gif\" 4 \"gdk-pixbuf\" \"GIF\" \"LGPL\"\n\
\"image/gif\" \"\"\n\
\"gif\" \"\"\n\
\"GIF8\" \"\" 100\n\
\n\
\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-bmp.so\"\n\
\"bmp\" 5 \"gdk-pixbuf\" \"BMP\" \"LGPL\"\n\
\"image/bmp\" \"image/x-bmp\" \"image/x-MS-bmp\" \"\"\n\
\"bmp\" \"\"\n\
\"BM\" \"\" 100\n\
\n\
\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-ico.so\"\n\
\"ico\" 5 \"gdk-pixbuf\" \"Windows icon\" \"LGPL\"\n\
\"image/x-icon\" \"image/x-ico\" \"image/x-win-bitmap\" \"image/vnd.microsoft.icon\" \"\"\n\
\"ico\" \"cur\" \"\"\n\
\"  \\x01   \" \"zz znz\" 100\n\
\"  \\x02   \" \"zz znz\" 100\n\
\n\
\"/usr/lib/gdk-pixbuf-2.0/2.10.0/loaders/libpixbufloader-xpm.so\"\n\
\"xpm\" 4 \"gdk-pixbuf\" \"XPM\" \"LGPL\"\n\
\"image/x-xpixmap\" \"\"\n\
\"xpm\" \"\"\n\
\"/* XPM */\" \"\" 100\n\
\n";

const FIREFOX_PREFS: &str = "// D-OS: settings for Firefox under D-CMPL (a per-app Linux tree).\n\
pref(\"app.update.enabled\", false);\n\
pref(\"browser.shell.checkDefaultBrowser\", false);\n\
pref(\"browser.startup.homepage_override.mstone\", \"ignore\");\n\
pref(\"datareporting.policy.dataSubmissionEnabled\", false);\n\
pref(\"toolkit.telemetry.enabled\", false);\n\
pref(\"browser.crashReports.unsubmittedCheck.enabled\", false);\n\
pref(\"gfx.webrender.software\", true);\n\
pref(\"layers.acceleration.disabled\", true);\n\
pref(\"media.hardware-video-decoding.enabled\", false);\n\
pref(\"media.cubeb.sandbox\", false);\n\
pref(\"widget.dmabuf.force-enabled\", false);\n\
pref(\"network.dns.disableIPv6\", true);\n\
pref(\"dom.ipc.processCount\", 1);\n\
pref(\"fission.autostart\", false);\n\
pref(\"security.sandbox.content.level\", 0);\n\
pref(\"security.sandbox.warn_unprivileged_namespaces\", false);\n\
pref(\"javascript.options.content_process_write_protect_code\", true);\n\
pref(\"javascript.options.main_process_disable_jit\", false);\n\
pref(\"javascript.options.blinterp\", true);\n\
pref(\"javascript.options.baselinejit\", false);\n\
pref(\"javascript.options.ion\", false);\n\
pref(\"javascript.options.native_regexp\", false);\n\
pref(\"javascript.options.asmjs\", false);\n\
pref(\"javascript.options.wasm\", false);\n\
pref(\"javascript.options.wasm_baselinejit\", false);\n\
pref(\"javascript.options.wasm_optimizingjit\", false);\n\
pref(\"javascript.options.jit_trustedprincipals\", false);\n\
pref(\"javascript.options.wasm_trustedprincipals\", false);\n";

const CATALOG: &[CatalogApp] = &[CatalogApp {
    id: "firefox",
    title: "Firefox ESR",
    summary: "Mozilla's web browser (Extended Support Release), the Linux build from Alpine Linux, on Wayland.",
    release: "v3.21",
    repos: &["main", "community"],
    packages: &["firefox-esr", "font-dejavu", "libpulse"],
    exe: "/usr/lib/firefox-esr/firefox-esr",
    args: &["--new-instance"],
    env: &[
        "MOZ_ENABLE_WAYLAND=1",
        "GDK_BACKEND=wayland",
        "PULSE_SERVER=unix:/run/user/1000/pulse/native",
        "MOZ_DISABLE_CONTENT_SANDBOX=1",
        "MOZ_DISABLE_GMP_SANDBOX=1",
        "MOZ_DISABLE_RDD_SANDBOX=1",
        "MOZ_DISABLE_SOCKET_PROCESS_SANDBOX=1",
        "MOZ_DISABLE_UTILITY_SANDBOX=1",
        "MOZ_CRASHREPORTER_DISABLE=1",
        "MOZ_ACCELERATED=0",
        "LIBGL_ALWAYS_SOFTWARE=1",
        "GSETTINGS_BACKEND=memory",
        "GTK_USE_PORTAL=0",
        "MOZ_DISABLE_WAYLAND_PROXY=1",
    ],
    files: &[
        ("usr/lib/firefox-esr/browser/defaults/preferences/dos.js", FIREFOX_PREFS.as_bytes()),
        ("usr/share/mime/magic", MIME_MAGIC),
        ("usr/share/mime/globs2", MIME_GLOBS2),
        ("usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache", GDK_PIXBUF_LOADERS),
    ],
    quota: "memory = 8192M\nthreads = 512\nhandles = 32768\njit = true\n",
    size_hint: "about 130 MB download, 350 MB installed",
}];

/// Paths not installed: documentation, headers, static libraries, translations of the
/// toolkits (the programs carry their own languages).
fn skipped(path: &str) -> bool {
    const DIRS: &[&str] = &["usr/share/man/", "usr/share/doc/", "usr/share/info/", "usr/share/gtk-doc/", "usr/include/", "usr/share/locale/", "usr/lib/pkgconfig/", "usr/share/pkgconfig/", "usr/share/aclocal/"];
    DIRS.iter().any(|d| path.starts_with(d) || path == &d[..d.len() - 1]) || (path.starts_with("usr/lib/") && path.ends_with(".a"))
}

// ---- shared progress ----------------------------------------------------------------------------

#[derive(Clone, PartialEq, Eq)]
enum Phase {
    Idle,
    Working,
    Done,
    Failed,
}

struct Progress {
    phase: Phase,
    step: String,
    done: u64,
    total: u64,
    log: Vec<String>,
}

type Shared = Arc<Mutex<Progress>>;

fn report(p: &Shared, step: String, done: u64, total: u64) {
    let mut g = p.lock();
    g.step = step;
    g.done = done;
    g.total = total;
}

fn log(p: &Shared, line: String) {
    println!("compat: {}", line);
    let mut g = p.lock();
    g.log.push(line);
    if g.log.len() > 200 {
        g.log.remove(0);
    }
}

// ---- files --------------------------------------------------------------------------------------

/// The prefix directory of an app, opened read/write (created when missing).
fn open_prefix(id: &str) -> Result<FsNode, String> {
    let ns = Namespace::get();
    let (h, _) = ns.resolve(b"/home").ok_or_else(|| String::from("no /home in this app's namespace (files:write not granted?)"))?;
    let home = FsNode::from(h);
    let r = (|| {
        let (apps, _, _) = home.open(b"apps", fp::O_CREATE | fp::O_DIRECTORY, fp::R_READ | fp::R_WRITE).map_err(|e| format!("/home/apps: {}", fp::message(e)))?;
        let (dir, _, _) = apps.open(id.as_bytes(), fp::O_CREATE | fp::O_DIRECTORY, fp::R_READ | fp::R_WRITE).map_err(|e| format!("/home/apps/{}: {}", id, fp::message(e)))?;
        Ok(dir)
    })();
    let _ = home.into_handle();
    r
}

fn prefix_path(id: &str) -> String {
    format!("/home/apps/{}", id)
}

fn write_all(n: &FsNode, mut off: u64, mut d: &[u8]) -> Result<(), i64> {
    while !d.is_empty() {
        let k = d.len().min(fp::MAX_IO);
        let w = n.write(off, &d[..k])?;
        if w == 0 {
            return Err(sys::ERR_NO_RESOURCES);
        }
        off += w as u64;
        d = &d[w..];
    }
    Ok(())
}

/// Make every directory of `path` (relative to `root`).
fn mkdirs(root: &FsNode, path: &str, made: &mut BTreeSet<String>) -> Result<(), i64> {
    if path.is_empty() || made.contains(path) {
        return Ok(());
    }
    if root.open(path.as_bytes(), fp::O_DIRECTORY, fp::R_READ).is_err() {
        let (parent, leaf) = match path.rfind('/') {
            Some(i) => (&path[..i], &path[i + 1..]),
            None => ("", path),
        };
        mkdirs(root, parent, made)?;
        if parent.is_empty() {
            root.open(leaf.as_bytes(), fp::O_CREATE | fp::O_DIRECTORY, fp::R_READ)?;
        } else {
            let (p, _, _) = root.open(parent.as_bytes(), fp::O_DIRECTORY, fp::R_READ | fp::R_WRITE)?;
            p.open(leaf.as_bytes(), fp::O_CREATE | fp::O_DIRECTORY, fp::R_READ)?;
        }
    }
    made.insert(String::from(path));
    Ok(())
}

fn write_file(root: &FsNode, path: &str, data: &[u8], made: &mut BTreeSet<String>) -> Result<(), String> {
    if let Some(i) = path.rfind('/') {
        mkdirs(root, &path[..i], made).map_err(|e| format!("{}: {}", path, fp::message(e)))?;
    }
    let (f, _, _) = root.open(path.as_bytes(), fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE).map_err(|e| format!("{}: {}", path, fp::message(e)))?;
    write_all(&f, 0, data).map_err(|e| format!("{}: {}", path, fp::message(e)))
}

fn read_file(root: &FsNode, path: &str, max: usize) -> Option<Vec<u8>> {
    let (f, _, size) = root.open(path.as_bytes(), 0, fp::R_READ).ok()?;
    if size as usize > max {
        return None;
    }
    let mut v = alloc::vec![0u8; size as usize];
    let mut off = 0;
    while off < v.len() {
        let n = f.read(off as u64, &mut v[off..]).ok()?;
        if n == 0 {
            break;
        }
        off += n;
    }
    v.truncate(off);
    Some(v)
}

/// Delete `path` (a file or a whole tree) below `dir`.
fn remove_tree(dir: &FsNode, name: &[u8], depth: u32) -> Result<(), i64> {
    if depth > 64 {
        return Err(sys::ERR_OUT_OF_RANGE);
    }
    if let Ok((d, kind, _)) = dir.open(name, 0, fp::R_READ | fp::R_WRITE)
        && kind == fp::KIND_DIR
    {
        let mut names: Vec<Vec<u8>> = Vec::new();
        d.list(|n, _| {
            if n != b"." && n != b".." {
                names.push(n.to_vec());
            }
        })?;
        for n in names {
            remove_tree(&d, &n, depth + 1)?;
        }
    }
    dir.unlink(name)
}

/// A downloaded package file as a `dospkg` source.
struct FileSource {
    node: FsNode,
    len: u64,
}

impl Source for FileSource {
    fn len(&self) -> u64 {
        self.len
    }
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> Result<usize, dospkg::Error> {
        let mut got = 0;
        while got < buf.len() && off + (got as u64) < self.len {
            let k = (buf.len() - got).min(fp::MAX_IO);
            let n = self.node.read(off + got as u64, &mut buf[got..got + k]).map_err(|_| dospkg::Error::Io)?;
            if n == 0 {
                break;
            }
            got += n;
        }
        Ok(got)
    }
}

/// Writes a package's files into the prefix.
struct Installer<'a> {
    root: &'a FsNode,
    made: BTreeSet<String>,
    links: &'a mut BTreeMap<String, String>,
    hardlinks: Vec<(String, String)>,
    cur: Option<(FsNode, u64)>,
    skip: bool,
    files: u64,
    err: Option<String>,
}

impl TarSink for Installer<'_> {
    fn entry(&mut self, e: &Entry) -> Result<(), dospkg::Error> {
        self.cur = None;
        self.skip = skipped(&e.path) || e.path.starts_with(".dcmpl");
        if self.skip {
            return Ok(());
        }
        let abs = format!("/{}", e.path);
        let fail = |s: &mut Self, what: String| {
            s.err = Some(what);
            dospkg::Error::Sink
        };
        match e.kind {
            Kind::Dir => mkdirs(self.root, &e.path, &mut self.made).map_err(|x| fail(self, format!("{}: {}", e.path, fp::message(x))))?,
            Kind::Symlink => {
                if let Some(i) = e.path.rfind('/') {
                    mkdirs(self.root, &e.path[..i], &mut self.made).map_err(|x| fail(self, format!("{}: {}", e.path, fp::message(x))))?;
                }
                self.links.insert(abs, e.link.clone());
            }
            Kind::Hardlink => self.hardlinks.push((e.path.clone(), String::from(e.link.trim_start_matches('/')))),
            Kind::File => {
                if let Some(i) = e.path.rfind('/') {
                    mkdirs(self.root, &e.path[..i], &mut self.made).map_err(|x| fail(self, format!("{}: {}", e.path, fp::message(x))))?;
                }
                self.links.remove(&abs);
                let (f, _, _) = self.root.open(e.path.as_bytes(), fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE).map_err(|x| fail(self, format!("{}: {}", e.path, fp::message(x))))?;
                self.cur = Some((f, 0));
                self.files += 1;
            }
        }
        Ok(())
    }

    fn data(&mut self, d: &[u8]) -> Result<(), dospkg::Error> {
        if let Some((f, off)) = self.cur.as_mut() {
            if let Err(e) = write_all(f, *off, d) {
                self.err = Some(format!("write: {}", fp::message(e)));
                return Err(dospkg::Error::Sink);
            }
            *off += d.len() as u64;
        }
        Ok(())
    }

    fn end(&mut self) -> Result<(), dospkg::Error> {
        self.cur = None;
        Ok(())
    }
}

// ---- HTTPS --------------------------------------------------------------------------------------

struct Https {
    net_ep: Handle,
    clock_ep: Handle,
    roots: Option<Arc<Vec<Vec<u8>>>>,
    conn: Option<(TcpStream, alloc::boxed::Box<TlsClient>)>,
}

fn load_roots() -> Result<Vec<Vec<u8>>, String> {
    let ns = Namespace::get();
    let (h, rest) = ns.resolve(b"/sys/certs/roots.der").ok_or_else(|| String::from("/sys/certs/roots.der is not in this app's namespace"))?;
    let dir = FsNode::from(h);
    let r = (|| {
        let (f, _, size) = dir.open(rest, 0, fp::R_READ).map_err(|e| format!("roots.der: {}", fp::message(e)))?;
        if size == 0 || size > 512 * 1024 {
            return Err(String::from("roots.der has an invalid size"));
        }
        let mut buf = alloc::vec![0u8; size as usize];
        let n = f.read_all(&mut buf).map_err(|e| format!("roots.der: {}", fp::message(e)))?;
        dosnet::roots::parse_der_bundle(&buf[..n]).ok_or_else(|| String::from("roots.der is malformed"))
    })();
    let _ = dir.into_handle();
    r
}

impl Https {
    fn connect(&mut self) -> Result<(), String> {
        if self.net_ep == 0 {
            return Err(String::from("net:client not granted"));
        }
        let ip = net::resolve(self.net_ep, MIRROR).map_err(|e| format!("DNS lookup of {} failed: {}", MIRROR, sys::status(e)))?;
        let mut stream = TcpStream::connect(self.net_ep, ip, 443, TIMEOUT_MS).map_err(|e| format!("connect to {} failed: {}", MIRROR, sys::status(e)))?;
        if self.roots.is_none() {
            self.roots = Some(Arc::new(load_roots()?));
        }
        let roots = self.roots.clone().ok_or_else(|| String::from("no roots"))?;
        let now = if self.clock_ep != 0
            && let Some(b) = time::query(self.clock_ep)
            && b.now().0 > 0
        {
            b.now().to_unix_secs()
        } else {
            1_760_000_000
        };
        let mut rnd = [0u8; 160];
        net::random_bytes(&mut rnd).map_err(|e| format!("random: {}", sys::status(e)))?;
        let mut tls = TlsClient::new_with_shared_roots(MIRROR, roots, Vec::new(), Some(b"http/1.1"), now, &rnd);
        let mut buf = alloc::vec![0u8; 16 * 1024];
        let dl = sys::clock_ns() + u64::from(TIMEOUT_MS) * 1_000_000;
        while !tls.is_connected() {
            let out = tls.take_tx();
            if !out.is_empty() {
                stream.write_all(&out).map_err(|e| format!("TLS: {}", sys::status(e)))?;
            }
            if sys::clock_ns() >= dl {
                return Err(String::from("TLS handshake timed out"));
            }
            match stream.read(&mut buf, 2000) {
                Ok(0) => return Err(String::from("TLS: connection closed")),
                Ok(n) => tls.feed_rx(&buf[..n]).map_err(|e| format!("TLS verification failed: {:?}", e))?,
                Err(sys::ERR_TIMED_OUT | sys::ERR_SHOULD_WAIT) => {}
                Err(e) => return Err(format!("TLS: {}", sys::status(e))),
            }
        }
        let tail = tls.take_tx();
        if !tail.is_empty() {
            let _ = stream.write_all(&tail);
        }
        self.conn = Some((stream, alloc::boxed::Box::new(tls)));
        Ok(())
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, String> {
        let Some((stream, tls)) = self.conn.as_mut() else { return Ok(0) };
        let mut tmp = [0u8; 16 * 1024];
        loop {
            let n = tls.read_app(out);
            if n > 0 {
                return Ok(n);
            }
            if tls.state() == TlsState::Closed {
                return Ok(0);
            }
            let got = match stream.read(&mut tmp, TIMEOUT_MS) {
                Ok(0) => return Ok(0),
                Ok(n) => n,
                Err(e) => return Err(format!("read: {}", sys::status(e))),
            };
            tls.feed_rx(&tmp[..got]).map_err(|e| format!("TLS: {:?}", e))?;
            let tx = tls.take_tx();
            if !tx.is_empty() {
                let _ = stream.write_all(&tx);
            }
        }
    }

    /// GET `path` from the mirror; the body goes to `sink`. Returns its length.
    fn get(&mut self, path: &str, sink: &mut dyn FnMut(&[u8]) -> Result<(), String>) -> Result<u64, String> {
        for attempt in 0..2 {
            if self.conn.is_none() {
                self.connect()?;
            }
            match self.get_once(path, sink) {
                Ok(n) => return Ok(n),
                Err((retry, e)) => {
                    self.conn = None;
                    if !retry || attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(String::from("unreachable"))
    }

    /// Err((may retry on a new connection, why)).
    fn get_once(&mut self, path: &str, sink: &mut dyn FnMut(&[u8]) -> Result<(), String>) -> Result<u64, (bool, String)> {
        let req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: D-OS-compat/1.0\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n", path, MIRROR);
        {
            let (stream, tls) = self.conn.as_mut().ok_or((true, String::from("no connection")))?;
            tls.write_app(req.as_bytes()).map_err(|e| (true, format!("TLS: {:?}", e)))?;
            let out = tls.take_tx();
            stream.write_all(&out).map_err(|e| (true, format!("write: {}", sys::status(e))))?;
        }
        let mut head = Vec::new();
        let mut buf = alloc::vec![0u8; 32 * 1024];
        let h = loop {
            let n = self.read(&mut buf).map_err(|e| (true, e))?;
            if n == 0 {
                return Err((true, String::from("connection closed before the response")));
            }
            head.extend_from_slice(&buf[..n]);
            if let Some(r) = parse_response_head(&head) {
                break r.map_err(|e| (false, String::from(e)))?;
            }
            if head.len() > 64 * 1024 {
                return Err((false, String::from("response header too large")));
            }
        };
        if h.status != 200 {
            return Err((false, format!("{} {} for {}", h.status, h.reason, path)));
        }
        let mut body = head.split_off(h.header_bytes.min(head.len()));
        let mut total = 0u64;
        let mut chunked = if h.chunked { Some(ChunkedDecoder::new()) } else { None };
        let mut out = Vec::new();
        loop {
            if !body.is_empty() {
                let data: &[u8] = if let Some(c) = chunked.as_mut() {
                    out.clear();
                    c.push(&body, &mut out).map_err(|e| (false, String::from(e)))?;
                    &out
                } else {
                    let left = h.content_length.map_or(body.len() as u64, |l| l - total);
                    let k = (left.min(body.len() as u64)) as usize;
                    &body[..k]
                };
                total += data.len() as u64;
                sink(data).map_err(|e| (false, e))?;
                body.clear();
            }
            let finished = match (&chunked, h.content_length) {
                (Some(c), _) => c.done,
                (None, Some(l)) => total >= l,
                (None, None) => false,
            };
            if finished {
                break;
            }
            let n = self.read(&mut buf).map_err(|e| (false, e))?;
            if n == 0 {
                if chunked.is_none() && h.content_length.is_none() {
                    self.conn = None;
                    break;
                }
                return Err((false, String::from("connection closed in the middle of a download")));
            }
            body.extend_from_slice(&buf[..n]);
        }
        if h.connection_close {
            self.conn = None;
        }
        Ok(total)
    }
}

// ---- installing ---------------------------------------------------------------------------------

fn install(app: &CatalogApp, p: &Shared, net_ep: Handle, clock_ep: Handle, appmgr_ep: Handle) -> Result<String, String> {
    let root = open_prefix(app.id)?;
    let mut http = Https { net_ep, clock_ep, roots: None, conn: None };
    // 1. The signed indexes.
    let mut repo = Repo::new();
    for (ri, r) in app.repos.iter().enumerate() {
        report(p, format!("Fetching the {} package index", r), 0, 0);
        let path = format!("/alpine/{}/{}/{}/APKINDEX.tar.gz", app.release, r, ARCH);
        let mut bytes = Vec::new();
        http.get(&path, &mut |d| {
            if bytes.len() + d.len() > MAX_INDEX {
                return Err(String::from("index too large"));
            }
            bytes.extend_from_slice(d);
            Ok(())
        })?;
        let mut src = &bytes[..];
        let text = apk::verify_index(&mut src).map_err(|e| format!("{} index: {}", r, e.text()))?;
        let pkgs = index::parse(&text, ri);
        log(p, format!("{} index: signature verified, {} packages", r, pkgs.len()));
        repo.add(pkgs);
    }
    // 2. What to install.
    let order = repo.resolve(app.packages).map_err(|missing| format!("nothing provides '{}'", missing))?;
    let have: BTreeSet<String> = read_file(&root, ".dcmpl/installed", 1 << 20)
        .map(|b| String::from_utf8_lossy(&b).lines().filter_map(|l| l.strip_prefix("pkg ")).map(String::from).collect())
        .unwrap_or_default();
    let todo: Vec<usize> = order.iter().copied().filter(|&i| !have.contains(&format!("{} {}", repo.pkgs[i].name, repo.pkgs[i].version))).collect();
    let total: u64 = todo.iter().map(|&i| repo.pkgs[i].size).sum();
    let need: u64 = todo.iter().map(|&i| repo.pkgs[i].installed).sum();
    log(p, format!("{} packages ({} new): {} MiB to download, {} MiB to install", order.len(), todo.len(), total >> 20, need >> 20));
    if let Ok(vi) = root.volinfo() {
        // The volume reports blocks.
        let free = vi.free.saturating_mul(vi.block.max(1));
        if free < need + need / 10 + (80 << 20) {
            return Err(format!("not enough free space: {} MiB needed, {} MiB free", (need + need / 10 + (80 << 20)) >> 20, free >> 20));
        }
    }
    let mut made = BTreeSet::new();
    mkdirs(&root, ".dcmpl/cache", &mut made).map_err(|e| format!(".dcmpl/cache: {}", fp::message(e)))?;
    let mut links: BTreeMap<String, String> = BTreeMap::new();
    if let Some(b) = read_file(&root, ".dcmpl/links", 64 << 20) {
        for line in String::from_utf8_lossy(&b).lines() {
            if let Some((k, v)) = line.split_once('\t') {
                links.insert(String::from(k), String::from(v));
            }
        }
    }
    // 3. Each package: download, verify, extract.
    let mut done = 0u64;
    let mut installed: Vec<String> = have.iter().cloned().collect();
    for &i in &todo {
        let pkg = &repo.pkgs[i];
        safe_token(&pkg.name).and_then(|_| safe_token(&pkg.version)).map_err(|_| format!("refused package name '{}'", pkg.name))?;
        let file = pkg.file_name();
        let cache = format!(".dcmpl/cache/{}", file);
        let url = format!("/alpine/{}/{}/{}/{}", app.release, app.repos.get(pkg.repo).copied().unwrap_or("main"), ARCH, file);
        report(p, format!("Downloading {} {}", pkg.name, pkg.version), done, total);
        let len = {
            let (f, _, _) = root.open(cache.as_bytes(), fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE).map_err(|e| format!("{}: {}", cache, fp::message(e)))?;
            let mut off = 0u64;
            let mut last = 0u64;
            let base = done;
            let pr = p.clone();
            http.get(&url, &mut |d| {
                write_all(&f, off, d).map_err(|e| format!("{}: {}", cache, fp::message(e)))?;
                off += d.len() as u64;
                if off - last > 256 * 1024 {
                    last = off;
                    let mut g = pr.lock();
                    g.done = base + off;
                }
                Ok(())
            })?;
            off
        };
        report(p, format!("Verifying {}", pkg.name), done + len.min(pkg.size), total);
        let (node, _, size) = root.open(cache.as_bytes(), 0, fp::R_READ).map_err(|e| format!("{}: {}", cache, fp::message(e)))?;
        let mut src = FileSource { node, len: size };
        let checksum = pkg.checksum.ok_or_else(|| format!("{}: the index has no checksum for it", pkg.name))?;
        let v = apk::verify_package(&mut src, &checksum).map_err(|e| format!("{}: {}", file, e.text()))?;
        report(p, format!("Installing {}", pkg.name), done + len.min(pkg.size), total);
        let mut ins = Installer { root: &root, made: core::mem::take(&mut made), links: &mut links, hardlinks: Vec::new(), cur: None, skip: false, files: 0, err: None };
        let max = (pkg.installed.saturating_mul(2) + (16 << 20)).min(4 << 30);
        if let Err(e) = apk::extract(&mut src, &v, max, &mut ins) {
            return Err(format!("{}: {}", file, ins.err.take().unwrap_or_else(|| String::from(e.text()))));
        }
        // Hard links: a copy of the file they name (DFS has one name per file).
        for (path, target) in core::mem::take(&mut ins.hardlinks) {
            if skipped(&path) {
                continue;
            }
            if let Some(data) = read_file(&root, &target, 512 << 20) {
                write_file(&root, &path, &data, &mut ins.made)?;
            }
        }
        made = core::mem::take(&mut ins.made);
        if !v.info.scripts.is_empty() {
            log(p, format!("{} {}: {} files (install scripts not run: {})", pkg.name, pkg.version, ins.files, v.info.scripts.join(" ")));
        } else {
            log(p, format!("{} {}: {} files", pkg.name, pkg.version, ins.files));
        }
        drop(src);
        let _ = root.open(b".dcmpl/cache", fp::O_DIRECTORY, fp::R_READ | fp::R_WRITE).map(|(d, _, _)| d.unlink(file.as_bytes()));
        done += pkg.size;
        installed.push(format!("{} {}", pkg.name, pkg.version));
        // Keep the record current, so an interrupted install resumes where it stopped.
        let mut rec = format!("app {} {}\n", app.id, app.release);
        for s in &installed {
            rec.push_str(&format!("pkg {}\n", s));
        }
        write_file(&root, ".dcmpl/installed", rec.as_bytes(), &mut made)?;
        save_links(&root, &links, &mut made)?;
    }
    // 4. What the program needs around it.
    report(p, String::from("Finishing"), total, total);
    for d in ["home/user", "tmp", "var/tmp", "var/cache/fontconfig", "run/user/1000"] {
        mkdirs(&root, d, &mut made).map_err(|e| format!("{}: {}", d, fp::message(e)))?;
    }
    for (path, data) in app.files {
        write_file(&root, path, data, &mut made)?;
    }
    let mut env = String::from("# Environment of this app's Linux programs (written by Compatible Apps)\n");
    for e in app.env {
        env.push_str(e);
        env.push('\n');
    }
    write_file(&root, ".dcmpl/env", env.as_bytes(), &mut made)?;
    let mut args = String::new();
    for a in app.args {
        args.push_str(a);
        args.push('\n');
    }
    write_file(&root, ".dcmpl/args", args.as_bytes(), &mut made)?;
    write_file(&root, ".dcmpl/quota", app.quota.as_bytes(), &mut made)?;
    let _ = root.sync();
    // 5. In the Launcher.
    if appmgr_ep != 0 {
        keep_app(appmgr_ep, app).map_err(|e| format!("installed, but {}", e))?;
    }
    Ok(format!("{} is installed ({} packages) and in the Launcher", app.title, order.len()))
}

/// Put an installed app in the Launcher with what it was installed for: its window, the
/// network and its own files (its prefix), nothing else.
fn keep_app(ep: Handle, c: &CatalogApp) -> Result<(), String> {
    let exe = format!("{}{}", prefix_path(c.id), c.exe);
    appmgr::keep_foreign(ep, c.id, c.title, &exe, &prefix_path(c.id)).map_err(|e| format!("the Launcher refused it: {}", sys::status(e)))?;
    for p in [Permission::NetClient, Permission::FilesRead, Permission::FilesWrite, Permission::AudioPlayback] {
        appmgr::set_perm(ep, c.id, p as u8, appmgr::DECISION_GRANTED).map_err(|e| format!("cannot grant {}: {}", p.as_str(), sys::status(e)))?;
    }
    Ok(())
}

fn save_links(root: &FsNode, links: &BTreeMap<String, String>, made: &mut BTreeSet<String>) -> Result<(), String> {
    let mut out = String::new();
    for (k, v) in links {
        if k.contains(['\t', '\n']) || v.contains(['\t', '\n']) {
            continue;
        }
        out.push_str(k);
        out.push('\t');
        out.push_str(v);
        out.push('\n');
    }
    write_file(root, ".dcmpl/links", out.as_bytes(), made)
}

// ---- the window ---------------------------------------------------------------------------------

#[derive(Clone)]
enum Msg {
    Install(usize),
    Run(usize),
    Keep(usize),
    Remove(usize),
}

struct CompatApp {
    net_ep: Handle,
    clock_ep: Handle,
    appmgr_ep: Handle,
    progress: Shared,
    busy: Option<usize>,
    installed: Vec<bool>,
    status: Option<(String, Tone)>,
    last_seen: (u64, usize, Phase),
}

impl CompatApp {
    fn new() -> CompatApp {
        let mut a = CompatApp {
            net_ep: net::client_endpoint(),
            clock_ep: svc::endpoint(b"clock.time"),
            appmgr_ep: appmgr::admin_endpoint(),
            progress: Arc::new(Mutex::new(Progress { phase: Phase::Idle, step: String::new(), done: 0, total: 0, log: Vec::new() })),
            busy: None,
            installed: Vec::new(),
            status: None,
            last_seen: (0, 0, Phase::Idle),
        };
        a.refresh();
        a
    }

    fn refresh(&mut self) {
        self.installed = CATALOG
            .iter()
            .map(|c| {
                let ns = Namespace::get();
                let Some((h, _)) = ns.resolve(b"/home") else { return false };
                let home = FsNode::from(h);
                let path = format!("apps/{}{}", c.id, c.exe);
                let ok = home.open(path.as_bytes(), 0, fp::R_READ).is_ok();
                let _ = home.into_handle();
                ok
            })
            .collect();
    }

    fn start_install(&mut self, k: usize) {
        if self.busy.is_some() {
            return;
        }
        {
            let mut g = self.progress.lock();
            g.phase = Phase::Working;
            g.step = String::from("Starting");
            g.done = 0;
            g.total = 0;
            g.log.clear();
        }
        let (p, net_ep, clock_ep, appmgr_ep) = (self.progress.clone(), self.net_ep, self.clock_ep, self.appmgr_ep);
        let spawned = ThreadBuilder::new().stack_size(512 * 1024).spawn(move || {
            let app = &CATALOG[k];
            let r = install(app, &p, net_ep, clock_ep, appmgr_ep);
            let mut g = p.lock();
            match r {
                Ok(msg) => {
                    g.phase = Phase::Done;
                    g.step = msg;
                }
                Err(e) => {
                    g.phase = Phase::Failed;
                    g.step = e;
                }
            }
        });
        match spawned {
            Ok(_) => {
                self.busy = Some(k);
                self.status = None;
            }
            Err(e) => {
                self.progress.lock().phase = Phase::Idle;
                self.status = Some((format!("Cannot start the installer: {}", sys::status(e)), Tone::Danger));
            }
        }
    }
}

impl App for CompatApp {
    type Msg = Msg;

    fn title(&self) -> &str {
        "Compatible Apps"
    }

    fn size(&self) -> (u32, u32) {
        (820, 620)
    }

    fn update(&mut self, msg: Msg) {
        match msg {
            Msg::Install(k) => self.start_install(k),
            Msg::Run(k) => {
                let c = &CATALOG[k];
                let exe = format!("{}{}", prefix_path(c.id), c.exe);
                self.status = Some(match appmgr::run_foreign(self.appmgr_ep, &exe, &prefix_path(c.id)) {
                    Ok(()) => (format!("Starting {}…", c.title), Tone::Ok),
                    Err(e) => (format!("Cannot start {}: {}", c.title, sys::status(e)), Tone::Danger),
                });
            }
            Msg::Keep(k) => {
                let c = &CATALOG[k];
                self.status = Some(match keep_app(self.appmgr_ep, c) {
                    Ok(()) => (format!("{} is in the Launcher", c.title), Tone::Ok),
                    Err(e) => (format!("{}: {}", c.title, e), Tone::Danger),
                });
            }
            Msg::Remove(k) => {
                if self.busy.is_some() {
                    return;
                }
                let c = &CATALOG[k];
                let ns = Namespace::get();
                let r = match ns.resolve(b"/home") {
                    Some((h, _)) => {
                        let home = FsNode::from(h);
                        let r = home.open(b"apps", fp::O_DIRECTORY, fp::R_READ | fp::R_WRITE).and_then(|(apps, _, _)| remove_tree(&apps, c.id.as_bytes(), 0));
                        let _ = home.into_handle();
                        r
                    }
                    None => Err(fp::ERR_NOT_FOUND),
                };
                self.status = Some(match r {
                    Ok(()) => (format!("{} was removed (its Launcher entry stays until removed there)", c.title), Tone::Ok),
                    Err(e) => (format!("Cannot remove {}: {}", c.title, fp::message(e)), Tone::Danger),
                });
                self.refresh();
            }
        }
    }

    fn tick(&mut self) -> bool {
        let g = self.progress.lock();
        let seen = (g.done, g.log.len(), g.phase.clone());
        let changed = seen != self.last_seen;
        let finished = matches!(g.phase, Phase::Done | Phase::Failed) && self.busy.is_some();
        drop(g);
        self.last_seen = seen;
        if finished {
            self.busy = None;
            self.refresh();
        }
        changed || finished
    }

    fn view(&self) -> Node<Msg> {
        let g = self.progress.lock();
        let mut cards: Vec<Node<Msg>> = Vec::new();
        for (k, c) in CATALOG.iter().enumerate() {
            let inst = self.installed.get(k).copied().unwrap_or(false);
            let mut buttons: Vec<Node<Msg>> = Vec::new();
            let working = self.busy == Some(k);
            if inst {
                buttons.push(button("Open").primary().on_press(Msg::Run(k)));
                buttons.push(button("Add to Launcher").on_press(Msg::Keep(k)));
                buttons.push(button("Update").ghost().on_press(Msg::Install(k)));
                buttons.push(button("Remove").danger().on_press(Msg::Remove(k)));
            } else if !working {
                buttons.push(button("Install").primary().on_press(Msg::Install(k)));
            }
            let mut body: Vec<Node<Msg>> = alloc::vec![
                row([
                    heading(c.title),
                    spacer(),
                    if inst {
                        badge("Installed", Tone::Ok)
                    } else if working {
                        badge("Installing", Tone::Accent)
                    } else {
                        badge("Linux", Tone::Muted)
                    },
                ])
                .gap(8),
                text(c.summary).wrap(),
                caption(format!("Alpine Linux {} • {} • prefix {}", c.release, c.size_hint, prefix_path(c.id))).wrap(),
            ];
            if working {
                let pct = (g.done.min(g.total) * 1000).checked_div(g.total).unwrap_or(0) as u16;
                body.push(progress(pct).width(Length::Fill));
                body.push(
                    caption(if g.total > 0 {
                        format!("{} — {} / {} MiB", g.step, g.done >> 20, g.total >> 20)
                    } else {
                        g.step.clone()
                    })
                    .wrap(),
                );
            }
            if !buttons.is_empty() && self.busy.is_none_or(|b| b != k) {
                body.push(divider());
                body.push(row(buttons).gap(8));
            }
            cards.push(panel(body).padding(14).gap(8));
        }

        let mut content: Vec<Node<Msg>> = alloc::vec![
            row([
                heading("Compatible Apps"),
                spacer(),
                badge("D-CMPL • Verified", Tone::Accent),
            ])
            .gap(8),
            caption("Linux programs installed in isolated prefixes and run by D-CMPL. Packages are verified against Alpine Linux signing keys before extraction.").wrap(),
        ];
        content.extend(cards);

        if !g.log.is_empty() {
            let lines: Vec<Node<Msg>> = g.log.iter().rev().take(80).map(|l| mono(l.clone()).wrap()).collect();
            content.push(
                panel([
                    row([
                        label("Install Log"),
                        spacer(),
                        caption(format!("{} entries", g.log.len())),
                    ])
                    .gap(8),
                    divider(),
                    scroll(column(lines).gap(3)).fill(),
                ])
                .padding(12)
                .gap(8)
                .fill(),
            );
        } else {
            content.push(spacer());
        }

        let status_node = if let Some((s, t)) = &self.status {
            badge(s.clone(), *t)
        } else {
            match g.phase {
                Phase::Done => badge(g.step.clone(), Tone::Ok),
                Phase::Failed => badge(format!("Install failed: {}", g.step), Tone::Danger),
                Phase::Working => badge(g.step.clone(), Tone::Accent),
                Phase::Idle => caption("Ready"),
            }
        };

        column([
            column(content).gap(12).fill(),
            divider(),
            row([
                status_node,
                spacer(),
                caption("Isolated prefixes • Verified signatures"),
            ])
            .gap(8),
        ])
        .padding(14)
        .gap(10)
        .fill()
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "compat") } {
        return 1;
    }
    let mut app = CompatApp::new();
    // `install <id>` (from the shell: `apps launch compat install firefox`) starts at once.
    let arg = core::str::from_utf8(libd::args()).unwrap_or("").trim();
    if let Some(id) = arg.strip_prefix("install ").map(str::trim)
        && let Some(k) = CATALOG.iter().position(|c| c.id == id)
    {
        app.start_install(k);
    }
    run_app("compat", app, 250)
}
