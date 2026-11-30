//! DiscreteOS Unified Installer & First-Boot Setup (`oobe.dapp`).
//!
//! One guided window covering the entire live-media installation and first-boot setup flow:
//! 1. Welcome menu (Install DiscreteOS or Try Live Desktop)
//! 2. Installation prompts (target drive, partition manager, Dual Boot / Whole Disk / Wipe & Repartition,
//!    non-blocking background execution with live progress feedback)
//! 3. Language & Keyboard layout (live-applied across all keyboard drivers & UI, with interactive test box)
//! 4. Timezone (searchable list, live-applied to desktop clock)
//! 5. Optional Network Setup (Set Up Later / Automatic DHCP / Static IPv4 + DNS presets)
//! 6. Optional Local Account Creation (no root; passphrase confirmation; TPM 2.0 SRK or software AEAD)
//! 7. Unplug USB & Reboot (persists config directly to target disk with always-on login screen + Reboot Now)

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dosid::{
    KEYBOARDS, KeyboardLayout, L10n, LANGUAGES, Language, NetworkSettings, OobeConfig, TIMEZONES,
    timezone_offset_minutes,
};
use dosui::{
    Length, Node, Tone, badge, button, caption, column, divider, heading, input, item, label, mono,
    panel, progress, row, scroll, spacer, text, toggle,
};
use libd::awmi;
use libd::fs::{self as fp, Namespace};
use libd::identity;
use libd::install::{
    self, DiskSummary, MAX_DISKS, MODE_DUAL_BOOT, MODE_WHOLE_DISK, MODE_WIPE_DISK,
};
use libd::net::{self, NetConfig, NetStatus};
use libd::proto::{HEADER, Header};
use libd::sys::{self, Handle};
use libd::thread::{Builder as ThreadBuilder, JoinHandle};
use libd::{Startup, println, svc, tool};

use crate::common::{App, run_app};

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let mut out = [0u8; 4];
    let mut n = 0usize;
    for part in t.split('.') {
        if n >= 4 || part.is_empty() || part.len() > 3 {
            return None;
        }
        out[n] = part.parse::<u8>().ok()?;
        n += 1;
    }
    (n == 4).then_some(out)
}

fn wipe_string(s: &mut String) {
    // SAFETY: zeroing bytes inside a `String` leaves valid UTF-8 (all NULs) before `clear()`.
    unsafe {
        for b in s.as_bytes_mut() {
            core::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Welcome,
    Install,
    Locale,
    Timezone,
    Network,
    Account,
    Finish,
}

impl Step {
    fn index(self, installed_mode: bool) -> usize {
        if installed_mode {
            match self {
                Self::Locale => 0,
                Self::Timezone => 1,
                Self::Network => 2,
                Self::Account => 3,
                _ => 0,
            }
        } else {
            match self {
                Self::Install => 0,
                Self::Locale => 1,
                Self::Timezone => 2,
                Self::Network => 3,
                Self::Account => 4,
                Self::Finish => 5,
                Self::Welcome => 0,
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NetChoice {
    Skip,
    Dhcp,
    Static,
}

#[derive(Clone)]
enum Msg {
    StartInstall,
    TryLive,
    RefreshDisks,
    SelectDisk(usize),
    SelectPart(u32),
    SelectMode(u8),
    ToggleConfirmDelete,
    DeleteSelectedPart,
    ToggleConfirmWipe,
    PreviewPlan,
    RunInstall,
    SelectLang(usize),
    SelectKbd(usize),
    KbdTest(String),
    TzFilter(String),
    SelectTz(usize),
    SelectNet(NetChoice),
    NetIp(String),
    NetMask(String),
    NetGw(String),
    NetDns(String),
    NetDns2(String),
    PresetDns(&'static str, &'static str),
    UserName(String),
    DisplayName(String),
    Passphrase(String),
    PassConfirm(String),
    ToggleOperator,
    Back,
    Next,
    SkipAccount,
    CompleteSetup,
    RebootNow,
}

struct InstallJob {
    disk: String,
    handle: JoinHandle<Result<String, String>>,
    ticks: u32,
}

struct SetupApp {
    installed_mode: bool,
    step: Step,

    // Disk installer state (live mode)
    install_ep: Handle,
    disks: Vec<DiskSummary>,
    sel_disk: usize,
    sel_part: Option<u32>,
    mode: u8,
    confirm_delete: bool,
    confirm_wipe: bool,
    plan_text: String,
    plan_ok: bool,
    install_job: Option<InstallJob>,
    installed_disk: Option<String>,
    install_summary: String,

    // Locale, keyboard & timezone state
    lang_idx: usize,
    kbd_idx: usize,
    kbd_test: String,
    tz_idx: usize,
    tz_filter: String,

    // Network state
    net_choice: NetChoice,
    net_ip: String,
    net_mask: String,
    net_gw: String,
    net_dns: String,
    net_dns2: String,
    net_status: Option<NetStatus>,

    // Account state
    username: String,
    display_name: String,
    passphrase: String,
    pass_confirm: String,
    is_operator: bool,

    // General & capabilities
    status: String,
    status_tone: Tone,
    done: bool,
    rebooting: bool,
    awmi_admin: Handle,
    id_admin: Handle,
    net_st_ep: Handle,
    net_ctl_ep: Handle,
    power_mgr: Handle,
}

fn config_is_writable() -> bool {
    let ns = Namespace::get();
    let Some((dir, _)) = ns.resolve(b"/config") else {
        return false;
    };
    let d = fp::Node::from(dir);
    let writable = d.stat().is_ok_and(|st| (st.rights & fp::R_WRITE) != 0);
    let _ = d.into_handle();
    writable
}

fn load_oobe_config() -> OobeConfig {
    let ns = Namespace::get();
    let Some((dir, _)) = ns.resolve(b"/config") else {
        return OobeConfig::default();
    };
    let d = fp::Node::from(dir);
    let parsed = (|| {
        let (f, _, size) = d.open(b"oobe.toml", 0, fp::R_READ).ok()?;
        let size = usize::try_from(size).ok()?;
        if size == 0 || size > 16 * 1024 {
            return None;
        }
        let mut buf = alloc::vec![0u8; size];
        let n = f.read(0, &mut buf).ok()?;
        OobeConfig::from_toml(&buf[..n]).ok()
    })();
    let _ = d.into_handle();
    parsed.unwrap_or_default()
}

fn save_oobe_config_local(cfg: &OobeConfig) -> Result<(), i64> {
    let ns = Namespace::get();
    let Some((dir, _)) = ns.resolve(b"/config") else {
        return Err(fp::ERR_NOT_FOUND);
    };
    let d = fp::Node::from(dir);
    let res = (|| {
        let text = cfg.to_toml();
        let (f, _, _) = d.open(b"oobe.toml", fp::O_CREATE | fp::O_TRUNCATE, fp::R_READ | fp::R_WRITE)?;
        f.write(0, text.as_bytes())?;
        drop(f);
        let _ = d.sync();
        Ok(())
    })();
    let _ = d.into_handle();
    res
}

impl SetupApp {
    fn new() -> Self {
        let installed_mode = config_is_writable();
        let cfg = load_oobe_config();
        let lang_idx = LANGUAGES.iter().position(|(c, _)| *c == cfg.language).unwrap_or(0);
        let kbd_idx = KEYBOARDS.iter().position(|(c, _)| *c == cfg.keyboard).unwrap_or(0);
        let tz_idx = TIMEZONES.iter().position(|(z, _)| *z == cfg.timezone).unwrap_or(0);
        let net_st_ep = net::status_endpoint();
        let net_ctl_ep = net::control_endpoint();
        let net_status = if net_st_ep != 0 { net::status(net_st_ep).ok() } else { None };
        let install_ep = install::admin_endpoint();
        let awmi_admin = awmi::admin_endpoint();
        let id_admin = identity::admin_endpoint();
        let power_mgr = libd::startup_handle(tool::TAG_MANAGER);
        let mut app = Self {
            installed_mode,
            step: if installed_mode { Step::Locale } else { Step::Welcome },
            install_ep,
            disks: Vec::new(),
            sel_disk: 0,
            sel_part: None,
            mode: MODE_DUAL_BOOT,
            confirm_delete: false,
            confirm_wipe: false,
            plan_text: String::new(),
            plan_ok: false,
            install_job: None,
            installed_disk: None,
            install_summary: String::new(),
            lang_idx,
            kbd_idx,
            kbd_test: String::new(),
            tz_idx,
            tz_filter: String::new(),
            net_choice: NetChoice::Skip,
            net_ip: String::new(),
            net_mask: String::from("255.255.255.0"),
            net_gw: String::new(),
            net_dns: String::from("1.1.1.1"),
            net_dns2: String::new(),
            net_status,
            username: String::new(),
            display_name: String::new(),
            passphrase: String::new(),
            pass_confirm: String::new(),
            is_operator: true,
            status: String::new(),
            status_tone: Tone::Muted,
            done: false,
            rebooting: false,
            awmi_admin,
            id_admin,
            net_st_ep,
            net_ctl_ep,
            power_mgr,
        };
        if !installed_mode {
            app.refresh_disks();
        }
        app
    }

    fn set_status(&mut self, msg: String, tone: Tone) {
        self.status = msg;
        self.status_tone = tone;
    }

    fn lang(&self) -> Language {
        Language::from_id(self.lang_idx as u8)
    }

    fn kbd(&self) -> KeyboardLayout {
        KeyboardLayout::from_id(self.kbd_idx as u8)
    }

    fn l10n(&self) -> &'static L10n {
        L10n::for_lang(self.lang())
    }

    fn apply_locale_live(&self) {
        if self.awmi_admin != 0 {
            let tz_min = timezone_offset_minutes(TIMEZONES[self.tz_idx].0) as i16;
            let _ = awmi::set_locale(self.awmi_admin, self.lang().id(), self.kbd().id(), tz_min);
        }
    }

    fn selected_disk(&self) -> Option<&DiskSummary> {
        self.disks.get(self.sel_disk)
    }

    fn auto_pick_mode(&mut self) {
        self.confirm_wipe = false;
        self.confirm_delete = false;
        self.sel_part = None;
        if let Some(d) = self.selected_disk() {
            self.mode = if d.is_blank() { MODE_WHOLE_DISK } else { MODE_DUAL_BOOT };
        }
    }

    fn refresh_disks(&mut self) {
        self.disks.clear();
        if self.install_ep == 0 {
            return;
        }
        let mut buf = [DiskSummary::default(); MAX_DISKS];
        match install::list_disks(self.install_ep, &mut buf) {
            Ok(n) => {
                self.disks.extend_from_slice(&buf[..n]);
                if self.sel_disk >= self.disks.len()
                    || self.disks[self.sel_disk].is_live_boot()
                    || self.disks[self.sel_disk].is_optical()
                {
                    if let Some(i) = self.disks.iter().position(|d| !d.is_live_boot() && !d.is_optical()) {
                        self.sel_disk = i;
                    } else {
                        self.sel_disk = 0;
                    }
                }
                self.auto_pick_mode();
                self.refresh_plan();
            }
            Err(e) => {
                self.set_status(format!("Failed to list disks: {}", sys::status(e)), Tone::Danger);
            }
        }
    }

    fn refresh_plan(&mut self) {
        self.plan_text.clear();
        self.plan_ok = false;
        if self.install_ep == 0 {
            self.plan_text = String::from("storage:admin permission not granted (Operator identity required).");
            return;
        }
        let Some(d) = self.selected_disk() else {
            self.plan_text = String::from("No target disks detected.");
            return;
        };
        if d.is_live_boot() {
            self.plan_text = String::from("This disk is the active live boot media and cannot be overwritten.");
            return;
        }
        if d.is_optical() {
            self.plan_text = String::from("Optical CD-ROM media is read-only.");
            return;
        }
        let disk_name = String::from(d.name_str());
        let mut out = [0u8; 4096];
        match install::plan(self.install_ep, &disk_name, self.mode, self.confirm_wipe, &mut out) {
            Ok(n) => {
                self.plan_text = String::from_utf8_lossy(&out[..n]).into_owned();
                self.plan_ok = true;
            }
            Err((e, n)) => {
                self.plan_text = if n > 0 {
                    String::from_utf8_lossy(&out[..n]).into_owned()
                } else {
                    format!("Plan unavailable: {}", sys::status(e))
                };
                self.plan_ok = false;
            }
        }
    }

    fn build_oobe_config(&self, skipped: bool) -> OobeConfig {
        let net_mode = match self.net_choice {
            NetChoice::Skip => "skip",
            NetChoice::Dhcp => "dhcp",
            NetChoice::Static => "static",
        };
        OobeConfig {
            completed: true,
            skipped,
            language: String::from(LANGUAGES[self.lang_idx].0),
            keyboard: String::from(KEYBOARDS[self.kbd_idx].0),
            timezone: String::from(TIMEZONES[self.tz_idx].0),
            net_mode: String::from(net_mode),
            net_ip: self.net_ip.clone(),
            net_mask: self.net_mask.clone(),
            net_gw: self.net_gw.clone(),
            net_dns1: self.net_dns.clone(),
            net_dns2: self.net_dns2.clone(),
        }
    }

    fn build_net_settings(&self) -> Result<Option<NetworkSettings>, String> {
        if self.net_choice == NetChoice::Skip {
            return Ok(None);
        }
        let dns1 = if self.net_dns.trim().is_empty() {
            [0; 4]
        } else {
            parse_ipv4(&self.net_dns).ok_or_else(|| String::from("Invalid Primary DNS IPv4 address"))?
        };
        let dns2 = if self.net_dns2.trim().is_empty() {
            [0; 4]
        } else {
            parse_ipv4(&self.net_dns2).ok_or_else(|| String::from("Invalid Secondary DNS IPv4 address"))?
        };
        let cfg = match self.net_choice {
            NetChoice::Dhcp => NetworkSettings {
                dhcp: true,
                ip: [0; 4],
                netmask: [0; 4],
                gateway: [0; 4],
                dns1,
                dns2,
                dns_port: 53,
                dns_fallback: true,
            },
            NetChoice::Static => {
                let ip = parse_ipv4(&self.net_ip)
                    .filter(|&a| a != [0; 4])
                    .ok_or_else(|| String::from("Static IPv4 address is required"))?;
                let netmask = parse_ipv4(&self.net_mask)
                    .filter(|&m| m != [0; 4])
                    .ok_or_else(|| String::from("Invalid subnet mask"))?;
                let gateway = if self.net_gw.trim().is_empty() {
                    [0; 4]
                } else {
                    parse_ipv4(&self.net_gw).ok_or_else(|| String::from("Invalid gateway IPv4"))?
                };
                NetworkSettings {
                    dhcp: false,
                    ip,
                    netmask,
                    gateway,
                    dns1,
                    dns2,
                    dns_port: 53,
                    dns_fallback: true,
                }
            }
            NetChoice::Skip => return Ok(None),
        };
        Ok(Some(cfg))
    }

    fn apply_network(&mut self) -> Result<Option<NetworkSettings>, String> {
        let Some(ns) = self.build_net_settings()? else {
            return Ok(None);
        };
        if self.net_ctl_ep != 0 {
            let cfg = NetConfig {
                dhcp: ns.dhcp,
                ip: ns.ip,
                netmask: ns.netmask,
                gateway: ns.gateway,
                dns1: ns.dns1,
                dns2: ns.dns2,
                dns_port: ns.dns_port,
                dns_fallback: ns.dns_fallback,
            };
            net::set_config(self.net_ctl_ep, &cfg)
                .map_err(|e| format!("Network setup failed: {}", sys::status(e)))?;
        }
        Ok(Some(ns))
    }

    fn apply_account(&mut self, skip_create: bool) -> Result<String, String> {
        let uname = if skip_create { "" } else { self.username.trim() };

        // Validate inputs BEFORE wiping the passphrase so validation failures let the user fix typos cleanly.
        if !skip_create {
            if uname.eq_ignore_ascii_case("root") {
                return Err(String::from("Refused: D-OS has no root user. Choose a personal account name."));
            }
            if !self.passphrase.is_empty() && self.passphrase != self.pass_confirm {
                return Err(String::from("Passphrases do not match."));
            }
            if !uname.is_empty() && self.id_admin == 0 {
                return Err(String::from("identity:admin permission not granted."));
            }
        }

        let mut pass = self.passphrase.as_bytes().to_vec();
        wipe_string(&mut self.passphrase);
        wipe_string(&mut self.pass_confirm);
        let wipe = |buf: &mut Vec<u8>| {
            for b in buf.iter_mut() {
                // SAFETY: valid mutable reference to zeroize passphrase bytes.
                unsafe { core::ptr::write_volatile(b, 0) };
            }
            core::hint::black_box(&*buf);
        };

        let enable_boot_login = |id_admin: Handle| {
            if id_admin != 0 {
                let pol = identity::policy(id_admin).unwrap_or_default();
                let _ = identity::set_policy(id_admin, pol.idle_timeout_secs, pol.lock_on_sleep, true);
            }
        };

        if uname.is_empty() {
            if !skip_create && !pass.is_empty() && self.id_admin != 0 {
                let res = identity::enroll(self.id_admin, 0, &pass);
                wipe(&mut pass);
                res.map_err(|e| format!("Passphrase enrollment failed: {}", sys::status(e)))?;
            } else {
                wipe(&mut pass);
            }
            enable_boot_login(self.id_admin);
            return Ok(String::new());
        }
        let disp = if self.display_name.trim().is_empty() { uname } else { self.display_name.trim() };
        let role = if self.is_operator { identity::ROLE_OPERATOR } else { identity::ROLE_STANDARD };
        let uid = match identity::create(self.id_admin, uname, disp, role) {
            Ok(id) => id,
            Err(e) => {
                wipe(&mut pass);
                return Err(format!("Could not create account '{}': {}", uname, sys::status(e)));
            }
        };
        if !pass.is_empty() {
            let res = identity::enroll(self.id_admin, uid, &pass);
            if let Err(e) = res {
                wipe(&mut pass);
                return Err(format!("Passphrase enrollment failed: {}", sys::status(e)));
            }
            let _ = identity::switch_user(self.id_admin, uname, &pass);
            wipe(&mut pass);
        } else {
            let _ = identity::switch_user(self.id_admin, uname, b"");
        }
        enable_boot_login(self.id_admin);
        Ok(String::from(uname))
    }

    fn finalize_setup(&mut self, skip_account: bool) {
        self.apply_locale_live();
        let net_settings = match self.apply_network() {
            Ok(ns) => ns,
            Err(e) => {
                self.set_status(e, Tone::Danger);
                return;
            }
        };
        let extra_user = match self.apply_account(skip_account) {
            Ok(u) => u,
            Err(e) => {
                self.set_status(e, Tone::Danger);
                return;
            }
        };
        let oobe_cfg = self.build_oobe_config(false);
        let oobe_toml = oobe_cfg.to_toml();

        if let Some(target_disk) = self.installed_disk.clone() {
            let net_toml = net_settings.map_or_else(String::new, |ns| ns.to_toml());
            let mut id_buf = [0u8; 8192];
            let id_toml = if self.id_admin != 0 {
                match identity::export_store(self.id_admin, &mut id_buf) {
                    Ok(n) => String::from_utf8_lossy(&id_buf[..n]).into_owned(),
                    Err(_) => String::new(),
                }
            } else {
                String::new()
            };
            if let Err(e) = install::commit_oobe(
                self.install_ep,
                &target_disk,
                &oobe_toml,
                &net_toml,
                &id_toml,
                &extra_user,
            ) {
                self.set_status(format!("Failed to save setup onto {}: {}", target_disk, sys::status(e)), Tone::Danger);
                return;
            }
            println!(
                "oobe: unified setup committed to {} (lang={}, kbd={}, tz={}, net={}, account={})",
                target_disk,
                oobe_cfg.language,
                oobe_cfg.keyboard,
                oobe_cfg.timezone,
                oobe_cfg.net_mode,
                if extra_user.is_empty() { "default" } else { &extra_user }
            );
            self.set_status(String::new(), Tone::Ok);
            self.step = Step::Finish;
        } else {
            match save_oobe_config_local(&oobe_cfg) {
                Ok(()) => {
                    println!(
                        "oobe: first-boot setup completed (lang={}, kbd={}, tz={}, net={})",
                        oobe_cfg.language, oobe_cfg.keyboard, oobe_cfg.timezone, oobe_cfg.net_mode
                    );
                    self.done = true;
                }
                Err(e) => {
                    self.set_status(format!("Could not save setup state: {}", fp::message(e)), Tone::Danger);
                }
            }
        }
    }

    fn trigger_reboot(&mut self) {
        if self.power_mgr == 0 {
            self.set_status(String::from("Please reboot manually (or run 'power restart' in Terminal)."), Tone::Muted);
            return;
        }
        self.rebooting = true;
        self.set_status(String::from("Syncing disks and restarting..."), Tone::Ok);
        let mut req = [0u8; HEADER];
        Header { txid: 0, op: svc::MGR_POWER, status: 0, a: sys::POWER_REBOOT, b: 0 }.put(&mut req);
        let mut rep = [0u8; HEADER + 64];
        if let Err(e) = sys::channel_call(self.power_mgr, &req, &mut rep, 10_000_000_000) {
            self.rebooting = false;
            self.set_status(format!("Reboot request failed: {}", sys::status(e)), Tone::Danger);
        }
    }

    fn view_stepper(&self) -> Node<Msg> {
        let cur = self.step.index(self.installed_mode);
        let labels: &[&str] = if self.installed_mode {
            &["1. Locale", "2. Timezone", "3. Network", "4. Account"]
        } else {
            &["1. Disk", "2. Locale", "3. Timezone", "4. Network", "5. Account", "6. Finish"]
        };
        let mut pills: Vec<Node<Msg>> = Vec::new();
        for (i, &lbl) in labels.iter().enumerate() {
            let tone = if i < cur {
                Tone::Ok
            } else if i == cur {
                Tone::Accent
            } else {
                Tone::Muted
            };
            pills.push(badge(lbl, tone));
        }
        let pct = (((cur + 1) * 1000) / labels.len()).min(1000) as u16;
        column([
            row(pills).gap(6),
            progress(pct).width(Length::Fill),
        ])
        .gap(6)
    }

    fn view_welcome(&self) -> Node<Msg> {
        let l = self.l10n();
        let lang_pills: Vec<Node<Msg>> = LANGUAGES
            .iter()
            .enumerate()
            .map(|(i, (code, _))| {
                let b = if i == self.lang_idx { button(*code).primary() } else { button(*code).ghost() };
                b.on_press(Msg::SelectLang(i))
            })
            .collect();

        column([
            row([heading(l.welcome_heading), spacer(), row(lang_pills).gap(6)]).gap(12),
            caption(l.welcome_subtitle),
            divider(),
            row([
                panel([
                    badge("Recommended", Tone::Accent),
                    heading(l.welcome_install_btn),
                    text(l.welcome_install_desc).wrap(),
                    spacer(),
                    button(l.welcome_install_btn).primary().on_press(Msg::StartInstall),
                ])
                .width(Length::Fill)
                .height(Length::Fill),
                panel([
                    badge("Live Session", Tone::Muted),
                    heading(l.welcome_live_btn),
                    text(l.welcome_live_desc).wrap(),
                    spacer(),
                    button(l.welcome_live_btn).on_press(Msg::TryLive),
                ])
                .width(Length::Fill)
                .height(Length::Fill),
            ])
            .gap(14)
            .height(Length::Fill),
        ])
        .padding(18)
        .gap(12)
        .width(Length::Fill)
        .height(Length::Fill)
    }

    fn view_install(&self) -> Node<Msg> {
        let l = self.l10n();
        if let Some(ref job) = self.install_job {
            let anim = ((job.ticks * 45) % 900 + 80).min(980) as u16;
            return panel([
                badge("Installing", Tone::Accent),
                heading(format!("Installing DiscreteOS onto {}...", job.disk)),
                caption("Writing system image, bootloader, and verifying checksums. Do not power off.").wrap(),
                progress(anim).width(Length::Fill),
                spacer(),
                caption("The desktop stays responsive while installation runs in the background."),
            ])
            .width(Length::Fill)
            .height(Length::Fill);
        }

        let mut disk_items: Vec<Node<Msg>> = Vec::new();
        for (i, d) in self.disks.iter().enumerate() {
            let tag = if d.is_live_boot() {
                " [Live]"
            } else if d.is_optical() {
                " [CD-ROM]"
            } else if d.is_blank() {
                " [Blank]"
            } else if d.has_gpt() {
                " [GPT]"
            } else if d.has_mbr() {
                " [MBR]"
            } else {
                ""
            };
            let title = format!("{} ({} MiB){}", d.name_str(), d.size_mib(), tag);
            disk_items.push(item(title, i == self.sel_disk).on_select(Msg::SelectDisk(i)));
        }
        if disk_items.is_empty() {
            disk_items.push(caption("No block devices detected."));
        }

        let left = panel([
            label(l.target_drives),
            caption("Live and optical media are protected."),
            divider(),
            scroll(column(disk_items).gap(4)).height(Length::Fill),
            divider(),
            button(l.refresh_drives).on_press(Msg::RefreshDisks),
        ])
        .width(Length::Px(250))
        .height(Length::Fill);

        let right = if let Some(d) = self.selected_disk() {
            let mut rows: Vec<Node<Msg>> = Vec::new();
            let tbl = if d.is_blank() {
                "Unpartitioned (blank)"
            } else if d.has_gpt() {
                "GPT"
            } else if d.has_mbr() {
                "Legacy MBR"
            } else {
                "Unknown"
            };
            rows.push(panel([
                label(format!(
                    "{} — {}",
                    d.name_str(),
                    if d.model_len > 0 { d.model_str() } else { "Block Device" }
                )),
                mono(format!(
                    "Capacity: {} MiB | Table: {} | Free: {} MiB (largest {} MiB)",
                    d.size_mib(),
                    tbl,
                    d.total_free_mib,
                    d.largest_free_mib
                )),
            ]));

            let mut part_nodes: Vec<Node<Msg>> = alloc::vec![label(format!("Existing Partitions ({})", d.part_count))];
            let parts = d.parts_slice();
            if parts.is_empty() {
                part_nodes.push(caption("No partitions on this drive."));
            } else {
                for p in parts {
                    let line = format!(
                        "#{}  {}  [{}]  {} MiB",
                        p.index,
                        if p.name_len > 0 { p.name_str() } else { "(unnamed)" },
                        p.fs_str(),
                        p.size_mib
                    );
                    part_nodes.push(item(line, self.sel_part == Some(p.index)).on_select(Msg::SelectPart(p.index)));
                }
                if !d.is_live_boot() && !d.is_optical() && d.has_gpt() {
                    part_nodes.push(divider());
                    let del_btn = if self.sel_part.is_some() && self.confirm_delete {
                        button("Delete Partition").danger().on_press(Msg::DeleteSelectedPart)
                    } else {
                        button("Delete Partition").danger()
                    };
                    part_nodes.push(
                        row([
                            toggle("Confirm partition deletion", self.confirm_delete).on_toggle(Msg::ToggleConfirmDelete),
                            spacer(),
                            del_btn,
                        ])
                        .gap(8),
                    );
                }
            }
            rows.push(panel(part_nodes));

            let dual_btn = if self.mode == MODE_DUAL_BOOT {
                button(l.mode_dual).primary()
            } else {
                button(l.mode_dual)
            }
            .on_press(Msg::SelectMode(MODE_DUAL_BOOT));
            let whole_btn = if self.mode == MODE_WHOLE_DISK {
                button(l.mode_whole).primary()
            } else {
                button(l.mode_whole)
            }
            .on_press(Msg::SelectMode(MODE_WHOLE_DISK));
            let wipe_btn = if self.mode == MODE_WIPE_DISK {
                button(l.mode_wipe).danger()
            } else {
                button(l.mode_wipe)
            }
            .on_press(Msg::SelectMode(MODE_WIPE_DISK));

            let mut mode_nodes: Vec<Node<Msg>> = alloc::vec![
                label(l.install_mode),
                row([dual_btn, whole_btn, wipe_btn]).gap(8),
            ];
            if self.mode == MODE_WIPE_DISK {
                mode_nodes.push(
                    toggle("I understand: wipe ALL existing partitions and data on this drive", self.confirm_wipe)
                        .on_toggle(Msg::ToggleConfirmWipe),
                );
            }
            rows.push(panel(mode_nodes));

            let mut plan_nodes: Vec<Node<Msg>> = alloc::vec![
                row([label(l.install_plan), spacer(), button("Re-check").ghost().on_press(Msg::PreviewPlan)]).gap(8),
            ];
            let shown = if !self.install_summary.is_empty() { &self.install_summary } else { &self.plan_text };
            for line in shown.lines() {
                plan_nodes.push(mono(line));
            }
            rows.push(panel(plan_nodes));

            let can_install = self.install_ep != 0
                && !d.is_live_boot()
                && !d.is_optical()
                && self.plan_ok
                && self.installed_disk.is_none()
                && (self.mode != MODE_WIPE_DISK || self.confirm_wipe);
            let base_btn = if self.mode == MODE_WIPE_DISK {
                button(l.wipe_and_install).danger()
            } else {
                button(l.install_now).primary()
            };
            let inst_btn = if can_install { base_btn.on_press(Msg::RunInstall) } else { base_btn };
            rows.push(row([spacer(), inst_btn]).gap(8));

            scroll(column(rows).gap(8)).width(Length::Fill).height(Length::Fill)
        } else {
            panel([caption("No target drive selected.")]).width(Length::Fill).height(Length::Fill)
        };

        row([left, right]).gap(12).height(Length::Fill)
    }

    fn view_locale(&self) -> Node<Msg> {
        let l = self.l10n();
        let lang_items: Vec<Node<Msg>> = LANGUAGES
            .iter()
            .enumerate()
            .map(|(i, (code, name))| item(format!("{} ({})", name, code), i == self.lang_idx).on_select(Msg::SelectLang(i)))
            .collect();
        let kbd_items: Vec<Node<Msg>> = KEYBOARDS
            .iter()
            .enumerate()
            .map(|(i, (code, name))| item(format!("{} ({})", name, code), i == self.kbd_idx).on_select(Msg::SelectKbd(i)))
            .collect();

        column([
            row([
                panel([label(l.lang_label), divider(), scroll(column(lang_items).gap(4)).height(Length::Fill)])
                    .width(Length::Fill)
                    .height(Length::Fill),
                panel([label(l.kbd_label), divider(), scroll(column(kbd_items).gap(4)).height(Length::Fill)])
                    .width(Length::Fill)
                    .height(Length::Fill),
            ])
            .gap(12)
            .height(Length::Fill),
            panel([
                row([label(l.kbd_test_label), spacer(), caption(self.kbd().sample_hint())]).gap(8),
                input(&self.kbd_test)
                    .placeholder(l.kbd_test_placeholder)
                    .width(Length::Fill)
                    .on_change(Msg::KbdTest),
            ]),
        ])
        .gap(10)
        .height(Length::Fill)
    }

    fn view_timezone(&self) -> Node<Msg> {
        let l = self.l10n();
        let q = self.tz_filter.trim().to_ascii_lowercase();
        let tz_items: Vec<Node<Msg>> = TIMEZONES
            .iter()
            .enumerate()
            .filter(|(_, (id, tz_label))| {
                q.is_empty() || id.to_ascii_lowercase().contains(&q) || tz_label.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, (id, tz_label))| item(*tz_label, i == self.tz_idx).detail(*id).on_select(Msg::SelectTz(i)))
            .collect();
        panel([
            row([
                label(l.tz_heading),
                spacer(),
                input(&self.tz_filter)
                    .placeholder("Filter city or UTC offset...")
                    .width(Length::Px(230))
                    .on_change(Msg::TzFilter),
            ])
            .gap(8),
            caption(l.tz_caption),
            divider(),
            scroll(column(tz_items).gap(4)).height(Length::Fill),
        ])
        .width(Length::Fill)
        .height(Length::Fill)
    }

    fn view_network(&self) -> Node<Msg> {
        let l = self.l10n();
        let mut nodes: Vec<Node<Msg>> = alloc::vec![
            label(l.net_heading),
            caption(l.net_caption),
            row([
                if self.net_choice == NetChoice::Skip { button(l.net_skip).primary() } else { button(l.net_skip) }
                    .on_press(Msg::SelectNet(NetChoice::Skip)),
                if self.net_choice == NetChoice::Dhcp { button(l.net_dhcp).primary() } else { button(l.net_dhcp) }
                    .on_press(Msg::SelectNet(NetChoice::Dhcp)),
                if self.net_choice == NetChoice::Static { button(l.net_static).primary() } else { button(l.net_static) }
                    .on_press(Msg::SelectNet(NetChoice::Static)),
            ])
            .gap(8),
        ];
        if let Some(st) = self.net_status {
            nodes.push(mono(format!(
                "Interface: {} | IPv4: {}.{}.{}.{}",
                if st.name_len > 0 { st.name_str() } else { "none" },
                st.ip[0], st.ip[1], st.ip[2], st.ip[3]
            )));
        }
        if self.net_choice == NetChoice::Static {
            nodes.push(divider());
            nodes.push(row([caption("IPv4 Address").width(Length::Px(130)), input(&self.net_ip).placeholder("192.168.1.50").width(Length::Fill).on_change(Msg::NetIp)]).gap(8));
            nodes.push(row([caption("Subnet Mask").width(Length::Px(130)), input(&self.net_mask).placeholder("255.255.255.0").width(Length::Fill).on_change(Msg::NetMask)]).gap(8));
            nodes.push(row([caption("Gateway").width(Length::Px(130)), input(&self.net_gw).placeholder("192.168.1.1").width(Length::Fill).on_change(Msg::NetGw)]).gap(8));
        }
        if self.net_choice != NetChoice::Skip {
            nodes.push(divider());
            nodes.push(row([caption("Primary DNS").width(Length::Px(130)), input(&self.net_dns).placeholder("1.1.1.1").width(Length::Fill).on_change(Msg::NetDns)]).gap(8));
            nodes.push(row([caption("Secondary DNS").width(Length::Px(130)), input(&self.net_dns2).placeholder("optional, e.g. 1.0.0.1").width(Length::Fill).on_change(Msg::NetDns2)]).gap(8));
            nodes.push(
                row([
                    caption("DNS Presets:").width(Length::Px(130)),
                    button("Cloudflare").ghost().on_press(Msg::PresetDns("1.1.1.1", "1.0.0.1")),
                    button("Google").ghost().on_press(Msg::PresetDns("8.8.8.8", "8.8.4.4")),
                    button("Quad9").ghost().on_press(Msg::PresetDns("9.9.9.9", "149.112.112.112")),
                ])
                .gap(6),
            );
        }
        panel(nodes).width(Length::Fill).height(Length::Fill)
    }

    fn view_account(&self) -> Node<Msg> {
        let l = self.l10n();
        panel([
            label(l.acct_heading),
            caption(l.acct_caption),
            caption(l.acct_optional_hint),
            divider(),
            row([caption(l.acct_username).width(Length::Px(145)), input(&self.username).placeholder("e.g. alice (lowercase, no 'root')").width(Length::Fill).on_change(Msg::UserName)]).gap(8),
            row([caption(l.acct_display).width(Length::Px(145)), input(&self.display_name).placeholder("e.g. Alice").width(Length::Fill).on_change(Msg::DisplayName)]).gap(8),
            row([caption(l.acct_passphrase).width(Length::Px(145)), input(&self.passphrase).secret().placeholder("Optional — sealed by TPM 2.0 SRK or software AEAD").width(Length::Fill).on_change(Msg::Passphrase)]).gap(8),
            row([caption("Confirm Passphrase").width(Length::Px(145)), input(&self.pass_confirm).secret().placeholder("Re-enter passphrase to confirm").width(Length::Fill).on_change(Msg::PassConfirm)]).gap(8),
            toggle(l.acct_operator, self.is_operator).on_toggle(Msg::ToggleOperator),
        ])
        .width(Length::Fill)
        .height(Length::Fill)
    }

    fn view_finish(&self) -> Node<Msg> {
        let l = self.l10n();
        let disk = self.installed_disk.as_deref().unwrap_or("target disk");
        let reboot_btn = if self.rebooting {
            button(l.reboot_now).primary()
        } else {
            button(l.reboot_now).primary().on_press(Msg::RebootNow)
        };
        panel([
            badge("Ready to Boot", Tone::Ok),
            heading(l.finish_heading),
            divider(),
            text(l.finish_unplug).wrap(),
            caption(l.finish_login_note).wrap(),
            mono(format!(
                "Installed disk: {} | Language: {} | Keyboard: {} | Timezone: {}",
                disk,
                LANGUAGES[self.lang_idx].0,
                KEYBOARDS[self.kbd_idx].0,
                TIMEZONES[self.tz_idx].0
            )),
            spacer(),
            row([text(&self.status).tone(self.status_tone), spacer(), reboot_btn]).gap(8),
        ])
        .width(Length::Fill)
        .height(Length::Fill)
    }
}

impl App for SetupApp {
    type Msg = Msg;

    fn title(&self) -> &str {
        self.l10n().app_title
    }

    fn size(&self) -> (u32, u32) {
        (900, 640)
    }

    fn should_exit(&self) -> bool {
        self.done
    }

    fn tick(&mut self) -> bool {
        let Some(job) = self.install_job.as_mut() else {
            return false;
        };
        job.ticks = job.ticks.saturating_add(1);
        if !job.handle.is_finished() {
            return true;
        }
        let Some(done_job) = self.install_job.take() else {
            return true;
        };
        match done_job.handle.join() {
            Ok(Ok(summary)) => {
                println!("oobe: {}", summary);
                self.install_summary = summary;
                self.installed_disk = Some(done_job.disk);
                self.set_status(String::from("Installed & verified! Proceed to Language & Keyboard."), Tone::Ok);
                self.step = Step::Locale;
            }
            Ok(Err(err_msg)) => {
                println!("oobe: install error: {}", err_msg);
                self.set_status(err_msg, Tone::Danger);
            }
            Err(code) => {
                let msg = format!("Installer worker exited unexpectedly (code {})", code);
                println!("oobe: {}", msg);
                self.set_status(msg, Tone::Danger);
            }
        }
        true
    }

    fn view(&self) -> Node<Msg> {
        if self.step == Step::Welcome {
            return self.view_welcome();
        }
        let l = self.l10n();
        let step_title = match self.step {
            Step::Welcome => l.welcome_heading,
            Step::Install => l.step_install,
            Step::Locale => l.step_locale,
            Step::Timezone => l.step_timezone,
            Step::Network => l.step_network,
            Step::Account => l.step_account,
            Step::Finish => l.step_finish,
        };
        let body = match self.step {
            Step::Welcome => unreachable!(),
            Step::Install => self.view_install(),
            Step::Locale => self.view_locale(),
            Step::Timezone => self.view_timezone(),
            Step::Network => self.view_network(),
            Step::Account => self.view_account(),
            Step::Finish => self.view_finish(),
        };

        if self.step == Step::Finish {
            return column([
                row([heading(l.app_title), spacer(), caption(step_title)]).gap(12),
                self.view_stepper(),
                divider(),
                body,
            ])
            .padding(16)
            .gap(10)
            .width(Length::Fill)
            .height(Length::Fill);
        }

        let busy = self.install_job.is_some();
        let can_back = !busy
            && match self.step {
                Step::Install => !self.installed_mode && self.installed_disk.is_none(),
                Step::Locale => !self.installed_mode && self.installed_disk.is_none(),
                Step::Timezone | Step::Network | Step::Account => true,
                _ => false,
            };
        let back_btn = if can_back {
            button(l.back).on_press(Msg::Back)
        } else {
            button(l.back)
        };

        let nav_right: Node<Msg> = match self.step {
            Step::Install => {
                if !busy && self.installed_disk.is_some() {
                    button(l.next).primary().on_press(Msg::Next)
                } else {
                    button(l.next).primary()
                }
            }
            Step::Account => row([
                button(l.skip_for_now).on_press(Msg::SkipAccount),
                button(l.apply_and_finish).primary().on_press(Msg::CompleteSetup),
            ])
            .gap(8),
            _ => button(l.next).primary().on_press(Msg::Next),
        };

        column([
            row([heading(l.app_title), spacer(), caption(step_title)]).gap(12),
            self.view_stepper(),
            divider(),
            body,
            divider(),
            row([
                back_btn,
                text(&self.status).tone(self.status_tone),
                spacer(),
                nav_right,
            ])
            .gap(8),
        ])
        .padding(14)
        .gap(10)
        .width(Length::Fill)
        .height(Length::Fill)
    }

    fn update(&mut self, msg: Msg) {
        if self.install_job.is_some() {
            return;
        }
        match msg {
            Msg::StartInstall => {
                self.step = Step::Install;
                self.refresh_disks();
            }
            Msg::TryLive => {
                self.done = true;
            }
            Msg::RefreshDisks => {
                self.set_status(String::from("Refreshed drive list."), Tone::Muted);
                self.refresh_disks();
            }
            Msg::SelectDisk(i) => {
                if i < self.disks.len() && self.installed_disk.is_none() {
                    self.sel_disk = i;
                    self.auto_pick_mode();
                    self.refresh_plan();
                }
            }
            Msg::SelectPart(idx) => {
                self.sel_part = Some(idx);
                self.confirm_delete = false;
            }
            Msg::SelectMode(m) => {
                if self.installed_disk.is_none() {
                    self.mode = m;
                    self.confirm_wipe = false;
                    self.refresh_plan();
                }
            }
            Msg::ToggleConfirmDelete => self.confirm_delete = !self.confirm_delete,
            Msg::DeleteSelectedPart => {
                if !self.confirm_delete {
                    return;
                }
                let (Some(d), Some(pidx)) = (self.selected_disk(), self.sel_part) else {
                    return;
                };
                let dname = String::from(d.name_str());
                let mut out = [0u8; 4096];
                match install::delete_part(self.install_ep, &dname, pidx, true, &mut out) {
                    Ok(n) => {
                        self.set_status(String::from_utf8_lossy(&out[..n]).into_owned(), Tone::Ok);
                        self.confirm_delete = false;
                        self.sel_part = None;
                        self.refresh_disks();
                    }
                    Err((e, n)) => {
                        let msg = if n > 0 {
                            String::from_utf8_lossy(&out[..n]).into_owned()
                        } else {
                            format!("Delete partition failed: {}", sys::status(e))
                        };
                        self.set_status(msg, Tone::Danger);
                    }
                }
            }
            Msg::ToggleConfirmWipe => {
                self.confirm_wipe = !self.confirm_wipe;
                self.refresh_plan();
            }
            Msg::PreviewPlan => self.refresh_plan(),
            Msg::RunInstall => {
                let Some(d) = self.selected_disk() else { return };
                let dname = String::from(d.name_str());
                let ep = self.install_ep;
                let mode = self.mode;
                let wipe = self.confirm_wipe;
                let worker_disk = dname.clone();
                println!("oobe: starting install to {} (mode={})", dname, mode);
                self.set_status(format!("Installing DiscreteOS to {}...", dname), Tone::Accent);
                match ThreadBuilder::new().stack_size(128 * 1024).spawn(move || {
                    let mut out = [0u8; 4096];
                    match install::execute(ep, &worker_disk, mode, wipe, &mut out) {
                        Ok(n) => Ok(String::from_utf8_lossy(&out[..n]).into_owned()),
                        Err((e, n)) => Err(if n > 0 {
                            String::from_utf8_lossy(&out[..n]).into_owned()
                        } else {
                            format!("Install failed: {}", sys::status(e))
                        }),
                    }
                }) {
                    Ok(handle) => {
                        self.install_job = Some(InstallJob { disk: dname, handle, ticks: 0 });
                    }
                    Err(e) => {
                        self.set_status(format!("Could not start installer worker: {}", sys::status(e)), Tone::Danger);
                    }
                }
            }
            Msg::SelectLang(i) => {
                self.lang_idx = i.min(LANGUAGES.len() - 1);
                self.kbd_idx = self.lang().default_keyboard().id() as usize;
                self.apply_locale_live();
            }
            Msg::SelectKbd(i) => {
                self.kbd_idx = i.min(KEYBOARDS.len() - 1);
                self.apply_locale_live();
            }
            Msg::KbdTest(s) => self.kbd_test = s,
            Msg::TzFilter(s) => self.tz_filter = s,
            Msg::SelectTz(i) => {
                self.tz_idx = i.min(TIMEZONES.len() - 1);
                self.apply_locale_live();
            }
            Msg::SelectNet(c) => {
                self.net_choice = c;
                if self.net_st_ep != 0 {
                    self.net_status = net::status(self.net_st_ep).ok();
                }
            }
            Msg::NetIp(s) => self.net_ip = s,
            Msg::NetMask(s) => self.net_mask = s,
            Msg::NetGw(s) => self.net_gw = s,
            Msg::NetDns(s) => self.net_dns = s,
            Msg::NetDns2(s) => self.net_dns2 = s,
            Msg::PresetDns(d1, d2) => {
                self.net_dns = String::from(d1);
                self.net_dns2 = String::from(d2);
            }
            Msg::UserName(s) => self.username = s,
            Msg::DisplayName(s) => self.display_name = s,
            Msg::Passphrase(s) => self.passphrase = s,
            Msg::PassConfirm(s) => self.pass_confirm = s,
            Msg::ToggleOperator => self.is_operator = !self.is_operator,
            Msg::Back => {
                self.step = match self.step {
                    Step::Install if !self.installed_mode => Step::Welcome,
                    Step::Locale if !self.installed_mode && self.installed_disk.is_none() => Step::Install,
                    Step::Timezone => Step::Locale,
                    Step::Network => Step::Timezone,
                    Step::Account => Step::Network,
                    other => other,
                };
            }
            Msg::Next => {
                self.step = match self.step {
                    Step::Welcome => Step::Install,
                    Step::Install => Step::Locale,
                    Step::Locale => Step::Timezone,
                    Step::Timezone => Step::Network,
                    Step::Network => Step::Account,
                    other => other,
                };
            }
            Msg::SkipAccount => self.finalize_setup(true),
            Msg::CompleteSetup => self.finalize_setup(false),
            Msg::RebootNow => self.trigger_reboot(),
        }
    }

    fn on_key(&mut self, k: u32) -> bool {
        if self.step == Step::Welcome
            && (k & libd::proto::key::RELEASE) == 0
            && (k & libd::proto::key::MASK) == 0x1B
        {
            self.done = true;
            return true;
        }
        false
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "oobe") } {
        return 1;
    }
    run_app("oobe", SetupApp::new(), 250)
}
