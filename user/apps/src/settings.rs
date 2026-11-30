//! D-OS System Settings (`settings.dapp`).
//!
//! Seven sections covering every desktop, hardware, locale, identity, and application control:
//! 1. Display: adapter list, resolution/Hz mode switching with live 12s revert countdown, VRR,
//!    HDR10, and per-output scale via `awmi.admin` (`OP_SET_DISPLAY`).
//! 2. Personalization & Appearance: 4 WCAG themes, 6 accent palettes, 4 procedural backdrops,
//!    window snapping gaps, compact/auto-hide dock, text scale (100-200%), Reduce Motion.
//! 3. Language, Keyboard & Time: live language, keyboard layout (with test box), and timezone.
//! 4. Audio: device routing, output volume slider, mute toggle, microphone capture gate.
//! 5. Network: live link, IPv4, gateway, DNS, presets, and live packet counters.
//! 6. Identity & Lock: user list, active identity, TPM 2.0 / software sealing badge, passphrase
//!    enrollment with confirmation, idle timeout, sleep/boot lock policy, Lock Now, Create User.
//! 7. Apps & Permissions: list verified `.dapp` bundles, launch, pin, and toggle/revoke permissions.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use dosapp::Permission;
use dosaudio::route::DeviceKind;
use dosawmi::{AccentId, BackdropStyle, ThemeId, UiSettings, WindowGaps};
use dosid::{KEYBOARDS, KeyboardLayout, LANGUAGES, Language, TIMEZONES, timezone_offset_minutes};
use dosui::{
    Length, Node, Tone, badge, button, caption, column, divider, heading, input, item, label,
    mono, panel, row, scroll, slider, spacer, text, toggle,
};
use libd::appmgr::{self, AppInfo, DECISION_DENIED, DECISION_GRANTED, MAX_APPS};
use libd::audio::{self, DeviceEntry};
use libd::awmi;
use libd::gpu::{self, AdapterInfo, KmsResourcesWire, ModeEntry};
use libd::identity::{self, IdentityInfo, LockPolicyInfo};
use libd::net::{self, NetConfig, NetStatus};
use libd::proto::key as pkey;
use libd::sys::{self, Handle};
use libd::Startup;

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

fn fmt_ipv4(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Display,
    Appearance,
    Locale,
    Audio,
    Network,
    Identity,
    Apps,
}

impl Tab {
    fn label(self) -> &'static str {
        match self {
            Self::Display => "Display",
            Self::Appearance => "Appearance",
            Self::Locale => "Language & Time",
            Self::Audio => "Audio",
            Self::Network => "Network",
            Self::Identity => "Identity & Lock",
            Self::Apps => "Apps & Permissions",
        }
    }
}

#[derive(Clone)]
enum Msg {
    SelectTab(Tab),
    Refresh,
    // Display
    SelectAdapter(usize),
    SetMode(usize),
    ConfirmMode(bool),
    ToggleVrr,
    ToggleHdr,
    SetOutputScale(u16),
    // Personalization & Appearance
    SetTheme(ThemeId),
    SetAccent(AccentId),
    SetBackdrop(BackdropStyle),
    SetGaps(WindowGaps),
    ToggleDockCompact,
    ToggleDockAutohide,
    SetTextScale(u16),
    ToggleMotion,
    // Language, Keyboard & Time
    SelectLang(usize),
    SelectKbd(usize),
    KbdTestChanged(String),
    TzFilterChanged(String),
    SelectTz(usize),
    // Audio
    SetAudioVol(i32),
    ToggleMute,
    SelectAudioOut(u32),
    ToggleMicGate,
    // Network
    SetNetMode(bool),
    NetIpChanged(String),
    NetMaskChanged(String),
    NetGwChanged(String),
    NetDns1Changed(String),
    NetDns2Changed(String),
    ToggleNetFallback,
    PresetDns(&'static str, &'static str),
    ApplyNetwork,
    RenewDhcp,
    // Identity & Lock
    PassChanged(String),
    PassConfirmChanged(String),
    EnrollPass,
    SetIdleSecs(u32),
    ToggleLockSleep,
    ToggleLockBoot,
    LockNow,
    NewUserChanged(String),
    NewDisplayChanged(String),
    ToggleNewOperator,
    CreateUser,
    // Apps & Permissions
    SelectApp(usize),
    LaunchSelectedApp,
    ToggleAppPin,
    ToggleAppPerm(u8),
}

struct SettingsApp {
    tab: Tab,
    status: String,
    status_tone: Tone,
    title_buf: String,
    // Endpoints (strictly granted by appmgr)
    gpu_q: Handle,
    awmi_admin: Handle,
    audio_ctl: Handle,
    net_status: Handle,
    net_ctl: Handle,
    id_q: Handle,
    id_admin: Handle,
    app_q: Handle,
    app_admin: Handle,
    // Display state
    adapters: Vec<AdapterInfo>,
    sel_adapter: usize,
    adapter_picked: bool,
    modes: Vec<ModeEntry>,
    kms_res: Option<KmsResourcesWire>,
    vrr_on: bool,
    hdr_on: bool,
    output_scale: u16,
    // Appearance state
    ui_settings: UiSettings,
    // Locale state
    lang_idx: usize,
    kbd_idx: usize,
    kbd_test: String,
    tz_idx: usize,
    tz_filter: String,
    // Audio state
    audio_devs: Vec<DeviceEntry>,
    audio_vol: i32,
    audio_muted: bool,
    mic_allowed: bool,
    // Network state
    net_info: Option<NetStatus>,
    net_fields_loaded: bool,
    net_static: bool,
    net_ip: String,
    net_mask: String,
    net_gw: String,
    net_dns1: String,
    net_dns2: String,
    net_dns_fallback: bool,
    // Identity & Lock state
    identities: Vec<IdentityInfo>,
    lock_policy: LockPolicyInfo,
    pass_input: String,
    pass_confirm: String,
    new_user: String,
    new_display: String,
    new_operator: bool,
    // Apps state
    apps: Vec<AppInfo>,
    sel_app: usize,
}

fn wipe_string(s: &mut String) {
    // SAFETY: zeroing bytes inside a `String` leaves valid UTF-8 (all NULs) right before `clear()`.
    unsafe {
        for b in s.as_bytes_mut() {
            core::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

impl SettingsApp {
    fn new() -> Self {
        let mut s = Self {
            tab: Tab::Display,
            status: String::from("Ready"),
            status_tone: Tone::Muted,
            title_buf: String::from("Settings — Display"),
            gpu_q: gpu::query_endpoint(),
            awmi_admin: awmi::admin_endpoint(),
            audio_ctl: audio::control_endpoint(),
            net_status: net::status_endpoint(),
            net_ctl: net::control_endpoint(),
            id_q: identity::query_endpoint(),
            id_admin: identity::admin_endpoint(),
            app_q: appmgr::query_endpoint(),
            app_admin: appmgr::admin_endpoint(),
            adapters: Vec::new(),
            sel_adapter: 0,
            adapter_picked: false,
            modes: Vec::new(),
            kms_res: None,
            vrr_on: false,
            hdr_on: false,
            output_scale: 0,
            ui_settings: UiSettings::DEFAULT,
            lang_idx: 0,
            kbd_idx: 0,
            kbd_test: String::new(),
            tz_idx: 0,
            tz_filter: String::new(),
            audio_devs: Vec::new(),
            audio_vol: 80,
            audio_muted: false,
            mic_allowed: true,
            net_info: None,
            net_fields_loaded: false,
            net_static: false,
            net_ip: String::new(),
            net_mask: String::from("255.255.255.0"),
            net_gw: String::new(),
            net_dns1: String::new(),
            net_dns2: String::new(),
            net_dns_fallback: true,
            identities: Vec::new(),
            lock_policy: LockPolicyInfo::default(),
            pass_input: String::new(),
            pass_confirm: String::new(),
            new_user: String::new(),
            new_display: String::new(),
            new_operator: false,
            apps: Vec::new(),
            sel_app: 0,
        };
        s.refresh_all();
        s
    }

    fn set_status(&mut self, msg: String, tone: Tone) {
        self.status = msg;
        self.status_tone = tone;
    }

    fn update_title(&mut self) {
        self.title_buf = format!("Settings — {}", self.tab.label());
    }

    fn refresh_all(&mut self) {
        self.refresh_display();
        self.refresh_appearance();
        self.refresh_audio();
        self.refresh_net();
        self.refresh_identity();
        self.refresh_apps();
    }

    fn refresh_active(&mut self) {
        match self.tab {
            Tab::Display => self.refresh_display(),
            Tab::Appearance => self.refresh_appearance(),
            Tab::Locale => {}
            Tab::Audio => self.refresh_audio(),
            Tab::Network => self.refresh_net(),
            Tab::Identity => self.refresh_identity(),
            Tab::Apps => self.refresh_apps(),
        }
    }

    fn refresh_display(&mut self) {
        self.adapters.clear();
        self.modes.clear();
        self.kms_res = None;
        if self.gpu_q == 0 {
            return;
        }
        let mut buf = [AdapterInfo::empty(); 8];
        if let Ok(n) = gpu::list_adapters(self.gpu_q, &mut buf) {
            self.adapters.extend_from_slice(&buf[..n]);
        }
        if !self.adapter_picked || self.sel_adapter >= self.adapters.len() {
            self.sel_adapter = self
                .adapters
                .iter()
                .position(|a| a.kind != gpu::KIND_GOP && (a.caps & gpu::CAP_NATIVE_KMS) != 0)
                .or_else(|| self.adapters.iter().position(|a| a.online && a.width > 0 && a.height > 0))
                .unwrap_or(0);
        }
        if let Some(ad) = self.adapters.get(self.sel_adapter) {
            let mut m = [ModeEntry::default(); 16];
            if let Ok((k, mn)) = gpu::kms_get_resources(self.gpu_q, ad.id, &mut m) {
                self.modes.extend_from_slice(&m[..mn]);
                self.vrr_on = (k.status_flags & gpu::KMS_STATUS_VRR_ENABLED) != 0;
                self.hdr_on = (k.status_flags & gpu::KMS_STATUS_HDR_ENABLED) != 0;
                self.kms_res = Some(k);
            }
        }
    }

    fn refresh_appearance(&mut self) {
        if self.awmi_admin != 0
            && let Ok(st) = awmi::status(self.awmi_admin)
        {
            self.ui_settings = UiSettings::unpack(st.settings_u64);
        }
    }

    fn refresh_audio(&mut self) {
        self.audio_devs.clear();
        if self.audio_ctl == 0 {
            return;
        }
        let mut devs = [DeviceEntry::empty(); 16];
        if let Ok(n) = audio::list_devices(self.audio_ctl, &mut devs) {
            self.audio_devs.extend_from_slice(&devs[..n]);
            if let Some(a) = self.audio_devs.iter().find(|d| d.active_out) {
                self.audio_vol = i32::from(a.volume);
                self.audio_muted = a.muted;
            }
        }
    }

    fn refresh_net(&mut self) {
        let ep = if self.net_ctl != 0 { self.net_ctl } else { self.net_status };
        if ep != 0 {
            self.net_info = net::status(ep).ok();
            if let Some(st) = self.net_info
                && !self.net_fields_loaded
            {
                self.sync_net_fields(st);
            }
        }
    }

    fn sync_net_fields(&mut self, st: NetStatus) {
        self.net_fields_loaded = true;
        self.net_static = st.static_mode;
        self.net_ip = if st.ip != [0; 4] { fmt_ipv4(st.ip) } else { String::new() };
        self.net_mask = if st.netmask != [0; 4] { fmt_ipv4(st.netmask) } else { String::from("255.255.255.0") };
        self.net_gw = if st.gateway != [0; 4] { fmt_ipv4(st.gateway) } else { String::new() };
        self.net_dns1 = if st.dns != [0; 4] { fmt_ipv4(st.dns) } else { String::new() };
        self.net_dns2 = if st.dns2 != [0; 4] { fmt_ipv4(st.dns2) } else { String::new() };
        self.net_dns_fallback = st.dns_fallback;
    }

    fn refresh_identity(&mut self) {
        self.identities.clear();
        let ep = if self.id_admin != 0 { self.id_admin } else { self.id_q };
        if ep == 0 {
            return;
        }
        let mut buf = [IdentityInfo::default(); 8];
        if let Ok(n) = identity::list(ep, &mut buf) {
            self.identities.extend_from_slice(&buf[..n]);
        }
        if let Ok(pol) = identity::policy(ep) {
            self.lock_policy = pol;
        }
    }

    fn refresh_apps(&mut self) {
        self.apps.clear();
        let ep = if self.app_admin != 0 { self.app_admin } else { self.app_q };
        if ep == 0 {
            return;
        }
        let mut buf = [AppInfo::default(); MAX_APPS];
        if let Ok(n) = appmgr::list(ep, &mut buf) {
            self.apps.extend_from_slice(&buf[..n]);
        }
        if self.sel_app >= self.apps.len() {
            self.sel_app = 0;
        }
    }

    fn apply_ui_settings(&mut self, want: UiSettings, mask: u64, ok_msg: String) {
        match awmi::set_settings(self.awmi_admin, want.pack(), mask) {
            Ok(p) => {
                self.ui_settings = UiSettings::unpack(p);
                self.set_status(ok_msg, Tone::Ok);
            }
            Err(e) => self.set_status(format!("Setting update failed: {}", sys::status(e)), Tone::Danger),
        }
    }

    fn apply_locale(&mut self) {
        let lang = Language::from_id(self.lang_idx as u8);
        let kbd = KeyboardLayout::from_id(self.kbd_idx as u8);
        let tz_min = timezone_offset_minutes(TIMEZONES[self.tz_idx].0) as i16;
        match awmi::set_locale(self.awmi_admin, lang.id(), kbd.id(), tz_min) {
            Ok(()) => self.set_status(
                format!("Locale applied: {} / {} / {}", lang.code(), kbd.code(), TIMEZONES[self.tz_idx].0),
                Tone::Ok,
            ),
            Err(e) => self.set_status(format!("Locale update failed: {}", sys::status(e)), Tone::Danger),
        }
    }

    fn view_display(&self) -> Node<Msg> {
        let mut items: Vec<Node<Msg>> = alloc::vec![
            heading("Display"),
            caption("Configure resolution, refresh rate, VRR, HDR, and per-output UI scaling."),
        ];
        if self.adapters.is_empty() {
            items.push(caption("No display adapters reported (display:query not granted).").tone(Tone::Muted));
            return column(items).gap(10);
        }
        let mut ad_rows = Vec::new();
        for (i, a) in self.adapters.iter().enumerate() {
            ad_rows.push(
                item(format!("#{} {} ({})", a.id, a.name_str(), a.kind_name()), i == self.sel_adapter)
                    .detail(format!("{}×{}", a.width, a.height))
                    .on_select(Msg::SelectAdapter(i)),
            );
        }
        items.push(panel(ad_rows));

        if let Some(ad) = self.adapters.get(self.sel_adapter) {
            if let Some(k) = self.kms_res {
                let conn_lbl = format!("{}-{} • CRTC #{} • {} plane(s)", k.connector_kind_str(), k.connector_id, k.crtc_id, k.plane_count);
                let link_lbl = if k.dp_lanes > 0 && k.dp_rate_mbps > 0 {
                    format!("DP {}× {} Mbps", k.dp_lanes, k.dp_rate_mbps)
                } else if k.edid_blocks > 0 {
                    format!("EDID {} blk", k.edid_blocks)
                } else {
                    String::from("CVT-RB")
                };
                let vrr_lbl = if k.vrr_min_hz > 0 && k.vrr_max_hz > 0 {
                    format!("VRR {}-{} Hz", k.vrr_min_hz, k.vrr_max_hz)
                } else {
                    String::from("VRR n/a")
                };
                items.push(
                    row([
                        badge(conn_lbl, Tone::Accent),
                        badge(link_lbl, Tone::Muted),
                        badge(vrr_lbl, if self.vrr_on { Tone::Ok } else { Tone::Muted }),
                    ])
                    .gap(6),
                );
                if (k.status_flags & gpu::KMS_STATUS_REVERT_PENDING) != 0 {
                    items.push(panel([
                        label(format!(
                            "Confirm new display mode ({}s until automatic revert)",
                            k.revert_secs_left.max(1)
                        )),
                        row([
                            button("Keep This Mode").primary().on_press(Msg::ConfirmMode(true)),
                            button("Revert Now").danger().on_press(Msg::ConfirmMode(false)),
                        ])
                        .gap(8),
                    ]));
                }
            }
            items.push(panel([
                label("Per-Output UI Scale"),
                row([
                    button("Auto").active(self.output_scale == 0).on_press(Msg::SetOutputScale(0)),
                    button("100%").active(self.output_scale == 100).on_press(Msg::SetOutputScale(100)),
                    button("125%").active(self.output_scale == 125).on_press(Msg::SetOutputScale(125)),
                    button("150%").active(self.output_scale == 150).on_press(Msg::SetOutputScale(150)),
                    button("175%").active(self.output_scale == 175).on_press(Msg::SetOutputScale(175)),
                    button("200%").active(self.output_scale == 200).on_press(Msg::SetOutputScale(200)),
                ])
                .gap(6),
                divider(),
                row([
                    toggle("Variable Refresh Rate (VRR)", self.vrr_on).on_toggle(Msg::ToggleVrr),
                    toggle("HDR10 (10-bit)", self.hdr_on).on_toggle(Msg::ToggleHdr),
                ])
                .gap(16),
            ]));
            let mut mode_rows: Vec<Node<Msg>> = alloc::vec![label(format!("Available Modes for Adapter #{}", ad.id))];
            for (i, m) in self.modes.iter().enumerate() {
                let cur = (m.flags & gpu::MODE_FLAG_CURRENT) != 0;
                mode_rows.push(
                    item(format!("{}×{} @ {}.{:02} Hz", m.width, m.height, m.refresh_mhz / 1000, (m.refresh_mhz % 1000) / 10), cur)
                        .detail(if cur { "current" } else { "apply" })
                        .on_select(Msg::SetMode(i)),
                );
            }
            if self.modes.is_empty() {
                mode_rows.push(caption("No switchable EDID modes reported on this adapter."));
            }
            items.push(panel(mode_rows));
        }
        column(items).gap(10)
    }

    fn view_appearance(&self) -> Node<Msg> {
        let s = self.ui_settings;
        let theme_btns: Vec<Node<Msg>> = ThemeId::ALL
            .iter()
            .map(|&t| {
                let b = if s.theme == t { button(t.name()).primary() } else { button(t.name()) };
                b.on_press(Msg::SetTheme(t))
            })
            .collect();

        let mut accent_row_1: Vec<Node<Msg>> = AccentId::ALL
            .iter()
            .map(|&a| button(a.name()).active(s.accent == a).on_press(Msg::SetAccent(a)))
            .collect();
        let accent_row_2 = accent_row_1.split_off(3);

        let backdrop_btns: Vec<Node<Msg>> = BackdropStyle::ALL
            .iter()
            .map(|&b| button(b.name()).active(s.backdrop == b).on_press(Msg::SetBackdrop(b)))
            .collect();

        let gap_btns: Vec<Node<Msg>> = WindowGaps::ALL
            .iter()
            .map(|&g| button(g.name()).active(s.window_gaps == g).on_press(Msg::SetGaps(g)))
            .collect();

        column([
            heading("Personalization & Appearance"),
            caption("Changes apply live to the compositor, dock, lock screen, and every native window."),
            panel([
                label("Theme"),
                row(theme_btns).gap(6),
                divider(),
                label("Accent Color"),
                row(accent_row_1).gap(6),
                row(accent_row_2).gap(6),
                divider(),
                label("Desktop Backdrop"),
                row(backdrop_btns).gap(6),
            ]),
            panel([
                label("Window Layout & Dock"),
                caption("Choose edge-to-edge flush snapping or spaced gaps between tiled windows."),
                row(gap_btns).gap(6),
                divider(),
                row([
                    toggle("Compact dock density", s.dock_compact).on_toggle(Msg::ToggleDockCompact),
                    toggle("Auto-hide dock", s.dock_autohide).on_toggle(Msg::ToggleDockAutohide),
                ])
                .gap(16),
            ]),
            panel([
                label(format!("Text Size ({}%)", s.text_scale)),
                row([
                    button("100%").active(s.text_scale == 100).on_press(Msg::SetTextScale(100)),
                    button("125%").active(s.text_scale == 125).on_press(Msg::SetTextScale(125)),
                    button("150%").active(s.text_scale == 150).on_press(Msg::SetTextScale(150)),
                    button("175%").active(s.text_scale == 175).on_press(Msg::SetTextScale(175)),
                    button("200%").active(s.text_scale == 200).on_press(Msg::SetTextScale(200)),
                ])
                .gap(6),
                divider(),
                toggle("Reduce motion (disable animations)", s.reduce_motion).on_toggle(Msg::ToggleMotion),
            ]),
        ])
        .gap(10)
    }

    fn view_locale(&self) -> Node<Msg> {
        let mut lang_row_1: Vec<Node<Msg>> = LANGUAGES
            .iter()
            .enumerate()
            .map(|(i, (code, name))| {
                button(format!("{} ({})", name, code))
                    .active(i == self.lang_idx)
                    .on_press(Msg::SelectLang(i))
            })
            .collect();
        let lang_row_2 = lang_row_1.split_off(3.min(lang_row_1.len()));
        let mut kbd_row_1: Vec<Node<Msg>> = KEYBOARDS
            .iter()
            .enumerate()
            .map(|(i, (code, name))| {
                button(format!("{} ({})", code, name))
                    .active(i == self.kbd_idx)
                    .on_press(Msg::SelectKbd(i))
            })
            .collect();
        let kbd_row_2 = kbd_row_1.split_off(3.min(kbd_row_1.len()));

        let q = self.tz_filter.trim().to_ascii_lowercase();
        let mut tz_rows: Vec<Node<Msg>> = Vec::new();
        for (i, (id, desc)) in TIMEZONES.iter().enumerate() {
            if q.is_empty() || id.to_ascii_lowercase().contains(&q) || desc.to_ascii_lowercase().contains(&q) {
                tz_rows.push(
                    item(*desc, i == self.tz_idx)
                        .detail(*id)
                        .on_select(Msg::SelectTz(i)),
                );
            }
        }
        if tz_rows.is_empty() {
            tz_rows.push(caption("No timezones match filter."));
        }

        column([
            heading("Language, Keyboard & Time"),
            caption("Applied live across the desktop clock, lock screen, and all keyboard drivers."),
            panel([
                label("Display Language"),
                row(lang_row_1).gap(6),
                row(lang_row_2).gap(6),
            ]),
            panel([
                label("Keyboard Layout"),
                row(kbd_row_1).gap(6),
                row(kbd_row_2).gap(6),
                divider(),
                row([
                    caption("Test layout:"),
                    caption(KeyboardLayout::from_id(self.kbd_idx as u8).sample_hint()),
                ])
                .gap(8),
                input(&self.kbd_test)
                    .placeholder("Type here to test your keyboard layout...")
                    .width(Length::Fill)
                    .on_change(Msg::KbdTestChanged),
            ]),
            panel([
                row([
                    label("Timezone"),
                    spacer(),
                    input(&self.tz_filter)
                        .placeholder("Filter timezone...")
                        .width(Length::Px(200))
                        .on_change(Msg::TzFilterChanged),
                ])
                .gap(8),
                scroll(column(tz_rows).gap(2)).height(Length::Px(170)),
            ]),
        ])
        .gap(10)
    }

    fn view_audio(&self) -> Node<Msg> {
        let mut dev_rows: Vec<Node<Msg>> = alloc::vec![label("Audio Devices")];
        if self.audio_devs.is_empty() {
            dev_rows.push(caption("No audio devices detected (or audio:control not granted)."));
        } else {
            for d in &self.audio_devs {
                let kind = DeviceKind::from_u8(d.kind).label();
                dev_rows.push(
                    item(format!("#{} {} ({})", d.id, d.name_str(), kind), d.active_out)
                        .detail(format!("{}%{}", d.volume, if d.muted { " • muted" } else { "" }))
                        .on_select(Msg::SelectAudioOut(d.id)),
                );
            }
        }
        column([
            heading("Audio"),
            panel([
                row([
                    label(format!("Output Volume: {}%", self.audio_vol)),
                    spacer(),
                    badge(
                        if self.audio_muted { "Muted" } else { "Active" },
                        if self.audio_muted { Tone::Danger } else { Tone::Ok },
                    ),
                ])
                .gap(8),
                slider(self.audio_vol, 0, 100).step(5).on_slide(Msg::SetAudioVol),
                row([
                    toggle("Mute output", self.audio_muted).on_toggle(Msg::ToggleMute),
                    toggle("Allow microphone capture", self.mic_allowed).on_toggle(Msg::ToggleMicGate),
                ])
                .gap(16),
            ]),
            panel(dev_rows),
        ])
        .gap(10)
    }

    fn view_network(&self) -> Node<Msg> {
        let status_card = if let Some(st) = self.net_info {
            let (state, tone) = if st.static_mode && st.ip != [0; 4] {
                ("Online (Static IPv4)", Tone::Ok)
            } else if st.dhcp_bound {
                ("Online (DHCP)", Tone::Ok)
            } else if st.link_up {
                ("Link up (acquiring DHCP)", Tone::Accent)
            } else {
                ("Offline", Tone::Danger)
            };
            let mac = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5]
            );
            let dns_line = if st.dns2 != [0; 4] {
                format!("DNS:     {} , {}", fmt_ipv4(st.dns), fmt_ipv4(st.dns2))
            } else {
                format!("DNS:     {}", fmt_ipv4(st.dns))
            };
            panel([
                row([
                    label(format!("Interface: {} ({})", if st.name_len > 0 { st.name_str() } else { "none" }, mac)),
                    spacer(),
                    badge(state, tone),
                ])
                .gap(8),
                mono(format!("IPv4:    {} / {}", fmt_ipv4(st.ip), fmt_ipv4(st.netmask))),
                mono(format!("Gateway: {}", fmt_ipv4(st.gateway))),
                mono(dns_line),
                mono(format!("Packets: {} RX / {} TX", st.rx_packets, st.tx_packets)),
            ])
        } else {
            panel([caption("Network status unavailable (net:status not granted).")])
        };

        let mut cfg_rows: Vec<Node<Msg>> = alloc::vec![
            label("IPv4 & DNS Configuration"),
            caption("Switch between automatic DHCP and static IPv4, or override DNS servers directly."),
            row([
                if !self.net_static { button("DHCP (Auto)").primary() } else { button("DHCP (Auto)") }
                    .on_press(Msg::SetNetMode(false)),
                if self.net_static { button("Static IPv4").primary() } else { button("Static IPv4") }
                    .on_press(Msg::SetNetMode(true)),
                spacer(),
                button("Renew DHCP").on_press(Msg::RenewDhcp),
            ])
            .gap(8),
        ];
        if self.net_static {
            cfg_rows.push(divider());
            cfg_rows.push(
                row([
                    caption("IPv4 Address").width(Length::Px(120)),
                    input(&self.net_ip).placeholder("e.g. 192.168.1.50").width(Length::Fill).on_change(Msg::NetIpChanged),
                ])
                .gap(8),
            );
            cfg_rows.push(
                row([
                    caption("Subnet Mask").width(Length::Px(120)),
                    input(&self.net_mask).placeholder("255.255.255.0").width(Length::Fill).on_change(Msg::NetMaskChanged),
                ])
                .gap(8),
            );
            cfg_rows.push(
                row([
                    caption("Gateway").width(Length::Px(120)),
                    input(&self.net_gw).placeholder("e.g. 192.168.1.1").width(Length::Fill).on_change(Msg::NetGwChanged),
                ])
                .gap(8),
            );
        }
        cfg_rows.push(divider());
        cfg_rows.push(
            row([
                caption("Primary DNS").width(Length::Px(120)),
                input(&self.net_dns1).placeholder("blank = DHCP auto, or 1.1.1.1").width(Length::Fill).on_change(Msg::NetDns1Changed),
            ])
            .gap(8),
        );
        cfg_rows.push(
            row([
                caption("Secondary DNS").width(Length::Px(120)),
                input(&self.net_dns2).placeholder("optional, e.g. 8.8.8.8").width(Length::Fill).on_change(Msg::NetDns2Changed),
            ])
            .gap(8),
        );
        cfg_rows.push(
            row([
                caption("DNS Presets:").width(Length::Px(120)),
                button("Auto").ghost().on_press(Msg::PresetDns("", "")),
                button("Cloudflare").ghost().on_press(Msg::PresetDns("1.1.1.1", "1.0.0.1")),
                button("Google").ghost().on_press(Msg::PresetDns("8.8.8.8", "8.8.4.4")),
                button("Quad9").ghost().on_press(Msg::PresetDns("9.9.9.9", "149.112.112.112")),
            ])
            .gap(6),
        );
        cfg_rows.push(
            toggle("Fall back to public DNS (1.1.1.1 / 9.9.9.9 / 8.8.8.8) if unreachable", self.net_dns_fallback)
                .on_toggle(Msg::ToggleNetFallback),
        );
        if self.net_ctl == 0 {
            cfg_rows.push(caption("Network editing unavailable (grant net:control in Apps & Permissions).").tone(Tone::Muted));
        } else {
            cfg_rows.push(row([spacer(), button("Apply Network Settings").primary().on_press(Msg::ApplyNetwork)]));
        }

        column([heading("Network"), status_card, panel(cfg_rows)]).gap(10)
    }

    fn view_identity(&self) -> Node<Msg> {
        let active = self.identities.iter().find(|i| i.active);
        let mut active_rows: Vec<Node<Msg>> = Vec::new();
        if let Some(a) = active {
            let (seal_lbl, seal_tone) = match a.seal {
                identity::SEAL_TPM2 => ("TPM 2.0 SRK Sealed", Tone::Ok),
                identity::SEAL_SOFTWARE => ("Software AEAD Sealed", Tone::Accent),
                _ => ("No Passphrase", Tone::Muted),
            };
            active_rows.push(
                row([
                    label(format!("{} ({})", a.display_str(), a.name_str())),
                    spacer(),
                    badge(seal_lbl, seal_tone),
                ])
                .gap(8),
            );
            active_rows.push(text(format!("Role: {}  •  Isolated home: /home → {}", a.role_str(), a.home_str())));
        } else {
            active_rows.push(caption("Identity service unavailable."));
        }
        active_rows.push(divider());
        active_rows.push(label("Enroll / Update Passphrase"));
        active_rows.push(
            row([
                input(&self.pass_input)
                    .secret()
                    .placeholder("New passphrase")
                    .width(Length::Fill)
                    .on_change(Msg::PassChanged),
                input(&self.pass_confirm)
                    .secret()
                    .placeholder("Confirm passphrase")
                    .width(Length::Fill)
                    .on_change(Msg::PassConfirmChanged)
                    .on_submit(Msg::EnrollPass),
                button("Enroll").primary().on_press(Msg::EnrollPass),
            ])
            .gap(8),
        );

        let idle = self.lock_policy.idle_timeout_secs;
        let lock_panel = panel([
            label(format!("Session Lock Policy (Idle: {} s)", idle)),
            row([
                button("Off").active(idle == 0).on_press(Msg::SetIdleSecs(0)),
                button("1 min").active(idle == 60).on_press(Msg::SetIdleSecs(60)),
                button("5 min").active(idle == 300).on_press(Msg::SetIdleSecs(300)),
                button("15 min").active(idle == 900).on_press(Msg::SetIdleSecs(900)),
                spacer(),
                button("Lock Now").primary().on_press(Msg::LockNow),
            ])
            .gap(6),
            toggle("Lock automatically before sleep", self.lock_policy.lock_on_sleep).on_toggle(Msg::ToggleLockSleep),
            toggle("Require sign-in at boot", self.lock_policy.lock_at_boot).on_toggle(Msg::ToggleLockBoot),
        ]);

        let mut user_rows: Vec<Node<Msg>> = alloc::vec![label(format!("Local Accounts ({})", self.identities.len()))];
        for id in &self.identities {
            let seal = match id.seal {
                identity::SEAL_TPM2 => "TPM 2.0",
                identity::SEAL_SOFTWARE => "AEAD",
                _ => "open",
            };
            user_rows.push(
                item(format!("{} ({})", id.display_str(), id.name_str()), id.active)
                    .detail(format!("{} • {}", id.role_str(), seal)),
            );
        }

        let create_panel = panel([
            label("Create New User Identity (no root user)"),
            row([
                input(&self.new_user).placeholder("username (e.g. alice)").width(Length::Px(190)).on_change(Msg::NewUserChanged),
                input(&self.new_display).placeholder("Display Name").width(Length::Fill).on_change(Msg::NewDisplayChanged),
            ])
            .gap(8),
            row([
                toggle("Operator role (device & system admin)", self.new_operator).on_toggle(Msg::ToggleNewOperator),
                spacer(),
                button("Create User").on_press(Msg::CreateUser),
            ])
            .gap(8),
        ]);

        column([heading("Identity & Lock Screen"), panel(active_rows), lock_panel, panel(user_rows), create_panel]).gap(10)
    }

    fn view_apps(&self) -> Node<Msg> {
        let mut app_rows: Vec<Node<Msg>> = alloc::vec![label("Verified .dapp Applications")];
        for (i, a) in self.apps.iter().enumerate() {
            app_rows.push(
                item(format!("{} (v{})", a.title_str(), a.version_str()), i == self.sel_app)
                    .detail(if a.running > 0 { format!("{} running", a.running) } else { String::from("verified") })
                    .on_select(Msg::SelectApp(i)),
            );
        }
        let mut perm_rows: Vec<Node<Msg>> = Vec::new();
        if let Some(a) = self.apps.get(self.sel_app) {
            perm_rows.push(
                row([
                    label(format!("{} ({})", a.title_str(), a.name_str())),
                    spacer(),
                    badge(
                        if a.running > 0 { format!("{} running", a.running) } else { String::from("Verified") },
                        if a.running > 0 { Tone::Ok } else { Tone::Muted },
                    ),
                    button("Launch").primary().on_press(Msg::LaunchSelectedApp),
                ])
                .gap(8),
            );
            perm_rows.push(
                toggle("Pin to taskbar (or right-click dock icon to unpin)", a.pinned).on_toggle(Msg::ToggleAppPin),
            );
            perm_rows.push(divider());
            perm_rows.push(caption("Revoking a permission immediately stops running instances holding it."));
            let declared = a.required_perms | a.optional_perms | a.prompt_perms;
            for p in Permission::ALL {
                if declared & p.bit() != 0 {
                    let granted = (a.effective_perms & p.bit()) != 0;
                    perm_rows.push(
                        toggle(format!("{} — {}", p.label(), p.description()), granted).on_toggle(Msg::ToggleAppPerm(p as u8)),
                    );
                }
            }
        } else {
            perm_rows.push(caption("No verified applications found."));
        }
        column([
            heading("Apps & Revocable Permissions"),
            panel(app_rows),
            panel(perm_rows),
        ])
        .gap(10)
    }
}

impl App for SettingsApp {
    type Msg = Msg;

    fn title(&self) -> &str {
        &self.title_buf
    }

    fn size(&self) -> (u32, u32) {
        (900, 620)
    }

    fn tick(&mut self) -> bool {
        match self.tab {
            Tab::Display if self.kms_res.is_some_and(|k| (k.status_flags & gpu::KMS_STATUS_REVERT_PENDING) != 0) => {
                self.refresh_display();
                true
            }
            Tab::Network => {
                self.refresh_net();
                true
            }
            _ => false,
        }
    }

    fn on_key(&mut self, key: u32) -> bool {
        let ctrl = key & pkey::CTRL != 0;
        let base = key & pkey::MASK;
        if base == pkey::F5 {
            self.refresh_active();
            self.set_status(String::from("Refreshed"), Tone::Muted);
            return true;
        }
        if ctrl {
            let next = match base {
                b if b == u32::from(b'1') => Some(Tab::Display),
                b if b == u32::from(b'2') => Some(Tab::Appearance),
                b if b == u32::from(b'3') => Some(Tab::Locale),
                b if b == u32::from(b'4') => Some(Tab::Audio),
                b if b == u32::from(b'5') => Some(Tab::Network),
                b if b == u32::from(b'6') => Some(Tab::Identity),
                b if b == u32::from(b'7') => Some(Tab::Apps),
                _ => None,
            };
            if let Some(t) = next {
                self.tab = t;
                self.update_title();
                self.refresh_active();
                return true;
            }
        }
        false
    }

    fn view(&self) -> Node<Msg> {
        let tabs = [
            (Tab::Display, "\u{F108}  Display"),
            (Tab::Appearance, "\u{F1FC}  Appearance"),
            (Tab::Locale, "\u{F0AC}  Language & Time"),
            (Tab::Audio, "\u{F028}  Audio"),
            (Tab::Network, "\u{F0E8}  Network"),
            (Tab::Identity, "\u{F023}  Identity & Lock"),
            (Tab::Apps, "\u{F009}  Apps & Permissions"),
        ];
        let mut tab_items: Vec<Node<Msg>> = Vec::with_capacity(tabs.len());
        for (t, name) in tabs {
            tab_items.push(item(name, self.tab == t).on_select(Msg::SelectTab(t)));
        }
        let sidebar = panel([
            heading("Settings"),
            scroll(column(tab_items).gap(2)).fill(),
            divider(),
            button("Refresh (F5)").on_press(Msg::Refresh),
        ])
        .width(Length::Px(212))
        .height(Length::Fill);

        let page = match self.tab {
            Tab::Display => self.view_display(),
            Tab::Appearance => self.view_appearance(),
            Tab::Locale => self.view_locale(),
            Tab::Audio => self.view_audio(),
            Tab::Network => self.view_network(),
            Tab::Identity => self.view_identity(),
            Tab::Apps => self.view_apps(),
        };

        column([
            row([sidebar, scroll(page.padding(4)).fill()]).gap(12).fill(),
            divider(),
            row([
                caption(&self.status).tone(self.status_tone),
                spacer(),
                caption("Ctrl+1–7 Sections • F5 Refresh"),
            ]),
        ])
        .padding(12)
        .gap(8)
        .fill()
    }

    fn update(&mut self, msg: Msg) {
        match msg {
            Msg::SelectTab(t) => {
                self.tab = t;
                self.update_title();
                self.refresh_active();
            }
            Msg::Refresh => {
                self.net_fields_loaded = false;
                self.refresh_active();
                self.set_status(String::from("Refreshed"), Tone::Muted);
            }
            Msg::SelectAdapter(i) => {
                self.sel_adapter = i;
                self.adapter_picked = true;
                self.refresh_display();
            }
            Msg::SetMode(i) => {
                if let (Some(ad), Some(m)) = (self.adapters.get(self.sel_adapter), self.modes.get(i)) {
                    match awmi::set_display_mode(self.awmi_admin, ad.id, m.width, m.height, m.refresh_mhz, 7) {
                        Ok(()) => {
                            self.set_status(
                                format!(
                                    "Mode set to {}×{} @ {} Hz (confirm within 12s to keep)",
                                    m.width,
                                    m.height,
                                    m.refresh_mhz / 1000
                                ),
                                Tone::Ok,
                            );
                            self.refresh_display();
                        }
                        Err(e) => {
                            self.refresh_display();
                            let note = self.kms_res.map(|k| String::from(k.note_str())).unwrap_or_default();
                            let msg = if note.is_empty() {
                                format!("Mode change refused: {}", sys::status(e))
                            } else {
                                format!("Mode kept: {} ({})", note, sys::status(e))
                            };
                            self.set_status(msg, Tone::Danger);
                        }
                    }
                }
            }
            Msg::ConfirmMode(confirm) => {
                let id = self.adapters.get(self.sel_adapter).map_or(0, |a| a.id);
                match awmi::confirm_display_mode(self.awmi_admin, id, confirm) {
                    Ok(()) => {
                        self.refresh_display();
                        self.set_status(
                            String::from(if confirm { "Display mode confirmed" } else { "Display mode reverted" }),
                            Tone::Ok,
                        );
                    }
                    Err(e) => self.set_status(format!("Mode confirmation failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::ToggleVrr => {
                if let Some(ad) = self.adapters.get(self.sel_adapter) {
                    let want = !self.vrr_on;
                    match awmi::set_display_vrr(self.awmi_admin, ad.id, want, 0, 0) {
                        Ok(()) => {
                            self.vrr_on = want;
                            self.refresh_display();
                            self.set_status(format!("VRR {}", if want { "enabled" } else { "disabled" }), Tone::Ok);
                        }
                        Err(e) => self.set_status(format!("VRR refused: {}", sys::status(e)), Tone::Danger),
                    }
                }
            }
            Msg::ToggleHdr => {
                if let Some(ad) = self.adapters.get(self.sel_adapter) {
                    let want = !self.hdr_on;
                    match awmi::set_display_hdr(self.awmi_admin, ad.id, want) {
                        Ok(()) => {
                            self.hdr_on = want;
                            self.refresh_display();
                            self.set_status(format!("HDR10 {}", if want { "enabled" } else { "disabled" }), Tone::Ok);
                        }
                        Err(e) => self.set_status(format!("HDR10 refused: {}", sys::status(e)), Tone::Danger),
                    }
                }
            }
            Msg::SetOutputScale(sc) => {
                let id = self.adapters.get(self.sel_adapter).map_or(0, |a| a.id);
                match awmi::set_output_scale(self.awmi_admin, id, sc) {
                    Ok(()) => {
                        self.output_scale = sc;
                        let msg = if sc == 0 { String::from("Output scale set to Auto") } else { format!("Output scale set to {}%", sc) };
                        self.set_status(msg, Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("Scale failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::SetTheme(t) => {
                let mut want = self.ui_settings;
                want.theme = t;
                self.apply_ui_settings(want, awmi::SET_THEME, format!("Theme set to {}", t.name()));
            }
            Msg::SetAccent(a) => {
                let mut want = self.ui_settings;
                want.accent = a;
                self.apply_ui_settings(want, awmi::SET_ACCENT, format!("Accent set to {}", a.name()));
            }
            Msg::SetBackdrop(b) => {
                let mut want = self.ui_settings;
                want.backdrop = b;
                self.apply_ui_settings(want, awmi::SET_BACKDROP, format!("Backdrop set to {}", b.name()));
            }
            Msg::SetGaps(g) => {
                let mut want = self.ui_settings;
                want.window_gaps = g;
                self.apply_ui_settings(want, awmi::SET_GAPS, format!("Window gaps set to {}", g.name()));
            }
            Msg::ToggleDockCompact => {
                let mut want = self.ui_settings;
                want.dock_compact = !want.dock_compact;
                let lbl = if want.dock_compact { "Compact dock enabled" } else { "Standard dock restored" };
                self.apply_ui_settings(want, awmi::SET_DOCK, String::from(lbl));
            }
            Msg::ToggleDockAutohide => {
                let mut want = self.ui_settings;
                want.dock_autohide = !want.dock_autohide;
                let lbl = if want.dock_autohide { "Dock auto-hide enabled" } else { "Dock always visible" };
                self.apply_ui_settings(want, awmi::SET_DOCK, String::from(lbl));
            }
            Msg::SetTextScale(sc) => {
                let mut want = self.ui_settings;
                want.text_scale = sc;
                self.apply_ui_settings(want, awmi::SET_TEXT_SCALE, format!("Text size set to {}%", sc));
            }
            Msg::ToggleMotion => {
                let mut want = self.ui_settings;
                want.reduce_motion = !want.reduce_motion;
                let lbl = format!("Reduce motion {}", if want.reduce_motion { "on" } else { "off" });
                self.apply_ui_settings(want, awmi::SET_MOTION, lbl);
            }
            Msg::SelectLang(i) => {
                self.lang_idx = i.min(LANGUAGES.len() - 1);
                self.apply_locale();
            }
            Msg::SelectKbd(i) => {
                self.kbd_idx = i.min(KEYBOARDS.len() - 1);
                self.apply_locale();
            }
            Msg::KbdTestChanged(s) => self.kbd_test = s,
            Msg::TzFilterChanged(s) => self.tz_filter = s,
            Msg::SelectTz(i) => {
                self.tz_idx = i.min(TIMEZONES.len() - 1);
                self.apply_locale();
            }
            Msg::SetAudioVol(v) => {
                let target = v.clamp(0, 100);
                match audio::control_call(self.audio_ctl, audio::OP_SET_VOL, 0, target as u64) {
                    Ok(_) => {
                        self.audio_vol = target;
                        self.set_status(format!("Volume set to {}%", self.audio_vol), Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("Volume update failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::ToggleMute => {
                let want = !self.audio_muted;
                let b = audio::VOL_FLAG_MUTE_ONLY | (u64::from(want) << 8);
                match audio::control_call(self.audio_ctl, audio::OP_SET_VOL, 0, b) {
                    Ok(_) => {
                        self.audio_muted = want;
                        self.set_status(String::from(if want { "Audio muted" } else { "Audio unmuted" }), Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("Mute toggle failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::SelectAudioOut(id) => match audio::control_call(self.audio_ctl, audio::OP_SET_DEFAULT, u64::from(id), 0) {
                Ok(_) => {
                    self.refresh_audio();
                    self.set_status(format!("Switched default audio output to #{}", id), Tone::Ok);
                }
                Err(e) => self.set_status(format!("Audio switch failed: {}", sys::status(e)), Tone::Danger),
            },
            Msg::ToggleMicGate => {
                let want = !self.mic_allowed;
                match audio::control_call(self.audio_ctl, audio::OP_SET_MIC_GRANT, u64::from(want), 0) {
                    Ok(_) => {
                        self.mic_allowed = want;
                        self.set_status(
                            String::from(if want { "Microphone capture allowed" } else { "Microphone capture revoked" }),
                            Tone::Ok,
                        );
                    }
                    Err(e) => self.set_status(format!("Mic permission update failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::SetNetMode(is_static) => {
                self.net_static = is_static;
                if is_static
                    && self.net_ip.is_empty()
                    && let Some(st) = self.net_info
                    && st.ip != [0; 4]
                {
                    self.net_ip = fmt_ipv4(st.ip);
                    if st.netmask != [0; 4] {
                        self.net_mask = fmt_ipv4(st.netmask);
                    }
                    if st.gateway != [0; 4] {
                        self.net_gw = fmt_ipv4(st.gateway);
                    }
                }
            }
            Msg::NetIpChanged(s) => self.net_ip = s,
            Msg::NetMaskChanged(s) => self.net_mask = s,
            Msg::NetGwChanged(s) => self.net_gw = s,
            Msg::NetDns1Changed(s) => self.net_dns1 = s,
            Msg::NetDns2Changed(s) => self.net_dns2 = s,
            Msg::ToggleNetFallback => self.net_dns_fallback = !self.net_dns_fallback,
            Msg::PresetDns(d1, d2) => {
                self.net_dns1 = String::from(d1);
                self.net_dns2 = String::from(d2);
            }
            Msg::RenewDhcp => {
                if self.net_ctl == 0 {
                    self.set_status(String::from("Network control not granted"), Tone::Danger);
                    return;
                }
                let dns1 = if self.net_dns1.trim().is_empty() {
                    [0; 4]
                } else {
                    match parse_ipv4(&self.net_dns1) {
                        Some(ip) => ip,
                        None => {
                            self.set_status(String::from("Invalid Primary DNS IPv4"), Tone::Danger);
                            return;
                        }
                    }
                };
                let dns2 = if self.net_dns2.trim().is_empty() {
                    [0; 4]
                } else {
                    match parse_ipv4(&self.net_dns2) {
                        Some(ip) => ip,
                        None => {
                            self.set_status(String::from("Invalid Secondary DNS IPv4"), Tone::Danger);
                            return;
                        }
                    }
                };
                let cfg = NetConfig {
                    dhcp: true,
                    ip: [0; 4],
                    netmask: [0; 4],
                    gateway: [0; 4],
                    dns1,
                    dns2,
                    dns_port: 53,
                    dns_fallback: self.net_dns_fallback,
                };
                match net::set_config(self.net_ctl, &cfg) {
                    Ok(()) => {
                        self.net_static = false;
                        self.net_fields_loaded = false;
                        self.refresh_net();
                        self.set_status(String::from("DHCP lease renewal requested"), Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("DHCP renew failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::ApplyNetwork => {
                if self.net_ctl == 0 {
                    self.set_status(String::from("Network control not granted"), Tone::Danger);
                    return;
                }
                let dns1 = if self.net_dns1.trim().is_empty() {
                    [0; 4]
                } else {
                    match parse_ipv4(&self.net_dns1) {
                        Some(ip) => ip,
                        None => {
                            self.set_status(String::from("Invalid Primary DNS (expected a.b.c.d)"), Tone::Danger);
                            return;
                        }
                    }
                };
                let dns2 = if self.net_dns2.trim().is_empty() {
                    [0; 4]
                } else {
                    match parse_ipv4(&self.net_dns2) {
                        Some(ip) => ip,
                        None => {
                            self.set_status(String::from("Invalid Secondary DNS (expected a.b.c.d)"), Tone::Danger);
                            return;
                        }
                    }
                };
                let cfg = if self.net_static {
                    let Some(ip) = parse_ipv4(&self.net_ip).filter(|&a| a != [0; 4]) else {
                        self.set_status(String::from("Invalid Static IPv4 address (expected a.b.c.d)"), Tone::Danger);
                        return;
                    };
                    let mask = if self.net_mask.trim().is_empty() {
                        [255, 255, 255, 0]
                    } else {
                        match parse_ipv4(&self.net_mask) {
                            Some(m) if m != [0; 4] => m,
                            _ => {
                                self.set_status(String::from("Invalid Subnet Mask (e.g. 255.255.255.0)"), Tone::Danger);
                                return;
                            }
                        }
                    };
                    let gw = if self.net_gw.trim().is_empty() {
                        [0; 4]
                    } else {
                        match parse_ipv4(&self.net_gw) {
                            Some(g) => g,
                            None => {
                                self.set_status(String::from("Invalid Gateway IPv4 (expected a.b.c.d)"), Tone::Danger);
                                return;
                            }
                        }
                    };
                    NetConfig {
                        dhcp: false,
                        ip,
                        netmask: mask,
                        gateway: gw,
                        dns1,
                        dns2,
                        dns_port: 53,
                        dns_fallback: self.net_dns_fallback,
                    }
                } else {
                    NetConfig {
                        dhcp: true,
                        ip: [0; 4],
                        netmask: [0; 4],
                        gateway: [0; 4],
                        dns1,
                        dns2,
                        dns_port: 53,
                        dns_fallback: self.net_dns_fallback,
                    }
                };
                match net::set_config(self.net_ctl, &cfg) {
                    Ok(()) => {
                        self.net_fields_loaded = false;
                        self.refresh_net();
                        let msg = if cfg.dhcp {
                            String::from("Applied DHCP + DNS configuration")
                        } else {
                            format!("Applied static IPv4 {}", fmt_ipv4(cfg.ip))
                        };
                        self.set_status(msg, Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("Network apply failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::PassChanged(p) => self.pass_input = p,
            Msg::PassConfirmChanged(p) => self.pass_confirm = p,
            Msg::EnrollPass => {
                if self.pass_input.is_empty() {
                    self.set_status(String::from("Passphrase cannot be empty."), Tone::Danger);
                    return;
                }
                if self.pass_input != self.pass_confirm {
                    self.set_status(String::from("Passphrases do not match."), Tone::Danger);
                    return;
                }
                let res = identity::enroll(self.id_admin, 0, self.pass_input.as_bytes());
                wipe_string(&mut self.pass_input);
                wipe_string(&mut self.pass_confirm);
                match res {
                    Ok(kind) => {
                        self.refresh_identity();
                        self.set_status(
                            format!(
                                "Passphrase enrolled ({})",
                                if kind == identity::SEAL_TPM2 { "TPM 2.0 sealed" } else { "software AEAD" }
                            ),
                            Tone::Ok,
                        );
                    }
                    Err(e) => self.set_status(format!("Enrollment failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::SetIdleSecs(secs) => {
                let r1 = identity::set_policy(self.id_admin, secs, self.lock_policy.lock_on_sleep, self.lock_policy.lock_at_boot);
                let r2 = awmi::set_lock_policy(self.awmi_admin, secs, self.lock_policy.lock_on_sleep);
                self.refresh_identity();
                match r1.and(r2) {
                    Ok(()) => self.set_status(format!("Idle lock timeout set to {} s", secs), Tone::Ok),
                    Err(e) => self.set_status(format!("Lock policy failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::ToggleLockSleep => {
                let want = !self.lock_policy.lock_on_sleep;
                let r1 = identity::set_policy(self.id_admin, self.lock_policy.idle_timeout_secs, want, self.lock_policy.lock_at_boot);
                let r2 = awmi::set_lock_policy(self.awmi_admin, self.lock_policy.idle_timeout_secs, want);
                self.refresh_identity();
                match r1.and(r2) {
                    Ok(()) => self.set_status(format!("Lock on sleep {}", if want { "enabled" } else { "disabled" }), Tone::Ok),
                    Err(e) => self.set_status(format!("Lock policy failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::ToggleLockBoot => {
                let want = !self.lock_policy.lock_at_boot;
                match identity::set_policy(self.id_admin, self.lock_policy.idle_timeout_secs, self.lock_policy.lock_on_sleep, want) {
                    Ok(()) => {
                        self.refresh_identity();
                        self.set_status(format!("Lock at boot {}", if want { "enabled" } else { "disabled" }), Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("Lock policy failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::LockNow => {
                if let Err(e) = awmi::lock_session(self.awmi_admin, awmi::LOCK_REASON_MANUAL, awmi::LOCK_MODE_LOCKED) {
                    self.set_status(format!("Lock failed: {}", sys::status(e)), Tone::Danger);
                }
            }
            Msg::NewUserChanged(s) => self.new_user = s,
            Msg::NewDisplayChanged(s) => self.new_display = s,
            Msg::ToggleNewOperator => self.new_operator = !self.new_operator,
            Msg::CreateUser => {
                let u = self.new_user.trim();
                let d = if self.new_display.trim().is_empty() { u } else { self.new_display.trim() };
                if u.is_empty() {
                    self.set_status(String::from("Enter a username."), Tone::Danger);
                    return;
                }
                if u.eq_ignore_ascii_case("root") {
                    self.set_status(String::from("Refused: D-OS has no root user"), Tone::Danger);
                    return;
                }
                let role = if self.new_operator { identity::ROLE_OPERATOR } else { identity::ROLE_STANDARD };
                match identity::create(self.id_admin, u, d, role) {
                    Ok(uid) => {
                        self.new_user.clear();
                        self.new_display.clear();
                        self.refresh_identity();
                        self.set_status(format!("Created identity #{}", uid), Tone::Ok);
                    }
                    Err(e) => self.set_status(format!("Create user failed: {}", sys::status(e)), Tone::Danger),
                }
            }
            Msg::SelectApp(i) => self.sel_app = i,
            Msg::LaunchSelectedApp => {
                if let Some(a) = self.apps.get(self.sel_app).cloned() {
                    match appmgr::launch(self.app_admin, a.name_str()) {
                        Ok(_) => {
                            self.refresh_apps();
                            self.set_status(format!("Launched {}", a.title_str()), Tone::Ok);
                        }
                        Err(e) => self.set_status(format!("Launch failed: {}", sys::status(e)), Tone::Danger),
                    }
                }
            }
            Msg::ToggleAppPin => {
                if let Some(a) = self.apps.get(self.sel_app).cloned() {
                    let want = !a.pinned;
                    match appmgr::set_pin(self.app_admin, a.name_str(), want) {
                        Ok(()) => {
                            self.refresh_apps();
                            self.set_status(
                                format!("{} {} taskbar", if want { "Pinned" } else { "Unpinned" }, a.title_str()),
                                Tone::Ok,
                            );
                        }
                        Err(e) => self.set_status(format!("Taskbar pin update failed: {}", sys::status(e)), Tone::Danger),
                    }
                }
            }
            Msg::ToggleAppPerm(bit) => {
                if let Some(a) = self.apps.get(self.sel_app).cloned() {
                    let was_on = (a.effective_perms & (1u32 << bit)) != 0;
                    let dec = if was_on { DECISION_DENIED } else { DECISION_GRANTED };
                    match appmgr::set_perm(self.app_admin, a.name_str(), bit, dec) {
                        Ok(()) => {
                            self.refresh_apps();
                            let pname = Permission::from_u8(bit).map_or("?", Permission::as_str);
                            self.set_status(
                                format!("{} {} for {}", if was_on { "Revoked" } else { "Granted" }, pname, a.name_str()),
                                Tone::Ok,
                            );
                        }
                        Err(e) => self.set_status(format!("Permission update failed: {}", sys::status(e)), Tone::Danger),
                    }
                }
            }
        }
    }
}

pub fn main(s: *const Startup) -> i32 {
    // SAFETY: `s` is the startup block pointer passed by the kernel.
    if !unsafe { libd::init(s, "settings") } {
        return 1;
    }
    run_app("settings", SettingsApp::new(), 1000)
}
