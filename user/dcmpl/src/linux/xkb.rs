//! The keyboard as Wayland clients see it: a complete XKB keymap (US layout, plus one key per
//! Latin-1 character so any of them can be typed) sent with `wl_keyboard.keymap`, and the
//! translation of D-AWMI key events (characters and special keys, with modifier bits) into
//! evdev key codes and XKB modifier masks. Characters come already translated by the D-OS
//! keyboard layout, so the keymap only has to name them.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use libd::proto::key;

/// XKB real modifier masks (`wl_keyboard.modifiers`).
pub const MOD_SHIFT: u32 = 1;
pub const MOD_CTRL: u32 = 4;
pub const MOD_ALT: u32 = 8;
pub const MOD_SUPER: u32 = 64;

/// Spare key codes (evdev + 8) for Latin-1 characters 0xA0..=0xFF.
const LATIN1_BASE: u32 = 140;

/// US layout: (xkb key name, evdev code, level 1 keysym, level 2 keysym).
const KEYS: &[(&str, u32, &str, &str)] = &[
    ("TLDE", 41, "grave", "asciitilde"),
    ("AE01", 2, "1", "exclam"),
    ("AE02", 3, "2", "at"),
    ("AE03", 4, "3", "numbersign"),
    ("AE04", 5, "4", "dollar"),
    ("AE05", 6, "5", "percent"),
    ("AE06", 7, "6", "asciicircum"),
    ("AE07", 8, "7", "ampersand"),
    ("AE08", 9, "8", "asterisk"),
    ("AE09", 10, "9", "parenleft"),
    ("AE10", 11, "0", "parenright"),
    ("AE11", 12, "minus", "underscore"),
    ("AE12", 13, "equal", "plus"),
    ("AD01", 16, "q", "Q"),
    ("AD02", 17, "w", "W"),
    ("AD03", 18, "e", "E"),
    ("AD04", 19, "r", "R"),
    ("AD05", 20, "t", "T"),
    ("AD06", 21, "y", "Y"),
    ("AD07", 22, "u", "U"),
    ("AD08", 23, "i", "I"),
    ("AD09", 24, "o", "O"),
    ("AD10", 25, "p", "P"),
    ("AD11", 26, "bracketleft", "braceleft"),
    ("AD12", 27, "bracketright", "braceright"),
    ("AC01", 30, "a", "A"),
    ("AC02", 31, "s", "S"),
    ("AC03", 32, "d", "D"),
    ("AC04", 33, "f", "F"),
    ("AC05", 34, "g", "G"),
    ("AC06", 35, "h", "H"),
    ("AC07", 36, "j", "J"),
    ("AC08", 37, "k", "K"),
    ("AC09", 38, "l", "L"),
    ("AC10", 39, "semicolon", "colon"),
    ("AC11", 40, "apostrophe", "quotedbl"),
    ("BKSL", 43, "backslash", "bar"),
    ("AB01", 44, "z", "Z"),
    ("AB02", 45, "x", "X"),
    ("AB03", 46, "c", "C"),
    ("AB04", 47, "v", "V"),
    ("AB05", 48, "b", "B"),
    ("AB06", 49, "n", "N"),
    ("AB07", 50, "m", "M"),
    ("AB08", 51, "comma", "less"),
    ("AB09", 52, "period", "greater"),
    ("AB10", 53, "slash", "question"),
    ("SPCE", 57, "space", "space"),
];

/// Keys with one symbol: (name, evdev code, keysym).
const SPECIAL: &[(&str, u32, &str)] = &[
    ("ESC", 1, "Escape"),
    ("BKSP", 14, "BackSpace"),
    ("TAB", 15, "Tab"),
    ("RTRN", 28, "Return"),
    ("LCTL", 29, "Control_L"),
    ("LFSH", 42, "Shift_L"),
    ("RTSH", 54, "Shift_R"),
    ("LALT", 56, "Alt_L"),
    ("CAPS", 58, "Caps_Lock"),
    ("FK01", 59, "F1"),
    ("FK02", 60, "F2"),
    ("FK03", 61, "F3"),
    ("FK04", 62, "F4"),
    ("FK05", 63, "F5"),
    ("FK06", 64, "F6"),
    ("FK07", 65, "F7"),
    ("FK08", 66, "F8"),
    ("FK09", 67, "F9"),
    ("FK10", 68, "F10"),
    ("FK11", 87, "F11"),
    ("FK12", 88, "F12"),
    ("HOME", 102, "Home"),
    ("UP", 103, "Up"),
    ("PGUP", 104, "Prior"),
    ("LEFT", 105, "Left"),
    ("RGHT", 106, "Right"),
    ("END", 107, "End"),
    ("DOWN", 108, "Down"),
    ("PGDN", 109, "Next"),
    ("INS", 110, "Insert"),
    ("DELE", 111, "Delete"),
    ("LWIN", 125, "Super_L"),
    ("MENU", 127, "Menu"),
];

/// The keymap text (NUL-terminated, as `wl_keyboard.keymap` wants it).
pub fn keymap() -> Vec<u8> {
    let mut s = String::with_capacity(16 * 1024);
    s.push_str("xkb_keymap {\nxkb_keycodes \"dos\" {\n minimum = 8;\n maximum = 255;\n");
    for (n, c, _, _) in KEYS {
        let _ = writeln!(s, " <{}> = {};", n, c + 8);
    }
    for (n, c, _) in SPECIAL {
        let _ = writeln!(s, " <{}> = {};", n, c + 8);
    }
    for k in 0..96u32 {
        let _ = writeln!(s, " <I{}> = {};", LATIN1_BASE + k, LATIN1_BASE + k);
    }
    s.push_str(" indicator 1 = \"Caps Lock\";\n};\n");
    s.push_str(
        "xkb_types \"dos\" {\n virtual_modifiers NumLock,Alt,Super;\n\
 type \"ONE_LEVEL\" { modifiers = none; level_name[Level1] = \"Any\"; };\n\
 type \"TWO_LEVEL\" { modifiers = Shift; map[Shift] = Level2; level_name[Level1] = \"Base\"; level_name[Level2] = \"Shift\"; };\n\
 type \"ALPHABETIC\" { modifiers = Shift+Lock; map[Shift] = Level2; map[Lock] = Level2; level_name[Level1] = \"Base\"; level_name[Level2] = \"Caps\"; };\n\
};\n",
    );
    s.push_str(
        "xkb_compatibility \"dos\" {\n virtual_modifiers NumLock,Alt,Super;\n\
 interpret Shift_L { action = SetMods(modifiers=Shift); };\n\
 interpret Shift_R { action = SetMods(modifiers=Shift); };\n\
 interpret Control_L { action = SetMods(modifiers=Control); };\n\
 interpret Alt_L { action = SetMods(modifiers=Mod1); };\n\
 interpret Super_L { action = SetMods(modifiers=Mod4); };\n\
 interpret Caps_Lock { action = LockMods(modifiers=Lock); };\n\
 indicator \"Caps Lock\" { whichModState = locked; modifiers = Lock; };\n\
};\n",
    );
    s.push_str("xkb_symbols \"dos\" {\n name[Group1] = \"English (US)\";\n");
    for (n, _, a, b) in KEYS {
        let alpha = a.len() == 1 && a.as_bytes()[0].is_ascii_lowercase();
        let ty = if alpha { "ALPHABETIC" } else if a == b { "ONE_LEVEL" } else { "TWO_LEVEL" };
        if a == b {
            let _ = writeln!(s, " key <{}> {{ type = \"{}\", [ {} ] }};", n, ty, a);
        } else {
            let _ = writeln!(s, " key <{}> {{ type = \"{}\", [ {}, {} ] }};", n, ty, a, b);
        }
    }
    for (n, _, sym) in SPECIAL {
        let _ = writeln!(s, " key <{}> {{ type = \"ONE_LEVEL\", [ {} ] }};", n, sym);
    }
    for k in 0..96u32 {
        let _ = writeln!(s, " key <I{}> {{ type = \"ONE_LEVEL\", [ U{:04X} ] }};", LATIN1_BASE + k, 0xA0 + k);
    }
    s.push_str(
        " modifier_map Shift { <LFSH>, <RTSH> };\n modifier_map Lock { <CAPS> };\n modifier_map Control { <LCTL> };\n modifier_map Mod1 { <LALT> };\n modifier_map Mod4 { <LWIN> };\n};\n};\n",
    );
    let mut v = s.into_bytes();
    v.push(0);
    v
}

/// A D-AWMI key value: the evdev key code, the modifiers it needs, pressed (or released).
pub fn translate(k: u32) -> Option<(u32, u32, bool)> {
    let pressed = k & key::RELEASE == 0;
    let mut mods = 0;
    if k & key::SHIFT != 0 {
        mods |= MOD_SHIFT;
    }
    if k & key::CTRL != 0 {
        mods |= MOD_CTRL;
    }
    if k & key::ALT != 0 {
        mods |= MOD_ALT;
    }
    if k & key::SUPER != 0 {
        mods |= MOD_SUPER;
    }
    let base = k & key::MASK;
    let special = |name: &str| SPECIAL.iter().find(|s| s.0 == name).map(|s| s.1);
    let code = match base {
        0x0A | 0x0D => special("RTRN")?,
        0x08 | 0x7F => special("BKSP")?,
        0x09 => special("TAB")?,
        0x1B => special("ESC")?,
        // Control codes: the letter with Control.
        0x01..=0x1A => {
            mods |= MOD_CTRL;
            let c = (base as u8 - 1 + b'a') as char;
            return ascii(c).map(|(code, _)| (code, mods, pressed));
        }
        key::UP => special("UP")?,
        key::DOWN => special("DOWN")?,
        key::LEFT => special("LEFT")?,
        key::RIGHT => special("RGHT")?,
        key::HOME => special("HOME")?,
        key::END => special("END")?,
        key::PAGE_UP => special("PGUP")?,
        key::PAGE_DOWN => special("PGDN")?,
        key::INSERT => special("INS")?,
        key::DELETE => special("DELE")?,
        key::META => special("LWIN")?,
        f @ key::F1..=key::F12 => {
            let n = f - key::F1;
            return Some((if n < 10 { 59 + n } else { 87 + n - 10 }, mods, pressed));
        }
        0xA0..=0xFF => return Some((LATIN1_BASE - 8 + (base - 0xA0), mods & !MOD_SHIFT, pressed)),
        c if (0x20..0x7F).contains(&c) => {
            let (code, shift) = ascii(c as u8 as char)?;
            // The character itself says whether Shift was needed (layouts differ).
            if shift { mods |= MOD_SHIFT } else { mods &= !MOD_SHIFT }
            code
        }
        _ => return None,
    };
    Some((code, mods, pressed))
}

/// A printable ASCII character: (evdev code, needs Shift).
fn ascii(c: char) -> Option<(u32, bool)> {
    let mut buf = [0u8; 4];
    let s: &str = c.encode_utf8(&mut buf);
    let named = match c {
        ' ' => "space",
        '`' => "grave",
        '~' => "asciitilde",
        '!' => "exclam",
        '@' => "at",
        '#' => "numbersign",
        '$' => "dollar",
        '%' => "percent",
        '^' => "asciicircum",
        '&' => "ampersand",
        '*' => "asterisk",
        '(' => "parenleft",
        ')' => "parenright",
        '-' => "minus",
        '_' => "underscore",
        '=' => "equal",
        '+' => "plus",
        '[' => "bracketleft",
        '{' => "braceleft",
        ']' => "bracketright",
        '}' => "braceright",
        ';' => "semicolon",
        ':' => "colon",
        '\'' => "apostrophe",
        '"' => "quotedbl",
        '\\' => "backslash",
        '|' => "bar",
        ',' => "comma",
        '<' => "less",
        '.' => "period",
        '>' => "greater",
        '/' => "slash",
        '?' => "question",
        _ => s,
    };
    KEYS.iter().find_map(|(_, code, a, b)| {
        if *a == named {
            Some((*code, false))
        } else if *b == named {
            Some((*code, true))
        } else {
            None
        }
    })
}
