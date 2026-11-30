//! D-OS core native GUI applications (`files`, `editor`, `browse`, `settings`, `sysmon`, `oobe`, `compat`).

#![no_std]

extern crate alloc;

mod browse;
mod common;
mod compat;
mod editor;
mod files;
mod js_bridge;
mod oobe;
mod settings;
mod sysmon;

libd::entry!(dx_browse, browse::main);
libd::entry!(dx_files, files::main);
libd::entry!(dx_editor, editor::main);
libd::entry!(dx_settings, settings::main);
libd::entry!(dx_sysmon, sysmon::main);
libd::entry!(dx_oobe, oobe::main);
libd::entry!(dx_compat, compat::main);
