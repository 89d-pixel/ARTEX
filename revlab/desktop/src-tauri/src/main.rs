// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Some(code) = artex_revlab_desktop_lib::managed_services_watchdog() {
        std::process::exit(code);
    }
    artex_revlab_desktop_lib::run();
}
