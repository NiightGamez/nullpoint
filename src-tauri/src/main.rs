// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if std::env::args().any(|arg| arg == "--headless") {
        discord_p2p_lib::run_headless();
    } else {
        discord_p2p_lib::run();
    }
}
