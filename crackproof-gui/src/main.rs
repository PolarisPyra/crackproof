//! Native desktop entry point. The browser entry lives in the
//! `crackproof-web` crate.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(not(target_arch = "wasm32"))]
fn main() -> eframe::Result {
    let viewport = egui::ViewportBuilder::default()
        .with_title("CrackProof Unpacker")
        .with_app_id("crackproof-gui")
        .with_inner_size([1100.0, 720.0])
        .with_min_inner_size([720.0, 480.0])
        .with_drag_and_drop(true);
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "CrackProof Unpacker",
        options,
        Box::new(|cc| Ok(Box::new(crackproof_gui::App::new(cc)))),
    )
}

// The wasm package never builds this bin; keep it a no-op so any
// whole-workspace wasm build still links.
#[cfg(target_arch = "wasm32")]
fn main() {}
