//! Independent, local-only release review utility. No launcher, tray, shell plugin, or service.
#[cfg(target_os = "macos")]
#[path = "../src/review_export.rs"]
mod review_export;
#[cfg(target_os = "macos")]
mod review_window {
    pub(super) const LABEL: &str = "text-review";
}

#[cfg(target_os = "macos")]
#[tauri::command]
fn dismiss_review_window(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != review_window::LABEL {
        return Err("Unexpected window".to_owned());
    }
    window.destroy().map_err(|e| e.to_string())
}
#[cfg(target_os = "macos")]
fn main() {
    let mut context = tauri::generate_context!();
    context.config_mut().app.windows.clear();
    context.config_mut().identifier = "io.artex.review.standalone".into();
    tauri::Builder::default()
        .setup(|app| {
            tauri::WebviewWindowBuilder::new(
                app,
                review_window::LABEL,
                tauri::WebviewUrl::App("review.html".into()),
            )
            .title("ARTEX Review 3.0 · RC1")
            .inner_size(1180., 780.)
            .min_inner_size(820., 560.)
            .center()
            .initialization_script("window.__REVIEW_STANDALONE__ = true;")
            .on_navigation(|url| {
                url.scheme() == "tauri"
                    && url.host_str() == Some("localhost")
                    && url.path() == "/review.html"
            })
            .build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            review_export::save_review_text,
            dismiss_review_window
        ])
        .run(context)
        .expect("Could not start Review");
}
#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("Use the offline HTML build on this platform.");
}
