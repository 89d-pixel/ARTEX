//! Local text review, independent of whichever page is loaded in the main window.
use tauri::menu::{MenuItem, WINDOW_SUBMENU_ID};
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent};

pub const LABEL: &str = "text-review";
pub const MENU_ID: &str = "open_text_review";
pub const TRAY_ID: &str = "tray_text_review";

pub fn install(app: &tauri::App) -> tauri::Result<()> {
    let menu = match app.menu() {
        Some(menu) => menu,
        None => {
            let menu = tauri::menu::Menu::default(app.handle())?;
            app.set_menu(menu.clone())?;
            menu
        }
    };
    let item = MenuItem::with_id(app, MENU_ID, "文稿审阅", true, Some("CmdOrCtrl+Shift+E"))?;
    if let Some(sub) = menu
        .get(WINDOW_SUBMENU_ID)
        .and_then(|m| m.as_submenu().cloned())
    {
        sub.prepend(&item)?;
    } else {
        let sub = tauri::menu::Submenu::with_items(app, "文稿", true, &[&item])?;
        menu.append(&sub)?;
    }
    app.on_menu_event(|handle, event| {
        if matches!(event.id().as_ref(), MENU_ID | TRAY_ID) {
            if let Err(e) = show(handle) {
                eprintln!("无法打开文稿审阅: {e}");
            }
        }
    });
    Ok(())
}

fn is_local(url: &tauri::Url) -> bool {
    url.scheme() == "tauri" && url.host_str() == Some("localhost") && url.port().is_none()
}

pub fn show(app: &AppHandle) -> tauri::Result<()> {
    if let Some(existing) = app.get_webview_window(LABEL) {
        existing.show()?;
        if existing.is_minimized()? {
            existing.unminimize()?;
        }
        return existing.set_focus();
    }
    let mut builder = WebviewWindowBuilder::new(app, LABEL, WebviewUrl::App("review.html".into()))
        .title("ARTEX RevLab · 文稿审阅")
        .inner_size(1180., 780.)
        .min_inner_size(820., 560.)
        .center()
        .on_navigation(|url| is_local(url) && url.path() == "/review.html");
    // Use the same WebKit storage partition as the launcher, including isolated test profiles.
    if let Some(config) = app.config().app.windows.iter().find(|w| w.label == "main") {
        builder = builder.incognito(config.incognito);
        if let Some(id) = config.profile_identifier {
            builder = builder.profile_identifier(id);
        }
    }
    let view = builder.build()?;
    let handle = app.clone();
    view.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            // The red window button must not discard a draft. Explicit in-page close is guarded by React.
            api.prevent_close();
            if let Some(w) = handle.get_webview_window(LABEL) {
                let _ = w.hide();
            }
        }
    });
    view.set_focus()
}

#[tauri::command]
pub(crate) fn open_review_window(window: WebviewWindow) -> Result<(), String> {
    let url = window.url().map_err(|e| e.to_string())?;
    if window.label() != "main"
        || !is_local(&url)
        || !matches!(url.path(), "/" | "/index.html" | "")
    {
        return Err("请从本机控制台打开文稿审阅".into());
    }
    show(window.app_handle()).map_err(|e| e.to_string())
}

#[tauri::command]
pub(crate) fn dismiss_review_window(window: WebviewWindow) -> Result<(), String> {
    let url = window.url().map_err(|e| e.to_string())?;
    if window.label() != LABEL || !is_local(&url) || url.path() != "/review.html" {
        return Err("非本机审阅窗口".into());
    }
    window.destroy().map_err(|e| e.to_string())
}
