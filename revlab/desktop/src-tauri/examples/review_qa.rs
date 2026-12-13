//! macOS-only WebKit interaction test. Run explicitly; never linked into the App.
#[cfg(not(target_os = "macos"))]
fn main() {
    panic!("macOS required")
}

#[cfg(target_os = "macos")]
#[path = "../src/review_export.rs"]
#[allow(dead_code)]
mod review_export;
#[cfg(target_os = "macos")]
#[path = "../src/review_window.rs"]
mod review_window;

#[cfg(target_os = "macos")]
mod qa {
    use super::{review_export, review_window};
    use tauri::Manager;

    #[tauri::command]
    fn qa_status(app: tauri::AppHandle) -> Result<String, String> {
        let main = app.get_webview_window("main").ok_or("missing main")?;
        if !matches!(main.url().unwrap().path(), "" | "/" | "/index.html") {
            return Err("launcher navigated".into());
        }
        if app.webview_windows().len() > 2 {
            return Err("duplicate window".into());
        }
        Ok(match app.get_webview_window(review_window::LABEL) {
            None => "absent",
            Some(w) if w.is_visible().unwrap() => "visible",
            Some(_) => "hidden",
        }
        .into())
    }
    #[tauri::command]
    fn qa_action(app: tauri::AppHandle, action: String) -> Result<(), String> {
        match action.as_str() {
            "close" => app
                .get_webview_window(review_window::LABEL)
                .ok_or("missing review")?
                .close(),
            "show" => review_window::show(&app),
            _ => return Err("unsupported".into()),
        }
        .map_err(|e| e.to_string())
    }
    use objc2::{msg_send, runtime::AnyObject, sel};
    use objc2_foundation::{NSArray, NSString, NSURL};
    use std::{
        fs,
        sync::atomic::{AtomicUsize, Ordering},
        time::Duration,
    };
    use tauri::webview::PageLoadEvent;
    static CALLS: AtomicUsize = AtomicUsize::new(0);

    #[tauri::command]
    fn save_review_text(
        window: tauri::WebviewWindow,
        filename: String,
        text: String,
    ) -> Result<bool, String> {
        let n = CALLS.fetch_add(1, Ordering::SeqCst);
        let folder = std::env::temp_dir().join(format!("review-qa-{}-{}", std::process::id(), n));
        fs::create_dir(&folder).map_err(|e| e.to_string())?;
        let approved = "周日 🎨\r\n请带书\r\n书店";
        let expected = match n {
            0 | 1 => approved.to_owned(),
            2 => format!("01 · 日程 · v5\n\n{approved}\n\n────────\n\n02 · 议题 · v1\n\n原议题"),
            3 if filename == "01 · 日程.v8.review.txt"
                && text.starts_with("01 · 日程 · v8")
                && text.contains("在何处见面？")
                && text.contains("L3: 书店")
                && !text.contains("公园") =>
            {
                text.clone()
            }
            _ => return Err("unexpected panel or review snapshot".into()),
        };
        let result = review_export::mac::save(window, &filename, &text, |panel| {
            panel.setDirectoryURL(Some(&NSURL::from_directory_path(&folder).unwrap()));
            let mode = NSString::from_str("NSModalPanelRunLoopMode");
            let modes = NSArray::from_slice(&[&*mode]);
            // Only the test runner can select an output path; never accept one from JS.
            if n > 0 {
                return Ok(NSURL::from_file_path(&folder.join(&filename)));
            }
            let action = sel!(cancel:);
            // Schedule only this test's own NSSavePanel action on its modal run loop.
            unsafe {
                let _: () = msg_send![panel, performSelector: action, withObject: std::ptr::null::<AnyObject>(), afterDelay: 0.8_f64, inModes: &*modes];
            }
            review_export::mac::choose_file(panel)
        });
        eprintln!(
            "{} {filename} {result:?}",
            if n == 0 {
                "NSSavePanel cancel"
            } else {
                "fixture destination"
            }
        );
        let saved = result?;
        let file = folder.join(&filename);
        if saved != (n > 0)
            || if saved {
                fs::read(&file).ok().as_deref() != Some(expected.as_bytes())
            } else {
                file.exists()
            }
        {
            eprintln!("FAIL native bytes mismatch: {text:?}");
            return Err("unexpected bytes".into());
        }
        if saved {
            fs::remove_file(file).map_err(|e| e.to_string())?;
        }
        fs::remove_dir(folder).map_err(|e| e.to_string())?;
        Ok(saved)
    }
    #[tauri::command]
    fn report(app: tauri::AppHandle, stage: String) {
        eprintln!("{stage}");
        if stage.starts_with("FAIL") {
            app.exit(1);
        }
        if stage == "DONE" {
            app.exit(if CALLS.load(Ordering::SeqCst) == 4 {
                0
            } else {
                1
            });
        }
    }
    pub fn run() {
        let narrow = std::env::args().nth(1).as_deref() == Some("narrow");
        let mut context = tauri::generate_context!();
        context.config_mut().identifier = "io.artex.review.qa".into();
        let window = &mut context.config_mut().app.windows[0];
        let mut profile = [0; 16];
        getrandom::getrandom(&mut profile).unwrap();
        window.profile_identifier = Some(profile);
        window.title = "ARTEX · 文稿审阅 QA".into();
        if narrow {
            window.width = 1024.;
            window.height = 680.;
        }
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(55));
            eprintln!("FAIL timeout");
            std::process::exit(1)
        });
        tauri::Builder::default()
            .setup(|app| {
                review_window::install(app)?;
                let menu = app.menu().unwrap();
                let sub = menu.get(tauri::menu::WINDOW_SUBMENU_ID).unwrap();
                assert!(sub
                    .as_submenu()
                    .unwrap()
                    .get(review_window::MENU_ID)
                    .is_some());
                eprintln!("PASS Window menu registration");
                Ok(())
            })
            .invoke_handler(tauri::generate_handler![
                save_review_text,
                report,
                qa_status,
                qa_action,
                review_window::open_review_window,
                review_window::dismiss_review_window
            ])
            .on_page_load(move |view, page| {
                eprintln!("{:?} {}", page.event(), page.url());
                if matches!(page.event(), PageLoadEvent::Finished)
                    && page.url().scheme() == "tauri"
                    && page.url().host_str() == Some("localhost")
                {
                    if view.label() == review_window::LABEL {
                        let (w, h) = if narrow { (1024., 680.) } else { (1440., 900.) };
                        view.get_webview_window(review_window::LABEL)
                            .unwrap()
                            .set_size(tauri::LogicalSize::new(w, h))
                            .unwrap();
                    }
                    view.eval(format!(
                        "window.qaNarrow={narrow};window.qaVersion='{}';{}",
                        env!("CARGO_PKG_VERSION"),
                        include_str!("review_qa.js")
                    ))
                    .unwrap();
                }
            })
            .run(context)
            .unwrap();
    }
}
#[cfg(target_os = "macos")]
fn main() {
    qa::run()
}
