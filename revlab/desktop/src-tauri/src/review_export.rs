#[tauri::command]
pub(crate) fn save_review_text(
    window: tauri::WebviewWindow,
    filename: String,
    text: String,
) -> Result<bool, String> {
    #[cfg(target_os = "macos")]
    {
        mac::save(window, &filename, &text, mac::choose_file)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (window, filename, text);
        Err("此平台使用浏览器下载".into())
    }
}

#[cfg(target_os = "macos")]
pub(crate) mod mac {
    use objc2::{rc::Retained, MainThreadMarker};
    use objc2_app_kit::{NSModalResponseCancel, NSModalResponseOK, NSSavePanel};
    use objc2_foundation::{NSData, NSString, NSURL};
    use tauri::Url;

    pub(super) fn check_request(page: &Url, filename: &str) -> Result<(), String> {
        if page.scheme() != "tauri"
            || page.host_str() != Some("localhost")
            || page.path() != "/review.html"
        {
            return Err("请从本机文稿审阅页导出".into());
        }
        if filename.starts_with('.')
            || !(filename.ends_with(".txt") || filename.ends_with(".json"))
            || filename.len() > 255
            || filename.contains(['/', '\\', ':'])
            || filename.chars().any(char::is_control)
        {
            return Err("导出文件名无效".into());
        }
        Ok(())
    }

    fn write_selection(url: Option<&NSURL>, text: &str) -> Result<bool, String> {
        let Some(url) = url else { return Ok(false) };
        if !url.isFileURL() || !NSData::with_bytes(text.as_bytes()).writeToURL_atomically(url, true)
        {
            return Err("文稿写入失败".into());
        }
        Ok(true)
    }

    pub(crate) fn save(
        window: tauri::WebviewWindow,
        filename: &str,
        text: &str,
        choose: impl FnOnce(&NSSavePanel) -> Result<Option<Retained<NSURL>>, String>,
    ) -> Result<bool, String> {
        if window.label() != crate::review_window::LABEL {
            return Err("非本机审阅窗口请求".into());
        }
        check_request(&window.url().map_err(|e| e.to_string())?, filename)?;
        let mtm = MainThreadMarker::new().ok_or("需要在主线程打开保存窗口")?;
        let panel = NSSavePanel::savePanel(mtm);
        panel.setTitle(Some(&NSString::from_str("导出文本")));
        panel.setCanCreateDirectories(true);
        panel.setNameFieldStringValue(&NSString::from_str(filename));
        let url = choose(&panel)?;
        write_selection(url.as_deref(), text)
    }

    pub(crate) fn choose_file(panel: &NSSavePanel) -> Result<Option<Retained<NSURL>>, String> {
        let response = panel.runModal();
        if response == NSModalResponseCancel {
            return Ok(None);
        }
        if response != NSModalResponseOK {
            return Err("系统保存窗口未完成".into());
        }
        let url = panel.URL().ok_or("没有选择保存位置")?;
        Ok(Some(url))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn export_is_local_and_has_no_supplied_path() {
            let page = Url::parse("tauri://localhost/review.html").unwrap();
            assert!(check_request(&page, "文稿.txt").is_ok());
            assert!(check_request(&page, "report.json").is_ok());
            assert!(check_request(&page, "../report.json").is_err());
            for name in [
                "../x.txt",
                "dir/x.txt",
                ".hidden.txt",
                "x.html",
                "bad\n.txt",
            ] {
                assert!(check_request(&page, name).is_err());
            }
            for url in [
                "https://example.org/review.html",
                "tauri://localhost/index.html",
                "tauri://other/review.html",
            ] {
                assert!(check_request(&Url::parse(url).unwrap(), "x.txt").is_err());
            }
        }
        #[test]
        fn export_cancel_write_failure_and_exact_utf8() {
            let folder = std::env::temp_dir().join(format!("revlab-export-{}", std::process::id()));
            std::fs::create_dir(&folder).unwrap();
            let path = folder.join("示例.txt");
            assert_eq!(write_selection(None, "cancel"), Ok(false));
            assert!(!path.exists());
            let url = NSURL::from_file_path(&path).unwrap();
            let body = "保留 🎨\r\n第二行\n";
            assert_eq!(write_selection(Some(&url), body), Ok(true));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), body);
            let missing = NSURL::from_file_path(&folder.join("missing/x.txt")).unwrap();
            assert!(write_selection(Some(&missing), body).is_err());
            std::fs::remove_file(path).unwrap();
            std::fs::remove_dir(folder).unwrap();
        }
    }
}
