use sha2::{Digest, Sha256};
use std::io::{self, Read};
use tauri::{ipc::Invoke, Url, Wry};

pub(super) fn guard(dispatch: impl Fn(Invoke<Wry>) -> bool) -> impl Fn(Invoke<Wry>) -> bool {
    move |invoke| {
        let view = invoke.message.webview();
        if view
            .url()
            .is_ok_and(|url| permitted(view.label(), &url, invoke.message.command()))
        {
            dispatch(invoke)
        } else {
            invoke.resolver.reject("此页面无权调用本机命令");
            true
        }
    }
}

fn permitted(label: &str, url: &Url, command: &str) -> bool {
    // The main webview also displays remote content. Never trust its label alone.
    let local = if cfg!(windows) {
        url.scheme() == "http" && url.host_str() == Some("tauri.localhost")
    } else {
        url.scheme() == "tauri" && url.host_str() == Some("localhost")
    };
    if !local || !url.username().is_empty() || url.password().is_some() || url.port().is_some() {
        return false;
    }
    match (label, url.path()) {
        ("main", "" | "/" | "/index.html") => matches!(
            command,
            "desktop_build"
                | "get_hostd_status"
                | "restart_hostd"
                | "get_hostd_config"
                | "set_hostd_config"
                | "get_server_url"
                | "set_server_url"
                | "workbench_readiness"
                | "open_artex_ui"
                | "open_review_window"
        ),
        #[cfg(target_os = "macos")]
        (crate::review_window::LABEL, "/review.html") => {
            matches!(command, "save_review_text" | "dismiss_review_window")
        }
        _ => false,
    }
}

fn fingerprint(mut reader: impl Read) -> io::Result<String> {
    let mut digest = Sha256::new();
    let mut buffer = [0; 32768];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            return Ok(digest
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect());
        }
        digest.update(&buffer[..count]);
    }
}

#[tauri::command]
pub(super) async fn desktop_build() -> Result<(&'static str, String), String> {
    tauri::async_runtime::spawn_blocking(|| {
        std::env::current_exe()
            .and_then(std::fs::File::open)
            .and_then(fingerprint)
            .map(|hash| (env!("CARGO_PKG_VERSION"), hash))
            .map_err(|_| "无法读取桌面程序指纹".to_string())
    })
    .await
    .map_err(|_| "无法获取桌面版本".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_launcher_can_access_configuration() {
        let base = if cfg!(windows) {
            "http://tauri.localhost/"
        } else {
            "tauri://localhost/"
        };
        let launcher = Url::parse(base).unwrap();
        assert!(permitted("main", &launcher, "desktop_build"));
        assert!(permitted(
            "main",
            &launcher.join("index.html").unwrap(),
            "get_hostd_config"
        ));
        assert!(!permitted("main", &launcher, "unknown"));
        assert!(!permitted("main", &launcher, "save_review_text"));
        assert!(!permitted("text-review", &launcher, "set_server_url"));
        let review = launcher.join("review.html").unwrap();
        assert!(!permitted("text-review", &review, "get_hostd_status"));
        assert!(!permitted("main", &review, "restart_hostd"));
        #[cfg(target_os = "macos")]
        assert!(permitted("text-review", &review, "save_review_text"));
    }

    #[test]
    fn reject_remote_and_lookalike_origins() {
        for raw in [
            "https://example.org/index.html",
            "http://localhost/",
            "http://127.0.0.1/",
            "tauri://localhost.example.org/",
            "tauri://localhost:9000/",
            "tauri://user@localhost/",
            "http://tauri.localhost:8080/",
            "about:blank",
        ] {
            let url = Url::parse(raw).unwrap();
            assert!(!permitted("main", &url, "set_hostd_config"), "{raw}");
        }
    }

    #[test]
    fn fingerprint_is_sha256() {
        assert_eq!(
            fingerprint(&b"abc"[..]).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
