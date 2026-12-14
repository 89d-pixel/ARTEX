mod desktop_ipc;
mod managed_services;
pub use managed_services::watchdog as managed_services_watchdog;
mod review_export;
#[cfg(target_os = "macos")]
mod review_window;

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, Url, WindowEvent};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8787";
const DEFAULT_HOSTD_LISTEN: &str = "127.0.0.1:9100";
const DEFAULT_WORKBENCH_PATH: &str = "/function/revlab";
const TRAY_ID: &str = "revlab-tray";
const CONFIG_FILE_NAME: &str = "config.json";
const MAX_LOG_LINES: usize = 80;
const ALLOWED_TOOL_ENV_KEYS: &[&str] = &[
    "REVLAB_IDA_PATH",
    "REVLAB_NEVERD_PATH",
    "GHIDRA_INSTALL_DIR",
    "REVLAB_PYTHON",
    "ANDROID_HOME",
    "ANDROID_SDK_ROOT",
    "REVLAB_X64DBG_PATH",
    "UNIDBG_HOME",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopConfig {
    pub server_url: String,
    pub hostd_token: String,
    #[serde(default = "default_hostd_listen")]
    pub hostd_listen: String,
    #[serde(default)]
    pub hostd_register_url: String,
    #[serde(default)]
    pub hostd_register_token: String,
    #[serde(default)]
    pub hostd_endpoint: String,
    #[serde(default)]
    pub tool_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostdConfigDto {
    pub server_url: String,
    pub hostd_listen: String,
    pub hostd_register_url: String,
    pub hostd_endpoint: String,
    pub token_configured: bool,
    pub register_token_configured: bool,
    pub tool_env: BTreeMap<String, String>,
}

fn default_hostd_listen() -> String {
    DEFAULT_HOSTD_LISTEN.to_string()
}

impl Default for DesktopConfig {
    fn default() -> Self {
        let env_token = std::env::var("ARTEX_REVLAB_HOSTD_TOKEN")
            .ok()
            .or_else(|| std::env::var("REVLAB_HOSTD_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let env_register = std::env::var("ARTEX_REVLAB_HOSTD_REGISTER_URL")
            .ok()
            .or_else(|| std::env::var("REVLAB_REGISTER_URL").ok())
            .and_then(|s| normalize_register_url(&s).ok())
            .unwrap_or_default();
        let env_register_token = std::env::var("REVLAB_REGISTER_TOKEN")
            .ok()
            .or_else(|| std::env::var("ARTEX_REVLAB_REGISTER_TOKEN").ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && !s.chars().any(|c| c.is_control()))
            .unwrap_or_default();
        let env_endpoint = std::env::var("REVLAB_HOSTD_ENDPOINT")
            .ok()
            .and_then(|s| normalize_register_url(&s).ok())
            .unwrap_or_default();
        Self {
            server_url: DEFAULT_SERVER_URL.to_string(),
            hostd_token: env_token.unwrap_or_else(generate_secure_token),
            hostd_listen: DEFAULT_HOSTD_LISTEN.to_string(),
            hostd_register_url: env_register,
            hostd_register_token: env_register_token,
            hostd_endpoint: env_endpoint,
            tool_env: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeviceSummaryDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub abi: String,
    #[serde(default)]
    pub online: bool,
    #[serde(default)]
    pub adb_addr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostdStatus {
    pub process_running: bool,
    pub pid: Option<u32>,
    pub healthy: bool,
    pub listen_addr: String,
    pub endpoint: String,
    pub workspace_root: String,
    pub version: Option<String>,
    pub uptime_sec: Option<i64>,
    pub host_id: Option<String>,
    pub host_name: Option<String>,
    pub os: Option<String>,
    pub arch: Option<String>,
    pub tools: Vec<String>,
    pub tool_paths: BTreeMap<String, String>,
    pub python_path: Option<String>,
    pub python_modules: BTreeMap<String, bool>,
    pub avd_names: Vec<String>,
    pub devices: Vec<DeviceSummaryDto>,
    pub ida_detected: bool,
    pub ida_summary: String,
    pub neverd_detected: bool,
    pub neverd_summary: String,
    pub ghidra_detected: bool,
    pub ghidra_summary: String,
    pub frida_detected: bool,
    pub frida_summary: String,
    pub emulator_count: usize,
    pub online_device_count: usize,
    pub emulator_summary: String,
    pub recent_logs: Vec<String>,
    pub error: Option<String>,
}

struct HostdRuntime {
    child: Option<CommandChild>,
    pid: Option<u32>,
    last_error: Option<String>,
    logs: VecDeque<String>,
}

impl Default for HostdRuntime {
    fn default() -> Self {
        Self {
            child: None,
            pid: None,
            last_error: None,
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
        }
    }
}

pub struct AppState {
    config: Mutex<DesktopConfig>,
    config_path: PathBuf,
    workspace_root: PathBuf,
    launcher_url: Mutex<Option<Url>>,
    hostd: Mutex<HostdRuntime>,
    shutting_down: AtomicBool,
    shutdown_finished: AtomicBool,
    services: Mutex<Option<std::process::Child>>,
    lifecycle_mu: tauri::async_runtime::Mutex<()>,
    http: reqwest::Client,
}

impl AppState {
    fn push_log(&self, line: String) {
        if let Ok(mut rt) = self.hostd.lock() {
            if rt.logs.len() >= MAX_LOG_LINES {
                rt.logs.pop_front();
            }
            rt.logs.push_back(line);
        }
    }

    fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Marks the app as shutting down and returns true only on the first call.
    fn mark_shutting_down(&self) -> bool {
        !self.shutting_down.swap(true, Ordering::SeqCst)
    }
}

fn ensure_not_shutting_down(flag: &AtomicBool, action: &str) -> Result<(), String> {
    if flag.load(Ordering::SeqCst) {
        Err(format!("应用正在退出，已取消{action} revlab-hostd"))
    } else {
        Ok(())
    }
}

fn generate_secure_token() -> String {
    let mut bytes = [0u8; 32];
    if getrandom::getrandom(&mut bytes).is_err() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id() as u128;
        let mixed = nanos ^ (pid << 64) ^ 0x9e37_79b9_7f4a_7c15_u128;
        let fallback = mixed.to_le_bytes();
        for (idx, b) in bytes.iter_mut().enumerate() {
            *b = fallback[idx % fallback.len()].wrapping_add(idx as u8);
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn normalize_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ARTEX Server URL 不能为空".to_string());
    }
    let candidate = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    };
    let parsed = Url::parse(&candidate).map_err(|e| format!("URL 格式无效: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("仅支持 http/https 协议，当前为 {other}")),
    }
    if parsed.host_str().is_none() {
        return Err("URL 缺少有效主机名或 IP 地址".to_string());
    }
    let normalized = parsed.as_str().trim_end_matches('/').to_string();
    Ok(normalized)
}

fn normalize_hostd_listen(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| "监听地址格式无效，仅支持 127.0.0.1:<port> 或 0.0.0.0:<port>".to_string())?;
    if host != "127.0.0.1" && host != "0.0.0.0" {
        return Err(
            "监听地址仅允许 127.0.0.1:<port>（仅本机）或 0.0.0.0:<port>（允许 Docker 容器连接）"
                .to_string(),
        );
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "监听端口无效，须为 1024-65535 之间的整数".to_string())?;
    if port < 1024 {
        return Err("监听端口必须在 1024..=65535 范围内".to_string());
    }
    Ok(format!("{host}:{port}"))
}

fn normalize_register_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("自动注册 URL 格式无效: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "自动注册 URL 仅支持 http/https 协议，当前为 {other}"
            ))
        }
    }
    if parsed.host_str().is_none() {
        return Err("自动注册 URL 缺少有效主机名或 IP 地址".to_string());
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

fn sanitize_tool_env(raw: BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        let key = k.trim();
        if !ALLOWED_TOOL_ENV_KEYS.contains(&key) {
            continue;
        }
        let val = v.trim();
        if val.is_empty() || val.chars().any(|c| c == '\0' || c == '\r' || c == '\n') {
            continue;
        }
        out.insert(key.to_string(), val.to_string());
    }
    out
}

fn local_health_endpoint(listen_addr: &str) -> String {
    let trimmed = listen_addr.trim();
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if host == "0.0.0.0" || host == "::" || host == "[::]" || host.is_empty() {
            return format!("http://127.0.0.1:{port}");
        }
    }
    format!("http://{trimmed}")
}

fn effective_hostd_endpoint(listen_addr: &str, configured_endpoint: &str) -> String {
    let trimmed = configured_endpoint.trim();
    if !trimmed.is_empty() {
        return trimmed.trim_end_matches('/').to_string();
    }
    let listen = listen_addr.trim();
    if let Some((host, port)) = listen.rsplit_once(':') {
        if host == "0.0.0.0" || host == "::" || host == "[::]" || host.is_empty() {
            return format!("http://host.docker.internal:{port}");
        }
    }
    String::new()
}

fn backup_corrupt_config(path: &Path) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(CONFIG_FILE_NAME);
    let backup = path.with_file_name(format!("{file_name}.corrupt.{ts}"));
    let _ = fs::rename(path, &backup);
}

fn load_or_init_config(path: &Path) -> Result<DesktopConfig, String> {
    if path.exists() {
        match fs::read_to_string(path) {
            Ok(raw) => match serde_json::from_str::<DesktopConfig>(&raw) {
                Ok(mut cfg) => {
                    let mut changed = false;
                    if cfg.hostd_token.trim().is_empty() {
                        cfg.hostd_token = generate_secure_token();
                        changed = true;
                    }
                    let norm_listen = normalize_hostd_listen(&cfg.hostd_listen)
                        .unwrap_or_else(|_| DEFAULT_HOSTD_LISTEN.to_string());
                    if norm_listen != cfg.hostd_listen {
                        cfg.hostd_listen = norm_listen;
                        changed = true;
                    }
                    let norm_reg =
                        normalize_register_url(&cfg.hostd_register_url).unwrap_or_default();
                    if norm_reg != cfg.hostd_register_url {
                        cfg.hostd_register_url = norm_reg;
                        changed = true;
                    }
                    let norm_ep = normalize_register_url(&cfg.hostd_endpoint).unwrap_or_default();
                    if norm_ep != cfg.hostd_endpoint {
                        cfg.hostd_endpoint = norm_ep;
                        changed = true;
                    }
                    if cfg.hostd_register_token.chars().any(|c| c.is_control()) {
                        cfg.hostd_register_token.clear();
                        changed = true;
                    }
                    let clean_env = sanitize_tool_env(cfg.tool_env.clone());
                    if clean_env != cfg.tool_env {
                        cfg.tool_env = clean_env;
                        changed = true;
                    }
                    if normalize_server_url(&cfg.server_url).is_err() {
                        cfg.server_url = DEFAULT_SERVER_URL.to_string();
                        changed = true;
                    }
                    if changed {
                        save_config(path, &cfg)?;
                    }
                    return Ok(cfg);
                }
                Err(_) => {
                    // Never silently overwrite a corrupt config (it may hold a paired token).
                    backup_corrupt_config(path);
                }
            },
            Err(_) => {
                backup_corrupt_config(path);
            }
        }
    }

    let cfg = DesktopConfig::default();
    save_config(path, &cfg)?;
    Ok(cfg)
}

fn save_config(path: &Path, cfg: &DesktopConfig) -> Result<(), String> {
    let parent = path.parent().ok_or_else(|| "无效的配置路径".to_string())?;
    fs::create_dir_all(parent).map_err(|e| format!("创建配置目录失败: {e}"))?;
    let body = serde_json::to_string_pretty(cfg).map_err(|e| format!("序列化配置失败: {e}"))?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(CONFIG_FILE_NAME);
    let tmp_path = parent.join(format!(".{base_name}.tmp.{pid}.{nanos}"));

    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }

    let mut file = options
        .open(&tmp_path)
        .map_err(|e| format!("创建临时配置文件失败: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("收紧配置文件权限失败: {e}"));
        }
    }

    if let Err(e) = file.write_all(body.as_bytes()) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入配置文件失败: {e}"));
    }
    if let Err(e) = file.sync_all() {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("同步配置文件失败: {e}"));
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子替换配置文件失败: {e}"));
    }
    Ok(())
}

fn resolve_workspace_root(app: &AppHandle) -> PathBuf {
    if let Ok(override_dir) = std::env::var("ARTEX_REVLAB_WORKSPACE_ROOT") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let _ = fs::create_dir_all(&p);
            return p;
        }
    }
    let base = app
        .path()
        .app_data_dir()
        .unwrap_or_else(|_| std::env::temp_dir().join("artex-revlab"));
    let ws = base.join("workspace");
    let _ = fs::create_dir_all(&ws);
    ws
}

fn spawn_hostd(app: &AppHandle) -> Result<u32, String> {
    let state = app.state::<AppState>();
    ensure_not_shutting_down(&state.shutting_down, "启动")?;
    let (listen, token, register_url, register_token, configured_endpoint, tool_env) = {
        let cfg = state
            .config
            .lock()
            .map_err(|_| "配置锁已损坏".to_string())?;
        (
            cfg.hostd_listen.clone(),
            cfg.hostd_token.clone(),
            cfg.hostd_register_url.clone(),
            cfg.hostd_register_token.clone(),
            cfg.hostd_endpoint.clone(),
            cfg.tool_env.clone(),
        )
    };
    let workspace_root = state.workspace_root.to_string_lossy().to_string();

    // Pass bearer secrets strictly via environment variables (never CLI args,
    // which are visible to local users via `ps`).
    let mut sidecar_args: Vec<String> = vec![
        "--listen".to_string(),
        listen.clone(),
        "--workspace-root".to_string(),
        workspace_root,
    ];
    let effective_register = register_url.trim().to_string();
    if !effective_register.is_empty() {
        sidecar_args.push("--register-url".to_string());
        sidecar_args.push(effective_register);
    }
    let effective_endpoint = effective_hostd_endpoint(&listen, &configured_endpoint);
    if !effective_endpoint.is_empty() {
        sidecar_args.push("--endpoint".to_string());
        sidecar_args.push(effective_endpoint);
    }

    let mut sidecar_cmd = app
        .shell()
        .sidecar("revlab-hostd")
        .map_err(|e| format!("无法加载内嵌 revlab-hostd sidecar: {e}"))?
        .args(sidecar_args)
        .env("REVLAB_HOSTD_TOKEN", &token)
        .env("REVLAB_PARENT_PID", std::process::id().to_string());

    if !register_token.trim().is_empty() {
        sidecar_cmd = sidecar_cmd.env("REVLAB_REGISTER_TOKEN", register_token.trim());
    }

    let mut injected_keys = Vec::new();
    for (k, v) in &tool_env {
        let trimmed_val = v.trim();
        if ALLOWED_TOOL_ENV_KEYS.contains(&k.as_str()) && !trimmed_val.is_empty() {
            sidecar_cmd = sidecar_cmd.env(k, trimmed_val);
            injected_keys.push(k.as_str());
        }
    }

    let (mut rx, child) = sidecar_cmd
        .spawn()
        .map_err(|e| format!("启动 revlab-hostd 失败: {e}"))?;

    let pid = child.pid();
    let aborted_child = {
        let mut rt = state
            .hostd
            .lock()
            .map_err(|_| "hostd 状态锁已损坏".to_string())?;
        if state.is_shutting_down() {
            Some(child)
        } else {
            rt.child = Some(child);
            rt.pid = Some(pid);
            rt.last_error = None;
            None
        }
    };
    if let Some(child) = aborted_child {
        state.push_log(format!(
            "[desktop] shutdown raced with spawn; terminating revlab-hostd (pid={pid})"
        ));
        terminate_child_sync(pid, child, &state);
        return Err("应用正在退出，已中止新启动的 revlab-hostd".to_string());
    }
    if injected_keys.is_empty() {
        state.push_log(format!(
            "[desktop] spawned revlab-hostd (pid={pid}) on {listen}"
        ));
    } else {
        state.push_log(format!(
            "[desktop] spawned revlab-hostd (pid={pid}) on {listen} (env: {})",
            injected_keys.join(", ")
        ));
    }

    let app_handle = app.clone();
    tauri::async_runtime::spawn(async move {
        while let Some(event) = rx.recv().await {
            let st = app_handle.state::<AppState>();
            match event {
                CommandEvent::Stdout(bytes) => {
                    let line = String::from_utf8_lossy(&bytes).trim().to_string();
                    if !line.is_empty() {
                        st.push_log(format!("[stdout] {line}"));
                    }
                }
                CommandEvent::Stderr(bytes) => {
                    let line = String::from_utf8_lossy(&bytes).trim().to_string();
                    if !line.is_empty() {
                        st.push_log(format!("[stderr] {line}"));
                    }
                }
                CommandEvent::Error(err) => {
                    st.push_log(format!("[error] {err}"));
                    if let Ok(mut rt) = st.hostd.lock() {
                        rt.last_error = Some(err);
                    }
                }
                CommandEvent::Terminated(payload) => {
                    st.push_log(format!(
                        "[desktop] revlab-hostd (pid={pid}) exited: code={:?}, signal={:?}",
                        payload.code, payload.signal
                    ));
                    if let Ok(mut rt) = st.hostd.lock() {
                        if rt.pid == Some(pid) {
                            rt.child = None;
                            rt.pid = None;
                            if payload.code != Some(0) && payload.signal.is_none() {
                                rt.last_error = Some(format!(
                                    "revlab-hostd 异常退出 (code={:?})",
                                    payload.code
                                ));
                            }
                        }
                    }
                    let _ = app_handle.emit("revlab:hostd-exited", pid);
                    break;
                }
                _ => {}
            }
        }
    });

    Ok(pid)
}

fn terminate_child_sync(pid: u32, child: CommandChild, state: &AppState) {
    state.push_log(format!("[desktop] stopping revlab-hostd (pid={pid})"));

    // Send SIGTERM first on Unix so revlab-hostd can release ADB/scrcpy sessions gracefully.
    #[cfg(unix)]
    {
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status();
        // hostd has a five-second HTTP drain plus debugger cleanup. Do not kill it after 250ms.
        for _ in 0..80 {
            if !std::process::Command::new("/bin/kill").args(["-0", &pid.to_string()])
                .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                .status().is_ok_and(|s| s.success()) { break; }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    // CommandChild::kill terminates and reaps the sidecar after the graceful window.
    if let Err(err) = child.kill() {
        state.push_log(format!(
            "[desktop] failed to kill/reap revlab-hostd (pid={pid}): {err}"
        ));
    }
}

fn stop_hostd_sync(app: &AppHandle) {
    let state = app.state::<AppState>();
    let taken = {
        let mut rt = match state.hostd.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        let pid = rt.pid.take();
        let child = rt.child.take();
        (pid, child)
    };

    let (pid_opt, child_opt) = taken;
    if let Some(child) = child_opt {
        let pid = pid_opt.unwrap_or_else(|| child.pid());
        terminate_child_sync(pid, child, &state);
    }
}

/// Unified idempotent shutdown entrypoint used by tray exit and RunEvent::Exit.
/// Marks shutting_down=true under the hostd mutex before taking any running
/// child so concurrent spawn_hostd/restart_hostd calls can never leak an orphan.
fn shutdown_hostd_sync(app: &AppHandle) {
    let state = app.state::<AppState>();
    let first_shutdown = state.mark_shutting_down();
    if first_shutdown {
        state.push_log("[desktop] shutting down revlab-hostd".to_string());
    }
    stop_hostd_sync(app);
}

fn request_full_exit(app: &AppHandle) {
    let state = app.state::<AppState>();
    if !state.mark_shutting_down() { return; }
    state.push_log("[desktop] 正在关闭本机服务和容器，请稍候…".into());
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_title("ARTEX RevLab — 正在停止服务…");
    }
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = handle.state::<AppState>();
        let _guard = state.lifecycle_mu.lock().await;
        let work = handle.clone();
        let result = tauri::async_runtime::spawn_blocking(move || {
            stop_hostd_sync(&work);
            let state = work.state::<AppState>();
            let mut services = state.services.lock().map_err(|_| "服务状态锁损坏".to_string())?;
            if let Some(child) = services.as_mut() { managed_services::stop(child)?; }
            services.take();
            Ok::<(), String>(())
        }).await;
        match result {
            Ok(Ok(())) => {
                state.shutdown_finished.store(true, Ordering::SeqCst);
                handle.exit(0);
            }
            failure => {
                state.push_log(format!("[desktop] 服务未完全退出，应用保留以便重试: {failure:?}"));
                state.shutting_down.store(false, Ordering::SeqCst);
                let ui = handle.clone();
                let _ = handle.run_on_main_thread(move || {
                    navigate_to_launcher(&ui);
                    if let Some(w) = ui.get_webview_window("main") { let _ = w.set_title("ARTEX RevLab — 退出未完成，请查看服务日志"); }
                });
            }
        }
    });
}

fn update_tray_tooltip(app: &AppHandle, status: &HostdStatus) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let tip = if status.healthy {
            let ida = if status.ida_detected {
                "IDA✓"
            } else {
                "IDA-"
            };
            let neverd = if status.neverd_detected {
                "NeverD✓"
            } else {
                "NeverD-"
            };
            let frida = if status.frida_detected {
                "Frida✓"
            } else {
                "Frida-"
            };
            format!(
                "ARTEX RevLab — hostd 在线 ({ida} · {neverd} · {frida} · {}/{} 台设备)",
                status.online_device_count, status.emulator_count
            )
        } else if status.process_running {
            "ARTEX RevLab — hostd 启动中…".to_string()
        } else {
            "ARTEX RevLab — 本机 hostd 未运行".to_string()
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

fn parse_string_vec(val: Option<&Value>) -> Vec<String> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            out.push(s.to_string());
        } else if let Some(obj) = item.as_object() {
            let available = obj
                .get("available")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if !available {
                continue;
            }
            if let Some(id) = obj
                .get("id")
                .or_else(|| obj.get("name"))
                .and_then(|v| v.as_str())
            {
                out.push(id.to_string());
            }
        }
    }
    out
}

fn parse_string_map(val: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.insert(k.clone(), s.to_string());
            }
        }
    }
    out
}

fn parse_bool_map(val: Option<&Value>) -> BTreeMap<String, bool> {
    let mut out = BTreeMap::new();
    if let Some(obj) = val.and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(b) = v.as_bool() {
                out.insert(k.clone(), b);
            }
        }
    }
    out
}

fn parse_devices(val: Option<&Value>) -> Vec<DeviceSummaryDto> {
    let Some(arr) = val.and_then(|v| v.as_array()) else {
        return Vec::new();
    };
    arr.iter()
        .filter_map(|item| serde_json::from_value::<DeviceSummaryDto>(item.clone()).ok())
        .collect()
}

fn is_ida_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "ida"
        || lower.starts_with("ida_")
        || lower.starts_with("ida-")
        || lower.starts_with("idat")
        || lower.starts_with("idalib")
}

fn build_summaries(status: &mut HostdStatus) {
    // IDA Pro summary
    let ida_path = status
        .tool_paths
        .iter()
        .find(|(k, _)| is_ida_key(k))
        .map(|(k, v)| (k.clone(), v.clone()));
    let ida_tool = status.tools.iter().find(|t| is_ida_key(t)).cloned();

    if let Some((key, path)) = ida_path {
        status.ida_detected = true;
        status.ida_summary = format!("已就绪 ({key}: {path})");
    } else if let Some(tool) = ida_tool {
        status.ida_detected = true;
        status.ida_summary = format!("已就绪 ({tool})");
    } else {
        status.ida_detected = false;
        status.ida_summary = "未探测到 IDA Pro（可配置 REVLAB_IDA_PATH）".to_string();
    }

    // NeverD CLI summary
    let neverd_path = status
        .tool_paths
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().contains("neverd"))
        .map(|(k, v)| (k.clone(), v.clone()));
    let neverd_tool = status
        .tools
        .iter()
        .find(|t| t.to_ascii_lowercase().contains("neverd"))
        .cloned();

    if let Some((key, path)) = neverd_path {
        status.neverd_detected = true;
        status.neverd_summary = format!("已就绪 ({key}: {path})");
    } else if let Some(tool) = neverd_tool {
        status.neverd_detected = true;
        status.neverd_summary = format!("已就绪 ({tool})");
    } else {
        status.neverd_detected = false;
        status.neverd_summary = "未探测到 NeverD CLI（可配置 REVLAB_NEVERD_PATH）".to_string();
    }

    // Ghidra summary
    let ghidra_path = status
        .tool_paths
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().contains("ghidra"))
        .map(|(k, v)| (k.clone(), v.clone()));
    let ghidra_tool = status
        .tools
        .iter()
        .find(|t| t.to_ascii_lowercase().contains("ghidra"))
        .cloned();

    if let Some((key, path)) = ghidra_path {
        status.ghidra_detected = true;
        status.ghidra_summary = format!("已就绪 ({key}: {path})");
    } else if let Some(tool) = ghidra_tool {
        status.ghidra_detected = true;
        status.ghidra_summary = format!("已就绪 ({tool})");
    } else {
        status.ghidra_detected = false;
        status.ghidra_summary = "未探测到 Ghidra（可配置 GHIDRA_INSTALL_DIR）".to_string();
    }

    // Frida summary
    let frida_py = status
        .python_modules
        .iter()
        .any(|(k, v)| *v && k.to_ascii_lowercase().contains("frida"));
    let frida_tool = status
        .tools
        .iter()
        .find(|t| t.to_ascii_lowercase().contains("frida"))
        .cloned();
    let frida_path = status
        .tool_paths
        .iter()
        .find(|(k, _)| k.to_ascii_lowercase().contains("frida"))
        .map(|(_, v)| v.clone());

    if frida_py || frida_tool.is_some() || frida_path.is_some() {
        status.frida_detected = true;
        if let Some(py) = &status.python_path {
            status.frida_summary = format!("已就绪 ({py})");
        } else if let Some(p) = frida_path {
            status.frida_summary = format!("已就绪 ({p})");
        } else {
            status.frida_summary = "已就绪".to_string();
        }
    } else {
        status.frida_detected = false;
        status.frida_summary = "未探测到 Frida（可配置 REVLAB_PYTHON）".to_string();
    }

    // Emulators & devices summary
    status.emulator_count = status.devices.len();
    status.online_device_count = status.devices.iter().filter(|d| d.online).count();
    if !status.devices.is_empty() {
        let names: Vec<String> = status
            .devices
            .iter()
            .take(3)
            .map(|d| {
                let state = if d.online { "在线" } else { "离线" };
                let label = if !d.name.is_empty() { &d.name } else { &d.id };
                if !d.kind.is_empty() {
                    format!("{label} ({}/{state})", d.kind)
                } else {
                    format!("{label} ({state})")
                }
            })
            .collect();
        let suffix = if status.devices.len() > 3 {
            format!(" 等 {} 台", status.devices.len())
        } else {
            String::new()
        };
        status.emulator_summary = format!(
            "{}/{} 在线 · {}{}",
            status.online_device_count,
            status.emulator_count,
            names.join(", "),
            suffix
        );
    } else if !status.avd_names.is_empty() {
        status.emulator_summary = format!(
            "0 台在线 · 发现 {} 个 AVD ({})",
            status.avd_names.len(),
            status.avd_names.join(", ")
        );
    } else {
        status.emulator_summary = "未探测到在线模拟器或 USB 设备".to_string();
    }
}

async fn query_hostd_status(app: &AppHandle) -> HostdStatus {
    let state = app.state::<AppState>();
    let (listen_addr, token) = state
        .config
        .lock()
        .map(|c| (c.hostd_listen.clone(), c.hostd_token.clone()))
        .unwrap_or_else(|_| (DEFAULT_HOSTD_LISTEN.to_string(), String::new()));

    let (process_running, pid, last_error, recent_logs) = state
        .hostd
        .lock()
        .map(|rt| {
            (
                rt.child.is_some(),
                rt.pid,
                rt.last_error.clone(),
                rt.logs.iter().cloned().collect::<Vec<_>>(),
            )
        })
        .unwrap_or_else(|_| (false, None, Some("状态锁异常".to_string()), Vec::new()));

    // Always probe localhost (127.0.0.1:<port>) even when bound to 0.0.0.0:<port>;
    // connecting to 0.0.0.0 fails on Windows.
    let endpoint = local_health_endpoint(&listen_addr);
    let workspace_root = state.workspace_root.to_string_lossy().to_string();

    let mut status = HostdStatus {
        process_running,
        pid,
        healthy: false,
        listen_addr,
        endpoint: endpoint.clone(),
        workspace_root,
        version: None,
        uptime_sec: None,
        host_id: None,
        host_name: None,
        os: None,
        arch: None,
        tools: Vec::new(),
        tool_paths: BTreeMap::new(),
        python_path: None,
        python_modules: BTreeMap::new(),
        avd_names: Vec::new(),
        devices: Vec::new(),
        ida_detected: false,
        ida_summary: "等待探测…".to_string(),
        neverd_detected: false,
        neverd_summary: "等待探测…".to_string(),
        ghidra_detected: false,
        ghidra_summary: "等待探测…".to_string(),
        frida_detected: false,
        frida_summary: "等待探测…".to_string(),
        emulator_count: 0,
        online_device_count: 0,
        emulator_summary: "等待探测…".to_string(),
        recent_logs,
        error: last_error,
    };

    let health_url = format!("{endpoint}/health");
    let resp = state.http.get(&health_url).bearer_auth(&token).send().await;

    match resp {
        Ok(r) if r.status().is_success() => {
            if let Ok(json) = r.json::<Value>().await {
                let health_ok = json.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                status.version = json
                    .get("version")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                status.uptime_sec = json.get("uptime_sec").and_then(|v| v.as_i64());
                if let Some(ws) = json.get("workspace_root").and_then(|v| v.as_str()) {
                    if !ws.is_empty() {
                        status.workspace_root = ws.to_string();
                    }
                }

                let probe_obj = json.get("probe");
                let host_obj = json
                    .get("host")
                    .or_else(|| probe_obj.and_then(|p| p.get("host")));
                let has_auth_health = host_obj.is_some() || probe_obj.is_some();

                if let Some(host) = host_obj {
                    status.host_id = host
                        .get("id")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    status.host_name = host
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    status.os = host
                        .get("os")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    status.arch = host
                        .get("arch")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    status.tools = parse_string_vec(host.get("tools"));
                    status.devices = parse_devices(host.get("devices"));
                }

                if let Some(probe) = probe_obj {
                    status.tool_paths = parse_string_map(probe.get("tool_paths"));
                    status.python_path = probe
                        .get("python_path")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string());
                    status.python_modules = parse_bool_map(probe.get("python_modules"));
                    status.avd_names = parse_string_vec(probe.get("avd_names"));
                    if status.devices.is_empty() {
                        status.devices = parse_devices(probe.get("devices"));
                    }
                }

                // When /health omits host/probe (e.g. token mismatch or port conflict with
                // another revlab-hostd / unrelated HTTP service), verify via /v1/probe and
                // NEVER falsely mark healthy or wipe rt.last_error!
                if !has_auth_health {
                    let probe_url = format!("{endpoint}/v1/probe");
                    match state.http.get(&probe_url).bearer_auth(&token).send().await {
                        Ok(pr) if pr.status().is_success() => {
                            if let Ok(pjson) = pr.json::<Value>().await {
                                if let Some(host) = pjson.get("host") {
                                    status.host_id = host
                                        .get("id")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string());
                                    status.host_name = host
                                        .get("name")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string());
                                    status.os = host
                                        .get("os")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string());
                                    status.arch = host
                                        .get("arch")
                                        .and_then(|v| v.as_str())
                                        .map(|s| s.to_string());
                                    status.tools = parse_string_vec(host.get("tools"));
                                    status.devices = parse_devices(host.get("devices"));
                                }
                                status.tool_paths = parse_string_map(pjson.get("tool_paths"));
                                status.python_path = pjson
                                    .get("python_path")
                                    .and_then(|v| v.as_str())
                                    .filter(|s| !s.is_empty())
                                    .map(|s| s.to_string());
                                status.python_modules = parse_bool_map(pjson.get("python_modules"));
                                status.avd_names = parse_string_vec(pjson.get("avd_names"));
                                if status.devices.is_empty() {
                                    status.devices = parse_devices(pjson.get("devices"));
                                }
                                status.healthy = health_ok
                                    && (status.host_id.is_some() || !status.tool_paths.is_empty());
                                if status.healthy && status.process_running {
                                    status.error = None;
                                }
                            } else {
                                status.healthy = false;
                                let conflict = format!("端口冲突：{endpoint}/v1/probe 返回非 JSON，端口可能被其他服务占用");
                                status.error =
                                    Some(merge_status_error(status.error.take(), conflict));
                            }
                        }
                        Ok(pr) if pr.status().as_u16() == 401 || pr.status().as_u16() == 403 => {
                            status.healthy = false;
                            let conflict = format!(
                                "端口冲突或 Token 不匹配：{endpoint}/v1/probe 返回 HTTP {}（该端口可能运行着其他 revlab-hostd 实例，请检查端口或同步 Token）",
                                pr.status().as_u16()
                            );
                            status.error = Some(merge_status_error(status.error.take(), conflict));
                        }
                        Ok(pr) => {
                            status.healthy = false;
                            let conflict = format!(
                                "端口冲突：{endpoint}/v1/probe 返回 HTTP {}，该端口上的服务不是受管 revlab-hostd",
                                pr.status().as_u16()
                            );
                            status.error = Some(merge_status_error(status.error.take(), conflict));
                        }
                        Err(err) => {
                            status.healthy = false;
                            let conflict = format!("无法验证 {endpoint}/v1/probe：{err}");
                            status.error = Some(merge_status_error(status.error.take(), conflict));
                        }
                    }
                } else {
                    status.healthy = health_ok;
                    if status.healthy && status.process_running {
                        status.error = None;
                    } else if !status.process_running && status.error.is_some() {
                        // Our managed sidecar is not running (e.g. crashed on bind);
                        // another hostd with the same token may own the port.
                        status.healthy = false;
                    }
                }

                build_summaries(&mut status);
            } else {
                status.healthy = false;
                let msg = "hostd /health 返回了非 JSON 响应".to_string();
                status.error = Some(merge_status_error(status.error.take(), msg));
            }
        }
        Ok(r) => {
            status.healthy = false;
            let msg = format!("hostd 健康检查返回 HTTP {}", r.status());
            status.error = Some(merge_status_error(status.error.take(), msg));
        }
        Err(err) => {
            status.healthy = false;
            if status.error.is_none() {
                status.error = Some(format!("无法连接本机 hostd ({health_url}): {err}"));
            }
        }
    }

    update_tray_tooltip(app, &status);
    status
}

fn merge_status_error(prev: Option<String>, next: String) -> String {
    match prev {
        Some(existing) if !existing.trim().is_empty() && !existing.contains(&next) => {
            format!("{next}（进程状态：{existing}）")
        }
        _ => next,
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let is_visible = window.is_visible().unwrap_or(false);
        let is_minimized = window.is_minimized().unwrap_or(false);
        if is_visible && !is_minimized {
            let _ = window.hide();
        } else {
            let _ = window.unminimize();
            let _ = window.show();
            let _ = window.set_focus();
        }
    }
}

#[derive(Serialize)]
struct WorkbenchReadiness {
    server_url: String,
    api_ready: bool,
    page_ready: bool,
}

#[tauri::command]
async fn workbench_readiness(app: AppHandle) -> Result<WorkbenchReadiness, String> {
    let state = app.state::<AppState>();
    if state.is_shutting_down() {
        return Err("应用正在退出".into());
    }
    let base = normalize_server_url(&get_server_url(app.state())?)?;
    let mut result = WorkbenchReadiness {
        server_url: base.clone(), api_ready: false, page_ready: false,
    };
    // A success status alone could be the login page or an unrelated HTML fallback.
    let Ok(response) = state.http.get(format!("{base}/api/health")).send().await else {
        return Ok(result);
    };
    if !response.status().is_success() || !response.json::<Value>().await
        .is_ok_and(|v| v.get("ok").and_then(Value::as_bool) == Some(true)) {
        return Ok(result);
    }
    result.api_ready = true;
    let Ok(response) = state.http.get(format!("{base}{DEFAULT_WORKBENCH_PATH}"))
        .header("Accept", "text/html").send().await else {
        return Ok(result);
    };
    result.page_ready = response.status().is_success()
        && response.url().origin() == Url::parse(&base).map_err(|e| e.to_string())?.origin()
        && response.headers().get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.split(';').next().is_some_and(|ty| ty.trim().eq_ignore_ascii_case("text/html")));
    Ok(result)
}

async fn navigate_to_workbench(app: &AppHandle, path: Option<&str>) -> Result<String, String> {
    let readiness = workbench_readiness(app.clone()).await?;
    if !readiness.api_ready || !readiness.page_ready {
        return Err("工作台服务或页面尚未就绪，请稍后重试。".into());
    }
    let host = query_hostd_status(app).await;
    if !host.process_running || !host.healthy {
        return Err("本机代理尚未就绪，请检查连接状态。".into());
    }
    let state = app.state::<AppState>();
    let base_url = state
        .config
        .lock()
        .map_err(|_| "配置锁已损坏".to_string())?
        .server_url
        .clone();

    let normalized = normalize_server_url(&base_url)?;
    if state.is_shutting_down() || normalized != readiness.server_url {
        return Err("连接配置已变化或正在退出，请重新检查。".into());
    }
    let suffix = path.unwrap_or(DEFAULT_WORKBENCH_PATH).trim();
    let full_url = if suffix.is_empty() || suffix == "/" {
        normalized
    } else if suffix.starts_with('/') {
        format!("{normalized}{suffix}")
    } else {
        format!("{normalized}/{suffix}")
    };

    let parsed = Url::parse(&full_url).map_err(|e| format!("构造目标地址失败: {e}"))?;
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "主窗口不存在".to_string())?;
    window
        .navigate(parsed)
        .map_err(|e| format!("导航到 ARTEX Web UI 失败: {e}"))?;
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
    Ok(full_url)
}

fn navigate_to_launcher(app: &AppHandle) {
    let state = app.state::<AppState>();
    let target_url = state
        .launcher_url
        .lock()
        .ok()
        .and_then(|guard| guard.clone());

    if let Some(window) = app.get_webview_window("main") {
        if let Some(url) = target_url {
            let _ = window.navigate(url);
        }
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    let _ = app.emit("revlab:show-probe-status", ());
}

async fn restart_hostd_internal(app: &AppHandle) -> Result<HostdStatus, String> {
    let state = app.state::<AppState>();
    let _guard = state.lifecycle_mu.lock().await;
    ensure_not_shutting_down(&state.shutting_down, "重启")?;

    let stop_handle = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        stop_hostd_sync(&stop_handle);
    })
    .await
    .map_err(|e| format!("停止旧 hostd 进程失败: {e}"))?;

    ensure_not_shutting_down(&state.shutting_down, "重启")?;
    spawn_hostd(app)?;

    // Brief grace window so revlab-hostd binds its listen port before probing.
    let _ = tauri::async_runtime::spawn_blocking(|| {
        std::thread::sleep(Duration::from_millis(400));
    })
    .await;

    Ok(query_hostd_status(app).await)
}

#[tauri::command]
async fn get_hostd_status(app: AppHandle) -> Result<HostdStatus, String> {
    Ok(query_hostd_status(&app).await)
}

#[tauri::command]
async fn restart_hostd(app: AppHandle) -> Result<HostdStatus, String> {
    restart_hostd_internal(&app).await
}

#[tauri::command]
fn get_hostd_config(state: State<'_, AppState>) -> Result<HostdConfigDto, String> {
    let cfg = state
        .config
        .lock()
        .map_err(|_| "配置锁已损坏".to_string())?;
    Ok(HostdConfigDto {
        server_url: cfg.server_url.clone(),
        hostd_listen: cfg.hostd_listen.clone(),
        hostd_register_url: cfg.hostd_register_url.clone(),
        hostd_endpoint: cfg.hostd_endpoint.clone(),
        token_configured: !cfg.hostd_token.trim().is_empty(),
        register_token_configured: !cfg.hostd_register_token.trim().is_empty(),
        tool_env: cfg.tool_env.clone(),
    })
}

#[tauri::command]
async fn set_hostd_config(
    app: AppHandle,
    listen: String,
    token: Option<String>,
    register_url: Option<String>,
    register_token: Option<String>,
    endpoint: Option<String>,
    tool_env: Option<BTreeMap<String, String>>,
) -> Result<HostdStatus, String> {
    let normalized_listen = normalize_hostd_listen(&listen)?;
    let normalized_token = match token {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(|c| c.is_control()) {
                return Err("配对 Token 包含非法控制字符".to_string());
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let normalized_register = match register_url {
        Some(raw) => Some(normalize_register_url(&raw)?),
        None => None,
    };
    let normalized_register_token = match register_token {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                None
            } else if trimmed.chars().any(|c| c.is_control()) {
                return Err("注册 Token 包含非法控制字符".to_string());
            } else {
                Some(trimmed.to_string())
            }
        }
        None => None,
    };
    let normalized_endpoint = match endpoint {
        Some(raw) => Some(normalize_register_url(&raw)?),
        None => None,
    };
    let sanitized_env = tool_env.map(sanitize_tool_env);

    let state = app.state::<AppState>();
    let snapshot = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "配置锁已损坏".to_string())?;
        cfg.hostd_listen = normalized_listen;
        if let Some(new_token) = normalized_token {
            cfg.hostd_token = new_token;
        }
        if let Some(new_register) = normalized_register {
            cfg.hostd_register_url = new_register;
        }
        if let Some(new_reg_token) = normalized_register_token {
            cfg.hostd_register_token = new_reg_token;
        }
        if let Some(new_endpoint) = normalized_endpoint {
            cfg.hostd_endpoint = new_endpoint;
        }
        if let Some(new_env) = sanitized_env {
            cfg.tool_env = new_env;
        }
        cfg.clone()
    };
    save_config(&state.config_path, &snapshot)?;

    restart_hostd_internal(&app).await
}

#[tauri::command]
fn get_server_url(state: State<'_, AppState>) -> Result<String, String> {
    let cfg = state
        .config
        .lock()
        .map_err(|_| "配置锁已损坏".to_string())?;
    Ok(cfg.server_url.clone())
}

#[tauri::command]
fn set_server_url(state: State<'_, AppState>, url: String) -> Result<String, String> {
    let normalized = normalize_server_url(&url)?;
    let snapshot = {
        let mut cfg = state
            .config
            .lock()
            .map_err(|_| "配置锁已损坏".to_string())?;
        cfg.server_url = normalized.clone();
        cfg.clone()
    };
    save_config(&state.config_path, &snapshot)?;
    Ok(normalized)
}

#[tauri::command]
async fn open_artex_ui(app: AppHandle, path: Option<String>) -> Result<String, String> {
    navigate_to_workbench(&app, path.as_deref()).await
}

fn open_workbench_from_menu(app: &AppHandle) {
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(error) = navigate_to_workbench(&handle, None).await {
            if handle.state::<AppState>().is_shutting_down() { return; }
            let _ = handle.emit("revlab:navigation-error", error);
            navigate_to_launcher(&handle);
        }
    });
}

fn install_workbench_menu(app: &tauri::App) -> tauri::Result<()> {
    let menu = app
        .menu()
        .unwrap_or(tauri::menu::Menu::default(app.handle())?);
    let open = MenuItem::with_id(
        app,
        "workbench_menu",
        "打开逆向工作台",
        true,
        Some("CmdOrCtrl+Shift+R"),
    )?;
    let home = MenuItem::with_id(
        app,
        "connection_menu",
        "本机工具与连接",
        true,
        Some("CmdOrCtrl+Shift+H"),
    )?;
    if let Some(sub) = menu
        .get(tauri::menu::WINDOW_SUBMENU_ID)
        .and_then(|m| m.as_submenu().cloned())
    {
        sub.prepend_items(&[&open, &home])?;
    }
    app.set_menu(menu)?;
    app.on_menu_event(|handle, event| match event.id().as_ref() {
        "workbench_menu" => open_workbench_from_menu(handle),
        "connection_menu" => navigate_to_launcher(handle),
        _ => {}
    });
    Ok(())
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let toggle_item =
        MenuItem::with_id(app, "toggle_window", "显示/隐藏主窗口", true, None::<&str>)?;
    #[cfg(target_os = "macos")]
    let review_item =
        MenuItem::with_id(app, review_window::TRAY_ID, "文稿审阅", true, None::<&str>)?;
    let open_ui_item = MenuItem::with_id(
        app,
        "open_workbench",
        "打开 RevLab 工作台",
        true,
        None::<&str>,
    )?;
    let restart_item =
        MenuItem::with_id(app, "restart_hostd", "重启本机 hostd", true, None::<&str>)?;
    let probe_item = MenuItem::with_id(
        app,
        "view_probe_status",
        "查看本机探测状态",
        true,
        None::<&str>,
    )?;
    let sep = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &toggle_item,
            &open_ui_item,
            #[cfg(target_os = "macos")]
            &review_item,
            &restart_item,
            &probe_item,
            &sep,
            &quit_item,
        ],
    )?;

    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .tooltip("ARTEX RevLab — 正在初始化本机 hostd")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "toggle_window" => toggle_main_window(app),
            "open_workbench" => open_workbench_from_menu(app),
            "restart_hostd" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(status) = restart_hostd_internal(&handle).await {
                        let _ = handle.emit("revlab:hostd-restarted", status);
                    }
                });
            }
            "view_probe_status" => navigate_to_launcher(app),
            "quit" => {
                request_full_exit(app);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.to_owned());
    }

    builder.build(app)?;
    Ok(())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .setup(|app| {
            let config_dir = app
                .path()
                .app_config_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("artex-revlab"));
            let config_path = config_dir.join(CONFIG_FILE_NAME);
            let config = load_or_init_config(&config_path)?;
            let workspace_root = resolve_workspace_root(app.handle());

            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(3))
                .no_proxy()
                .build()
                .map_err(|e| format!("初始化 HTTP 客户端失败: {e}"))?;

            let initial_url = app.get_webview_window("main").and_then(|w| w.url().ok());
            let local_server = Url::parse(&config.server_url).ok().is_some_and(|u|
                matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]")));
            let services = if local_server {
                managed_services::spawn(&config_dir.join("managed-services.json"))?
            } else { None };

            app.manage(AppState {
                config: Mutex::new(config),
                config_path,
                workspace_root,
                launcher_url: Mutex::new(initial_url),
                hostd: Mutex::new(HostdRuntime::default()),
                shutting_down: AtomicBool::new(false),
                shutdown_finished: AtomicBool::new(false),
                services: Mutex::new(services),
                lifecycle_mu: tauri::async_runtime::Mutex::new(()),
                http,
            });

            #[cfg(target_os = "macos")]
            review_window::install(app)?;
            setup_tray(app)?;
            install_workbench_menu(app)?;
            // Auto-spawn embedded revlab-hostd sidecar on desktop startup (serialized).
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let st = handle.state::<AppState>();
                let _guard = st.lifecycle_mu.lock().await;
                if st.is_shutting_down() {
                    return;
                }
                if let Err(err) = spawn_hostd(&handle) {
                    st.push_log(format!("[desktop] startup warning: {err}"));
                    if let Ok(mut rt) = st.hostd.lock() {
                        rt.last_error = Some(err);
                    }
                } else {
                    drop(_guard);
                    let _ = tauri::async_runtime::spawn_blocking(|| {
                        std::thread::sleep(Duration::from_millis(600));
                    })
                    .await;
                    let _ = query_hostd_status(&handle).await;
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    request_full_exit(window.app_handle());
                }
            }
        })
        .invoke_handler(desktop_ipc::guard(tauri::generate_handler![
            desktop_ipc::desktop_build,
            get_hostd_status,
            restart_hostd,
            get_hostd_config,
            set_hostd_config,
            get_server_url,
            set_server_url,
            workbench_readiness,
            open_artex_ui,
            review_export::save_review_text,
            #[cfg(target_os = "macos")]
            review_window::open_review_window,
            #[cfg(target_os = "macos")]
            review_window::dismiss_review_window,
        ]));

    let app = builder
        .build(tauri::generate_context!())
        .expect("error while building ARTEX RevLab desktop application");

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, .. } => {
            if !app_handle.state::<AppState>().shutdown_finished.load(Ordering::SeqCst) {
                api.prevent_exit();
                request_full_exit(app_handle);
            }
        }
        RunEvent::Exit => {
            shutdown_hostd_sync(app_handle);
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } if !has_visible_windows => {
            show_main_window(app_handle);
        }
        _ => {}
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_hostd_listen() {
        assert_eq!(
            normalize_hostd_listen("127.0.0.1:9100").unwrap(),
            "127.0.0.1:9100"
        );
        assert_eq!(
            normalize_hostd_listen(" 0.0.0.0:9100 ").unwrap(),
            "0.0.0.0:9100"
        );
        assert_eq!(
            normalize_hostd_listen("0.0.0.0:65535").unwrap(),
            "0.0.0.0:65535"
        );
        assert!(normalize_hostd_listen("192.168.1.10:9100").is_err());
        assert!(normalize_hostd_listen("0.0.0.0:80").is_err());
        assert!(normalize_hostd_listen("127.0.0.1:0").is_err());
        assert!(normalize_hostd_listen("127.0.0.1").is_err());
    }

    #[test]
    fn test_local_health_endpoint_maps_wildcard_to_loopback() {
        assert_eq!(
            local_health_endpoint("0.0.0.0:9100"),
            "http://127.0.0.1:9100"
        );
        assert_eq!(
            local_health_endpoint("127.0.0.1:9100"),
            "http://127.0.0.1:9100"
        );
        assert_eq!(
            local_health_endpoint("0.0.0.0:19100"),
            "http://127.0.0.1:19100"
        );
    }

    #[test]
    fn test_normalize_register_url() {
        assert_eq!(normalize_register_url("").unwrap(), "");
        assert_eq!(normalize_register_url("   ").unwrap(), "");
        assert_eq!(
            normalize_register_url("http://127.0.0.1:8787/api/revlab/hosts/heartbeat/").unwrap(),
            "http://127.0.0.1:8787/api/revlab/hosts/heartbeat"
        );
        assert!(normalize_register_url("ftp://127.0.0.1/heartbeat").is_err());
        assert!(normalize_register_url("not-a-url").is_err());
    }

    #[test]
    fn test_sanitize_tool_env_whitelist() {
        let mut raw = BTreeMap::new();
        raw.insert(
            "REVLAB_NEVERD_PATH".to_string(),
            " /opt/neverd/bin/neverd ".to_string(),
        );
        raw.insert("REVLAB_IDA_PATH".to_string(), "".to_string());
        raw.insert("PATH".to_string(), "/tmp/evil".to_string());
        raw.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
        raw.insert("UNIDBG_HOME".to_string(), "/opt/unidbg".to_string());

        let sanitized = sanitize_tool_env(raw);
        assert_eq!(sanitized.len(), 2);
        assert_eq!(
            sanitized.get("REVLAB_NEVERD_PATH").map(String::as_str),
            Some("/opt/neverd/bin/neverd")
        );
        assert_eq!(
            sanitized.get("UNIDBG_HOME").map(String::as_str),
            Some("/opt/unidbg")
        );
        assert!(!sanitized.contains_key("PATH"));
        assert!(!sanitized.contains_key("LD_PRELOAD"));
        assert!(!sanitized.contains_key("REVLAB_IDA_PATH"));
    }

    #[test]
    fn test_build_summaries_detects_neverd() {
        let mut status = HostdStatus {
            process_running: true,
            pid: Some(1234),
            healthy: true,
            listen_addr: "0.0.0.0:9100".to_string(),
            endpoint: "http://127.0.0.1:9100".to_string(),
            workspace_root: "/tmp/ws".to_string(),
            version: Some("1.0.0".to_string()),
            uptime_sec: Some(10),
            host_id: None,
            host_name: None,
            os: None,
            arch: None,
            tools: vec!["neverd".to_string()],
            tool_paths: BTreeMap::from([(
                "neverd".to_string(),
                "/usr/local/bin/neverd".to_string(),
            )]),
            python_path: None,
            python_modules: BTreeMap::new(),
            avd_names: Vec::new(),
            devices: Vec::new(),
            ida_detected: false,
            ida_summary: String::new(),
            neverd_detected: false,
            neverd_summary: String::new(),
            ghidra_detected: false,
            ghidra_summary: String::new(),
            frida_detected: false,
            frida_summary: String::new(),
            emulator_count: 0,
            online_device_count: 0,
            emulator_summary: String::new(),
            recent_logs: Vec::new(),
            error: None,
        };

        build_summaries(&mut status);
        assert!(status.neverd_detected);
        assert!(status.neverd_summary.contains("/usr/local/bin/neverd"));
        assert!(!status.ida_detected);
        assert!(status.ida_summary.contains("REVLAB_IDA_PATH"));
    }

    #[test]
    fn test_effective_hostd_endpoint_defaults_docker_internal_on_wildcard() {
        assert_eq!(
            effective_hostd_endpoint("0.0.0.0:9100", ""),
            "http://host.docker.internal:9100"
        );
        assert_eq!(
            effective_hostd_endpoint("0.0.0.0:9100", "http://192.168.1.5:9100/"),
            "http://192.168.1.5:9100"
        );
        assert_eq!(effective_hostd_endpoint("127.0.0.1:9100", ""), "");
    }

    #[test]
    fn test_atomic_save_and_corrupt_config_backup() {
        let dir = std::env::temp_dir().join(format!(
            "revlab-desktop-test-{}",
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.json");

        // Write corrupt JSON and verify load_or_init_config backs it up instead of silently destroying it.
        fs::write(&cfg_path, "{corrupt json token=keep-me").unwrap();
        let loaded = load_or_init_config(&cfg_path).unwrap();
        assert!(!loaded.hostd_token.is_empty());

        let has_backup = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".corrupt."));
        assert!(has_backup, "expected corrupt config backup file");

        // Verify atomic save leaves no leftover .tmp files.
        save_config(&cfg_path, &loaded).unwrap();
        let has_tmp = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().contains(".tmp."));
        assert!(!has_tmp, "unexpected leftover temp config file");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_merge_status_error_preserves_last_error() {
        let merged = merge_status_error(
            Some("revlab-hostd 异常退出 (code=Some(1))".to_string()),
            "端口冲突或 Token 不匹配".to_string(),
        );
        assert!(merged.contains("端口冲突或 Token 不匹配"));
        assert!(merged.contains("revlab-hostd 异常退出"));
    }

    #[test]
    fn test_shutdown_flag_blocks_spawn_and_is_idempotent() {
        let flag = AtomicBool::new(false);
        assert!(ensure_not_shutting_down(&flag, "启动").is_ok());
        assert!(!flag.swap(true, Ordering::SeqCst));
        assert!(flag.swap(true, Ordering::SeqCst));
        let err = ensure_not_shutting_down(&flag, "启动").unwrap_err();
        assert!(err.contains("应用正在退出"));
    }
}
