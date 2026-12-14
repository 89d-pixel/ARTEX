//! Optional ownership of an installed local stack. No container is removed and no volume is touched.
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    name: String,
    service: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    docker: PathBuf,
    context: String,
    project: String,
    services: Vec<Service>,
    lock_port: u16,
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
}

impl Config {
    fn read(path: &Path) -> Result<Self, String> {
        let cfg: Self = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        if !cfg.docker.is_absolute()
            || !cfg.docker.is_file()
            || !valid_name(&cfg.context)
            || !valid_name(&cfg.project)
            || cfg.lock_port < 1024
            || cfg.services.is_empty()
            || cfg.services.len() > 8
            || cfg
                .services
                .iter()
                .any(|s| !valid_name(&s.name) || !valid_name(&s.service))
        {
            return Err("Invalid managed-services configuration".into());
        }
        Ok(cfg)
    }

    fn docker(&self, args: &[String], timeout: u64) -> Result<String, String> {
        let mut cmd = Command::new(&self.docker);
        cmd.args(["--context", &self.context])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Docker unavailable: {e}"))?;
        let deadline = Instant::now() + Duration::from_secs(timeout);
        loop {
            if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "Docker {} timed out",
                    args.first().map(String::as_str).unwrap_or("command")
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn inspect(&self, id: &str) -> Result<serde_json::Value, String> {
        let raw = self.docker(
            &[
                "inspect".into(),
                "--format".into(),
                "{{json .}}".into(),
                id.into(),
            ],
            10,
        )?;
        serde_json::from_str(&raw).map_err(|e| e.to_string())
    }

    fn owned(&self, info: &serde_json::Value) -> bool {
        let labels = &info["Config"]["Labels"];
        let project = labels["com.docker.compose.project"].as_str();
        if project == Some(&self.project) {
            return true;
        }
        if project.is_some() {
            return false;
        }
        let name = info["Name"].as_str().unwrap_or("").trim_start_matches('/');
        labels["artex.managed_by"].as_str() == Some("artex-runner")
            && ["worker-", "mcp-", "egress-"]
                .iter()
                .any(|prefix| name.starts_with(&format!("{}-{prefix}", self.project)))
    }

    fn start(&self, stop: &AtomicBool) -> Result<(), String> {
        // Validate the complete fixed set before changing any service.
        for service in &self.services {
            let info = self.inspect(&service.name)?;
            if info["Config"]["Labels"]["com.docker.compose.project"].as_str()
                != Some(&self.project)
                || info["Config"]["Labels"]["com.docker.compose.service"].as_str()
                    != Some(&service.service)
            {
                return Err(format!("Container ownership mismatch: {}", service.name));
            }
        }
        for service in &self.services {
            if stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.docker(
                &["update".into(), "--restart=no".into(), service.name.clone()],
                15,
            )?;
            self.docker(&["start".into(), service.name.clone()], 30)?;
            let deadline = Instant::now() + Duration::from_secs(50);
            loop {
                if stop.load(Ordering::SeqCst) {
                    return Ok(());
                }
                let info = self.inspect(&service.name)?;
                let health = info["State"]["Health"]["Status"].as_str();
                if info["State"]["Running"].as_bool() == Some(true)
                    && (health.is_none() || health == Some("healthy"))
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(format!("Service not ready: {}", service.name));
                }
                std::thread::sleep(Duration::from_millis(400));
            }
            eprintln!("[services] started {}", service.name);
        }
        Ok(())
    }

    fn running(&self) -> Result<BTreeSet<String>, String> {
        let mut candidates = BTreeSet::new();
        for filter in [
            format!("label=com.docker.compose.project={}", self.project),
            "label=artex.managed_by=artex-runner".into(),
        ] {
            let raw = self.docker(&["ps".into(), "-q".into(), "--filter".into(), filter], 10)?;
            for id in raw.lines().filter(|id| !id.is_empty()) {
                candidates.insert(id.to_string());
            }
        }
        let mut result = BTreeSet::new();
        for id in candidates {
            let info = self.inspect(&id)?;
            if self.owned(&info) {
                result.insert(
                    info["Id"]
                        .as_str()
                        .ok_or("Missing container ID")?
                        .to_string(),
                );
            }
        }
        Ok(result)
    }

    fn stop(&self) -> Result<(), String> {
        // Stop admission first, then runner, task containers, and storage last.
        for service in self
            .services
            .iter()
            .rev()
            .filter(|s| s.service != "postgres")
        {
            let info = self.inspect(&service.name)?;
            if !self.owned(&info) {
                return Err("Container ownership changed during shutdown".into());
            }
            if info["State"]["Running"].as_bool() == Some(true) {
                self.docker(
                    &["stop".into(), "--time=15".into(), service.name.clone()],
                    25,
                )?;
                eprintln!("[services] stopped {}", service.name);
            }
        }
        // Re-list after admission is stopped, including workers created during exit.
        let mut remaining = self.running()?;
        let mut storage = Vec::new();
        for service in self.services.iter().filter(|s| s.service == "postgres") {
            let info = self.inspect(&service.name)?;
            if !self.owned(&info) {
                return Err("Storage ownership mismatch".into());
            }
            if let Some(id) = info["Id"].as_str() {
                remaining.remove(id);
            }
            storage.push(service.name.clone());
        }
        if !remaining.is_empty() {
            let mut args = vec!["stop".into(), "--time=15".into()];
            args.extend(remaining);
            self.docker(&args, 30)?;
        }
        for name in storage {
            self.docker(&["stop".into(), "--time=15".into(), name], 25)?;
        }
        let remaining = self.running()?;
        if !remaining.is_empty() {
            return Err(format!(
                "{} managed containers remain running",
                remaining.len()
            ));
        }
        eprintln!("[services] all managed containers stopped; volumes retained");
        Ok(())
    }
}

pub fn spawn(config_path: &Path) -> Result<Option<Child>, String> {
    if !config_path.exists() {
        return Ok(None);
    }
    Config::read(config_path)?;
    let log_path = config_path.with_file_name("managed-services.log");
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| e.to_string())?;
    let mut cmd = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    cmd.arg("--managed-services-watchdog")
        .arg(config_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(log);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.spawn().map(Some).map_err(|e| e.to_string())
}

pub fn stop(child: &mut Child) -> Result<(), String> {
    // Closing this private pipe also happens on a forced parent exit/crash.
    drop(child.stdin.take());
    let deadline = Instant::now() + Duration::from_secs(110);
    loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return if status.success() {
                Ok(())
            } else {
                Err("Service cleanup failed; see managed-services.log".into())
            };
        }
        if Instant::now() >= deadline {
            return Err("Service cleanup still running; application exit deferred".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

pub fn watchdog() -> Option<i32> {
    let mut args = std::env::args_os();
    args.next();
    if args.next().as_deref() != Some(std::ffi::OsStr::new("--managed-services-watchdog")) {
        return None;
    }
    let result = (|| -> Result<(), String> {
        let path = PathBuf::from(args.next().ok_or("Missing services configuration")?);
        let cfg = Config::read(&path)?;
        // One owner per configured local stack, held through the complete shutdown.
        let _lock = TcpListener::bind(("127.0.0.1", cfg.lock_port))
            .map_err(|e| format!("Stack already managed or lock unavailable: {e}"))?;
        let stopped = Arc::new(AtomicBool::new(false));
        let stop_reader = stopped.clone();
        std::thread::spawn(move || {
            let mut byte = [0u8; 1];
            let _ = std::io::stdin().read(&mut byte);
            stop_reader.store(true, Ordering::SeqCst);
        });
        if let Err(e) = cfg.start(&stopped) {
            eprintln!("[services] startup: {e}");
        }
        while !stopped.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(200));
        }
        // Docker may briefly disconnect during shutdown; retry, never silently orphan.
        for attempt in 0..3 {
            match cfg.stop() {
                Ok(()) => return Ok(()),
                Err(e) => eprintln!("[services] cleanup attempt {}: {e}", attempt + 1),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        Err("Managed services could not all be stopped".into())
    })();
    match result {
        Ok(()) => Some(0),
        Err(e) => {
            eprintln!("[services] {e}");
            Some(1)
        }
    }
}
