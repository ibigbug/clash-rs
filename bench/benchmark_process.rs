use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::HashSet,
    fs,
    process::{Child, Command, Output},
    thread,
    time::{Duration, Instant},
};

pub struct Running(pub Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn checked(program: &str, args: &[&str]) -> Result<Output> {
    let out = Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("start {program}"))?;
    ensure!(
        out.status.success(),
        "{program} exited with {}: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(out)
}

// Inspect the child's own namespace and descriptors. Connecting to a tunnel
// to probe readiness would consume the one-shot iperf3 control socket.
pub fn wait_for_ports(child: &mut Child, ports: &HashSet<u16>) -> Result<()> {
    let base = format!("/proc/{}", child.id());
    let until = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = child.try_wait()? {
            bail!("process exited during startup ({status})")
        }
        let mut sockets = HashSet::new();
        for entry in fs::read_dir(format!("{base}/fd"))? {
            if let Ok(link) = fs::read_link(entry?.path()) {
                sockets.insert(link);
            }
        }
        let mut missing = ports.clone();
        for table in ["tcp", "tcp6"] {
            let path = format!("{base}/net/{table}");
            let text = match fs::read_to_string(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                result => result?,
            };
            for line in text.lines().skip(1) {
                let fields: Vec<_> = line.split_ascii_whitespace().collect();
                if fields.len() > 9
                    && fields[3] == "0A"
                    && sockets.contains(std::path::Path::new(&format!(
                        "socket:[{}]",
                        fields[9]
                    )))
                    && let Some(port) = fields[1]
                        .split(':')
                        .next_back()
                        .and_then(|s| u16::from_str_radix(s, 16).ok())
                {
                    missing.remove(&port);
                }
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        ensure!(
            Instant::now() < until,
            "timed out waiting for listening ports {missing:?}"
        );
        thread::sleep(Duration::from_millis(100));
    }
}
