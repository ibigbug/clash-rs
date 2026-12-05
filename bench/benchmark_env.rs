use serde_json::{Value, json};
use std::{fs, process::Command};

fn output(tool: &str, args: &[&str]) -> Option<String> {
    let result = Command::new("timeout")
        .args(["5", tool])
        .args(args)
        .output()
        .ok()?;
    let text = String::from_utf8(result.stdout).ok()?.trim().to_owned();
    (result.status.success() && !text.is_empty()).then_some(text)
}

pub fn collect() -> Value {
    let release = output("uname", &["-r"]).unwrap_or_default();
    let mut env = json!({
        "os": {"system": output("uname", &["-s"]), "release": release, "machine": output("uname", &["-m"])},
        "kernel": release, "cpu_cores": std::thread::available_parallelism().map(|n| n.get()).ok(),
    });
    if let Ok(info) = fs::read_to_string("/proc/cpuinfo") {
        let fields = info.lines().filter_map(|line| line.split_once(':'));
        if let Some((_, model)) =
            fields.clone().find(|(key, _)| key.trim() == "model name")
        {
            env["cpu"] = json!(model.trim());
        }
        let cores = fields.filter(|(key, _)| key.trim() == "processor").count();
        if cores > 0 {
            env["cpu_cores"] = json!(cores);
        }
    }
    if let Ok(info) = fs::read_to_string("/proc/meminfo")
        && let Some(kb) = info
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|s| s.split_whitespace().next())
            .and_then(|s| s.parse::<f64>().ok())
    {
        env["memory_gb"] = json!((kb / 1048576.0 * 100.0).round() / 100.0);
    }
    env
}

pub fn proxy() -> Value {
    let mut env = collect();
    for (key, tool, args) in [
        (
            "docker",
            "docker",
            &["version", "--format", "{{.Server.Version}}"][..],
        ),
        ("rustc", "rustc", &["--version"][..]),
    ] {
        if let Some(value) = output(tool, args) {
            env[key] = json!(value);
        }
    }
    env
}

pub fn tun() -> Value {
    let mut env = collect();
    env["os"]["version"] = json!(output("uname", &["-v"]));
    env["os"]["processor"] = json!(output("uname", &["-p"]));
    let mut interfaces = Vec::new();
    if let Some(links) = output("ip", &["-o", "link", "show"]) {
        for name in links
            .lines()
            .filter_map(|l| l.split(": ").nth(1))
            .map(|s| s.split('@').next().unwrap_or(s))
            .filter(|s| !s.starts_with("lo") && !s.starts_with("veth"))
            .take(5)
        {
            let speed = fs::read_to_string(format!("/sys/class/net/{name}/speed"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .filter(|n| *n > 0);
            interfaces.push(json!({"name":name, "speed_mbps":speed.map(|n|json!(n)).unwrap_or(json!("unknown"))}));
        }
    }
    env["interfaces"] = json!(interfaces);
    env
}
