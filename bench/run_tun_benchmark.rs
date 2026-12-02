---
[package]
edition = "2024"

[dependencies]
anyhow = "1"
clap = { version = "4", features = ["derive"] }
serde_json = "1"
---
#[allow(dead_code)]
mod benchmark_env;
mod benchmark_process;

use anyhow::{Context, Result, bail, ensure};
use benchmark_process::{Running, checked, wait_for_ports};
use clap::Parser;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    env,
    fs::{self, File},
    path::PathBuf,
    process::{self, Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(about = "Measure direct veth and ClashRS TUN throughput in a private \
                   network namespace")]
struct Args {
    #[arg(long, default_value = "bench/tun-benchmark.yaml")]
    config: PathBuf,
    #[arg(long,default_value_t=10,value_parser=clap::value_parser!(u32).range(1..))]
    duration: u32,
    #[arg(long, default_value = "benchmark-results.json")]
    output: PathBuf,
    #[arg(long)]
    skip_baseline: bool,
}

fn setup() -> Result<Running> {
    checked("ip", &["link", "set", "lo", "up"])?;
    for scope in ["all", "default"] {
        checked(
            "sysctl",
            &["-w", &format!("net.ipv4.conf.{scope}.rp_filter=0")],
        )?;
    }
    // Address the peer namespace by PID so concurrent runs need no named mount.
    let mut peer = Running(
        Command::new("unshare")
            .args(["--net", "sleep", "infinity"])
            .spawn()?,
    );
    let pid = peer.0.id().to_string();
    let current = fs::read_link("/proc/self/ns/net")?;
    let until = Instant::now() + Duration::from_secs(5);
    while fs::read_link(format!("/proc/{pid}/ns/net"))? == current {
        ensure!(
            peer.0.try_wait()?.is_none() && Instant::now() < until,
            "peer namespace did not start"
        );
        thread::sleep(Duration::from_millis(20));
    }
    checked(
        "ip",
        &[
            "link", "add", "veth0", "type", "veth", "peer", "name", "veth1",
            "netns", &pid,
        ],
    )?;
    checked("ip", &["addr", "add", "192.0.2.1/24", "dev", "veth0"])?;
    checked("ip", &["link", "set", "veth0", "up"])?;
    checked("sysctl", &["-w", "net.ipv4.conf.veth0.rp_filter=0"])?;
    for args in [
        &["addr", "add", "192.0.2.2/24", "dev", "veth1"][..],
        &["link", "set", "veth1", "up"],
        &["link", "set", "lo", "up"],
        &["route", "add", "198.19.0.0/24", "via", "192.0.2.1"],
    ] {
        let out = Command::new("nsenter")
            .args(["-t", &pid, "-n", "ip"])
            .args(args)
            .output()?;
        ensure!(
            out.status.success(),
            "configure peer: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(peer)
}

fn receiver(data: &Value, duration: u32) -> Result<Value> {
    if let Some(error) = data["error"].as_str() {
        bail!("iperf3: {error}");
    }
    let rx = &data["end"]["sum_received"];
    let bps = rx["bits_per_second"]
        .as_f64()
        .context("missing receiver throughput")?;
    let bytes = rx["bytes"].as_u64().context("missing receiver bytes")?;
    ensure!(
        bps.is_finite() && bps > 0. && bytes > 0,
        "empty iperf3 receiver result"
    );
    Ok(
        json!({"throughput_bps":bps,"throughput_gbps":bps/1e9,"bytes_transferred":bytes,
        "retransmits":data["end"]["sum_sent"]["retransmits"].as_u64().unwrap_or(0),
        "duration_seconds":rx["seconds"].as_f64().unwrap_or(f64::from(duration))}),
    )
}

fn sample(peer: u32, duration: u32, tun: bool) -> Result<Value> {
    let mut server = Running(
        Command::new("nsenter")
            .args(["-t", &peer.to_string(), "-n", "iperf3", "-s", "-1"])
            .stdout(Stdio::null())
            .spawn()?,
    );
    wait_for_ports(&mut server.0, &HashSet::from([5201]))?;
    let mut client = Command::new("timeout");
    client.arg((u64::from(duration) + 10).to_string()).args([
        "iperf3",
        "-c",
        "192.0.2.2",
        "-t",
        &duration.to_string(),
        "-J",
    ]);
    if tun {
        client.args(["-B", "198.19.0.1"]);
    }
    let out = client.output()?;
    let data: Value = serde_json::from_slice(&out.stdout).with_context(|| {
        format!(
            "iperf3 {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    })?;
    let result = receiver(&data, duration)?;
    ensure!(out.status.success(), "iperf3 exited with {}", out.status);
    Ok(result)
}

fn measure(peer: u32, duration: u32, tun: bool) -> Result<Value> {
    for attempt in 1..=3 {
        match sample(peer, duration, tun) {
            Ok(result) => return Ok(result),
            Err(err) if attempt < 3 => {
                eprintln!("iperf3 attempt {attempt} failed: {err:#}");
                thread::sleep(Duration::from_secs(2));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!()
}

fn tun(args: &Args, peer: u32, binary: &PathBuf) -> Result<Value> {
    let log = File::create("clash-rs-bench.log")?;
    let mut core = Running(
        Command::new(binary)
            .arg("-c")
            .arg(&args.config)
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?,
    );
    let until = Instant::now() + Duration::from_secs(30);
    while checked("ip", &["link", "show", "clash-bench"]).is_err() {
        ensure!(
            core.0.try_wait()?.is_none() && Instant::now() < until,
            "TUN device did not start; see clash-rs-bench.log"
        );
        thread::sleep(Duration::from_millis(100));
    }
    checked(
        "ip",
        &[
            "route",
            "replace",
            "192.0.2.0/24",
            "via",
            "192.0.2.1",
            "dev",
            "veth0",
        ],
    )?;
    checked(
        "ip",
        &[
            "route",
            "add",
            "192.0.2.0/24",
            "dev",
            "clash-bench",
            "table",
            "100",
        ],
    )?;
    checked(
        "ip",
        &[
            "rule", "add", "not", "from", "all", "fwmark", "666", "table", "100",
            "priority", "100",
        ],
    )?;
    measure(peer, args.duration, true)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let binary = PathBuf::from(
        env::var_os("CLASH_BINARY")
            .unwrap_or_else(|| "./target/release/clash-rs".into()),
    )
    .canonicalize()
    .context("locate ClashRS release binary")?;
    if env::var_os("TUN_BENCHMARK_ISOLATED").is_none() || process::id() != 1 {
        // Compile with the regular user's Cargo cache before entering the
        // offline namespace.
        let status = Command::new("sudo")
            .args([
                "unshare",
                "--net",
                "--pid",
                "--fork",
                "--mount-proc",
                "env",
                "TUN_BENCHMARK_ISOLATED=1",
            ])
            .arg(format!("CLASH_BINARY={}", binary.display()))
            .arg(env::current_exe()?)
            .args(env::args_os().skip(1))
            .status()?;
        ensure!(status.success(), "isolated benchmark exited with {status}");
        return Ok(());
    }
    let peer = setup()?;
    let pid = peer.0.id();
    let mut result = json!({"config":args.config,"duration":args.duration,"timestamp":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64(),"environment":benchmark_env::tun()});
    if !args.skip_baseline {
        result["baseline"] = measure(pid, args.duration, false)?;
        fs::write(&args.output, serde_json::to_vec_pretty(&result)?)?;
    }
    result["tun"] = tun(&args, pid, &binary)?;
    if let Some(baseline) = result["baseline"]["throughput_gbps"].as_f64() {
        let tun = result["tun"]["throughput_gbps"]
            .as_f64()
            .context("missing TUN rate")?;
        let overhead = (baseline - tun) / baseline * 100.;
        result["comparison"] = json!({"baseline_gbps":baseline,"tun_gbps":tun,"regression_percent":overhead,"overhead_percent":overhead});
    }
    println!("{}", serde_json::to_string_pretty(&result)?);
    fs::write(args.output, serde_json::to_vec_pretty(&result)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn receiver_summary_requires_completed_transfer() -> Result<()> {
        let data = json!({"end":{"sum_received":{"bits_per_second":2500000000_u64,"seconds":9.9,"bytes":512},"sum_sent":{"retransmits":3}}});
        let result = receiver(&data, 10)?;
        assert_eq!(result["throughput_gbps"], 2.5);
        assert_eq!(result["retransmits"], 3);
        assert_eq!(result["duration_seconds"], 9.9);
        assert!(receiver(&json!({"error":"connection refused"}), 10).is_err());
        Ok(())
    }
}
