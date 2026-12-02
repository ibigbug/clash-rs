---
[package]
edition = "2024"

[dependencies]
anyhow = "1"
clap = { version = "4", features = ["derive"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[dev-dependencies]
tempfile = "3"
---

use anyhow::{Context, Result, ensure};
use clap::Parser;
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    fmt::Write,
    fs,
    io::{BufRead, BufReader},
    path::PathBuf,
};

#[derive(Parser)]
struct Args {
    results: PathBuf,
    #[arg(short, long)]
    output: Option<PathBuf>,
    #[arg(long)]
    run_url: Option<String>,
    #[arg(long)]
    env_json: Option<String>,
    #[arg(long)]
    compare_mihomo: Option<String>,
    #[arg(long)]
    clash_revision: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Row {
    core: Option<String>,
    label: String,
    duration_seconds: Option<u64>,
    total_bytes: Option<u64>,
    runs: Option<u64>,
    netem: Option<String>,
    upload_mbps: f64,
    download_mbps: f64,
    #[serde(default)]
    upload_stdev_mbps: f64,
    #[serde(default)]
    download_stdev_mbps: f64,
}

const PROTOCOLS: &[(&str, &str)] = &[
    ("ss", "Shadowsocks"),
    ("trojan", "Trojan"),
    ("vmess", "VMess"),
    ("vless", "VLESS"),
    ("socks5", "SOCKS5"),
    ("anytls", "AnyTLS"),
    ("hysteria2", "Hysteria2"),
    ("tuic", "TUIC"),
    ("shadowquic", "ShadowQUIC"),
    ("ssh", "SSH"),
];
const TRANSPORTS: &[&str] = &[
    "tcp",
    "tcp-tls",
    "ws",
    "ws-tls",
    "h2",
    "h2-tls",
    "grpc",
    "grpc-tls",
    "plain",
    "obfs-http",
    "obfs-tls",
    "v2ray-ws",
    "v2ray-tls",
    "salamander",
    "over-stream",
    "bbr",
    "cubic",
    "new_reno",
    "password",
    "ed25519",
];

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Workload {
    Bytes(u64),
    Seconds(u64),
}
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Case {
    impaired: bool,
    protocol_order: usize,
    protocol: String,
    transport_order: usize,
    transport: String,
    workload: Workload,
    runs: u64,
    netem: Option<String>,
}
type Pairs = BTreeMap<Case, [Option<Row>; 2]>;

fn insert(pairs: &mut Pairs, mut row: Row) -> Result<()> {
    let (protocol, transport) =
        row.label.split_once('-').unwrap_or((&row.label, "plain"));
    let core = match row.core.as_deref() {
        Some("clash-rs") => 0,
        Some("mihomo") => 1,
        None => {
            for v in [
                &mut row.upload_mbps,
                &mut row.download_mbps,
                &mut row.upload_stdev_mbps,
                &mut row.download_stdev_mbps,
            ] {
                *v *= 1048576.0 / 1e6;
            }
            0
        }
        Some(other) => anyhow::bail!("Unexpected core {other}"),
    };
    let normalized = transport.strip_suffix("-netem").unwrap_or(transport);
    let case = Case {
        impaired: row.label.ends_with("-netem")
            || row.label.contains("-netem-")
            || row.netem.as_ref().is_some_and(|n| !n.is_empty()),
        protocol_order: PROTOCOLS.iter().position(|p| p.0 == protocol).unwrap_or(99),
        protocol: protocol.into(),
        transport_order: TRANSPORTS
            .iter()
            .position(|p| *p == normalized)
            .unwrap_or(99),
        transport: transport.into(),
        workload: match row.duration_seconds {
            Some(n) => Workload::Seconds(n),
            None => Workload::Bytes(row.total_bytes.context("Missing sample size")?),
        },
        runs: row.runs.unwrap_or(1),
        netem: row.netem.clone(),
    };
    let slot = &mut pairs.entry(case).or_default()[core];
    ensure!(slot.is_none(), "Duplicate core for {}", row.label);
    *slot = Some(row);
    Ok(())
}

fn direction(
    cells: &mut Vec<String>,
    pair: &[Option<Row>; 2],
    compare: bool,
    metric: impl Fn(&Row) -> (f64, f64),
) {
    for row in &pair[..if compare { 2 } else { 1 }] {
        cells.push(
            row.as_ref()
                .map(|r| {
                    let (rate, sd) = metric(r);
                    if sd > 0.0 {
                        format!("{rate:.1} ±{sd:.1}")
                    } else {
                        format!("{rate:.1}")
                    }
                })
                .unwrap_or_else(|| "—".into()),
        );
    }
    if compare {
        cells.push(match (&pair[0], &pair[1]) {
            (Some(c), Some(m)) if metric(m).0 > 0.0 => {
                format!("{:.2}×", metric(c).0 / metric(m).0)
            }
            _ => "—".into(),
        });
    }
}

fn table(
    pairs: &Pairs,
    mihomo: Option<&str>,
    revision: Option<&str>,
) -> Result<String> {
    let compare = mihomo.is_some() || pairs.values().any(|p| p[1].is_some());
    let mut out = String::from("## 📊 Proxy Throughput Results\n\n");
    let mut headers = vec!["Transport", "Per sample", "Runs"];
    if compare {
        let candidate = revision
            .map(|s| format!("ClashRS `{s}`"))
            .unwrap_or_else(|| "ClashRS".into());
        let reference = mihomo
            .map(|s| format!("Mihomo {s}"))
            .unwrap_or_else(|| "Mihomo".into());
        writeln!(
            out,
            "**{candidate} vs {reference}** · Mbps, median ± sample standard \
             deviation."
        )?;
        out.push_str(
            "Ratios are ClashRS / Mihomo. Above 1× means ClashRS was faster. A \
             dash means no comparable measurement is available.\n\n",
        );
        headers.extend([
            "ClashRS Upload",
            "Mihomo Upload",
            "Upload Ratio",
            "ClashRS Download",
            "Mihomo Download",
            "Download Ratio",
        ]);
    } else {
        headers.extend(["Upload Mbps (±σ)", "Download Mbps (±σ)"]);
    }
    if pairs
        .keys()
        .any(|k| matches!(k.workload, Workload::Seconds(_)))
    {
        out.push_str(
            "iperf3 measures receiver throughput through one TCP tunnel stream per \
             sample. Download uses reverse mode.\n\n",
        );
    }
    if pairs.is_empty() {
        out.push_str("_No results recorded._\n");
    }
    let mut group = None;
    for (k, p) in pairs {
        if group != Some((k.impaired, &k.protocol)) {
            if group.is_some() {
                out.push('\n');
            }
            if k.impaired && !group.is_some_and(|(imp, _)| imp) {
                out.push_str("### Netem Tests (50 ms delay, 1% packet loss)\n\n");
            }
            group = Some((k.impaired, &k.protocol));
            let title = PROTOCOLS
                .get(k.protocol_order)
                .map(|p| p.1.to_owned())
                .unwrap_or_else(|| k.protocol.to_uppercase());
            writeln!(
                out,
                "{} {title}\n\n| {} |\n|{}",
                if k.impaired { "####" } else { "###" },
                headers.join(" | "),
                "---|".repeat(headers.len())
            )?;
        }
        let sample = match k.workload {
            Workload::Seconds(n) => format!("{n} s"),
            Workload::Bytes(n) => format!("{} MiB", n as f64 / 1048576.0),
        };
        let mut cells =
            vec![format!("`{}`", k.transport), sample, k.runs.to_string()];
        direction(&mut cells, p, compare, |r| {
            (r.upload_mbps, r.upload_stdev_mbps)
        });
        direction(&mut cells, p, compare, |r| {
            (r.download_mbps, r.download_stdev_mbps)
        });
        writeln!(out, "| {} |", cells.join(" | "))?;
    }
    if !pairs.is_empty() {
        out.push('\n');
    }
    if compare && !pairs.is_empty() {
        writeln!(
            out,
            "Paired results for {} of {} recorded variants.",
            pairs
                .values()
                .filter(|p| p.iter().all(Option::is_some))
                .count(),
            pairs.len()
        )?;
    }
    Ok(out)
}

fn environment(out: &mut String, env: &Value) -> Result<()> {
    out.truncate(out.trim_end_matches('\n').len());
    out.push_str("\n\n### 🖥️ Test Environment\n\n| | |\n|---|---|\n");
    if let Some(system) = env["os"]["system"].as_str() {
        writeln!(
            out,
            "| **OS** | {} |",
            format!("{} {}", system, env["os"]["release"].as_str().unwrap_or(""))
                .trim()
        )?;
        writeln!(
            out,
            "| **Architecture** | {} |",
            env["os"]["machine"].as_str().unwrap_or("unknown")
        )?;
    }
    for (key, title, suffix) in [
        ("kernel", "Kernel", ""),
        ("cpu", "CPU", ""),
        ("cpu_cores", "CPU Cores", ""),
        ("memory_gb", "Memory", " GB"),
        ("docker", "Docker", ""),
        ("rustc", "Rust", ""),
    ] {
        if !env[key].is_null() && env[key].as_str() != Some("") {
            let value = env[key]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| env[key].to_string());
            writeln!(out, "| **{title}** | {value}{suffix} |")?;
        }
    }
    Ok(())
}

fn run(args: Args) -> Result<()> {
    let mut pairs = Pairs::new();
    let mut invalid = false;
    for line in BufReader::new(fs::File::open(&args.results)?).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str(&line) {
            Ok(row) => insert(&mut pairs, row)?,
            Err(e) => {
                eprintln!("Warning: skipping invalid result: {e}");
                invalid = true;
            }
        }
    }
    let mut report = table(
        &pairs,
        args.compare_mihomo.as_deref(),
        args.clash_revision.as_deref(),
    )?;
    if let Some(env) = args.env_json.and_then(|s| serde_json::from_str(&s).ok()) {
        environment(&mut report, &env)?;
    }
    if let Some(url) = args.run_url {
        report.truncate(report.trim_end_matches('\n').len());
        writeln!(
            report,
            "\n\n[📎 View full workflow run and download artifacts]({url})"
        )?;
    }
    if let Some(path) = args.output {
        fs::write(&path, report)?;
        println!("Written to {}", path.display());
    } else {
        print!("{report}");
    }
    ensure!(
        args.compare_mihomo.is_none()
            || (!invalid
                && !pairs.is_empty()
                && pairs.values().all(|p| p.iter().all(Option::is_some))),
        "Incomplete throughput comparison. See the per-core logs."
    );
    Ok(())
}
fn main() -> Result<()> {
    run(Args::parse())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn pairing_and_legacy_units() -> Result<()> {
        let mut pairs = Pairs::new();
        let mut data = json!({"label":"ss-plain","total_bytes":1048576,"runs":3,"upload_mbps":80.0,"download_mbps":20.0});
        insert(&mut pairs, serde_json::from_value(data.clone())?)?;
        assert!(table(&pairs, None, None)?.contains("| 83.9 | 21.0 |"));
        data["core"] = json!("clash-rs");
        assert!(insert(&mut pairs, serde_json::from_value(data.clone())?).is_err());
        data["core"] = json!("mihomo");
        data["upload_mbps"] = json!(0);
        insert(&mut pairs, serde_json::from_value(data.clone())?)?;
        assert!(table(&pairs, None, None)?.contains("| 83.9 | 0.0 | — |"));
        data["runs"] = json!(2);
        insert(&mut pairs, serde_json::from_value(data)?)?;
        assert!(table(&pairs, None, None)?.contains("Paired results for 1 of 2"));
        Ok(())
    }
    #[test]
    fn renders_interleaved_cases_and_requires_complete_pairs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let results = dir.path().join("rows");
        let output = dir.path().join("report.md");
        let row = json!({"core":"mihomo","label":"ss-plain","duration_seconds":5,"runs":3,"upload_mbps":40,"download_mbps":80});
        let mut clash = row.clone();
        clash["core"] = json!("clash-rs");
        clash["upload_mbps"] = json!(80);
        clash["upload_stdev_mbps"] = json!(2.5);
        clash["download_mbps"] = json!(20);
        let run_report = || {
            run(Args {
                results: results.clone(),
                output: Some(output.clone()),
                run_url: None,
                env_json: None,
                compare_mihomo: Some("v1.2.3".into()),
                clash_revision: None,
            })
        };
        fs::write(&results, row.to_string())?;
        assert!(run_report().is_err());
        assert!(fs::read_to_string(&output)?.contains("| — | 40.0 | — |"));
        let mut impaired = row.clone();
        impaired["label"] = json!("ss-plain-netem");
        let mut impaired_clash = clash.clone();
        impaired_clash["label"] = impaired["label"].clone();
        fs::write(
            &results,
            format!("{impaired}\n{row}\n{clash}\n{impaired_clash}"),
        )?;
        run_report()?;
        let report = fs::read_to_string(&output)?;
        assert!(report.contains(
            "| `plain` | 5 s | 3 | 80.0 ±2.5 | 40.0 | 2.00× | 20.0 | 80.0 | 0.25× |"
        ));
        assert!(report.find("`plain`") < report.find("### Netem Tests"));
        for (key, value) in [
            ("duration_seconds", json!(6)),
            ("runs", json!(2)),
            ("netem", json!("50ms 1%loss")),
        ] {
            let mut changed = row.clone();
            changed[key] = value;
            fs::write(&results, format!("{changed}\n{clash}"))?;
            assert!(run_report().is_err());
        }
        Ok(())
    }
}
