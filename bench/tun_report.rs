use std::fmt::Write;

use anyhow::{Context, Result, ensure};
use serde_json::Value;

fn number(data: &Value, key: &str) -> Result<f64> {
    data[key]
        .as_f64()
        .with_context(|| format!("Expected numeric field {key}"))
}

fn scaled(value: f64, units: [&str; 4]) -> String {
    for (factor, unit) in [1e9, 1e6, 1e3].into_iter().zip(units) {
        if value >= factor {
            return format!("{:.2} {unit}", value / factor);
        }
    }
    format!("{value:.0} {}", units[3])
}

fn throughput(bps: f64) -> String {
    scaled(bps, ["Gbps", "Mbps", "Kbps", "bps"])
}

// The measurement script may record numbers or strings (e.g. "unknown").
fn label(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn has_fields(value: &Value) -> bool {
    value.as_object().is_some_and(|fields| !fields.is_empty())
}

fn environment(out: &mut String, env: &Value) -> std::fmt::Result {
    out.push_str(
        "<details>\n<summary>📊 Test Environment</summary>\n\n| Component | \
         Details |\n|-----------|---------|\n",
    );
    let os = &env["os"];
    if has_fields(os) {
        let system = os["system"].as_str().unwrap_or("Unknown");
        let release = os["release"].as_str().unwrap_or("");
        let machine = os["machine"].as_str().unwrap_or("Unknown");
        writeln!(
            out,
            "| **OS** | {system} {release} |\n| **Architecture** | {machine} |"
        )?;
    }
    for (field, title, suffix) in [
        ("cpu", "CPU", ""),
        ("cpu_cores", "CPU Cores", ""),
        ("memory_gb", "Memory", " GB"),
        ("kernel", "Kernel", ""),
    ] {
        if env[field].as_f64() != Some(0.0)
            && let Some(value) = label(&env[field])
        {
            writeln!(out, "| **{title}** | {value}{suffix} |")?;
        }
    }
    if let Some(interfaces) = env["interfaces"].as_array().filter(|v| !v.is_empty())
    {
        let names: Vec<_> = interfaces
            .iter()
            .map(|iface| {
                if let Some(name) = iface.as_str() {
                    return name.to_owned();
                }
                let name = iface["name"].as_str().unwrap_or("unknown");
                match label(&iface["speed_mbps"]) {
                    Some(speed) if speed != "unknown" => {
                        format!("{name} ({speed} Mbps)")
                    }
                    _ => name.to_owned(),
                }
            })
            .collect();
        writeln!(out, "| **Network Interfaces** | {} |", names.join(", "))?;
    }
    out.push_str("\n</details>\n\n");
    Ok(())
}

const METRICS: &str = "| Metric | Value |\n|--------|-------|\n";

fn current_performance(out: &mut String, current: &Value) -> Result<()> {
    let tun = &current["tun"];
    if has_fields(tun) {
        out.push_str("### Current PR Performance\n\n");
        out.push_str(METRICS);
        writeln!(
            out,
            "| **Throughput** | {} |",
            throughput(number(tun, "throughput_bps")?)
        )?;
        writeln!(
            out,
            "| **Data Transferred** | {} |",
            scaled(
                number(tun, "bytes_transferred")?,
                ["GB", "MB", "KB", "bytes"]
            )
        )?;
        writeln!(
            out,
            "| **Duration** | {:.2}s |",
            number(tun, "duration_seconds")?
        )?;
        writeln!(
            out,
            "| **Retransmits** | {} |\n",
            label(&tun["retransmits"]).unwrap_or_else(|| "0".into())
        )?;
    } else {
        out.push_str(
            "### ❌ Benchmark Failed\n\nThe TUN benchmark test failed to complete. \
             Check the workflow logs for details.\n\n",
        );
        if has_fields(&current["baseline"]) {
            writeln!(
                out,
                "**Baseline test succeeded:**\n- Throughput: {}\n",
                throughput(number(&current["baseline"], "throughput_bps")?)
            )?;
        }
        out.push_str(
            "**Common causes:**\n- TUN device initialization failure\n- Network \
             configuration issues\n- Timeout during iperf3 test\n\n",
        );
    }
    Ok(())
}

fn compare_throughput(
    out: &mut String,
    current: &Value,
    baseline: &Value,
) -> Result<f64> {
    let current = number(current, "throughput_bps")? / 1e9;
    let baseline = number(baseline, "throughput_bps")? / 1e9;
    ensure!(baseline != 0.0, "Baseline throughput must be nonzero.");
    let diff = current - baseline;
    let pct = diff / baseline * 100.0;
    let status = if pct < -5.0 {
        "🔴"
    } else if pct < 0.0 {
        "🟡"
    } else {
        "🟢"
    };
    out.push_str(
        "### Comparison with Baseline (master)\n\n| Metric | Baseline | Current | \
         Difference |\n|--------|----------|---------|------------|\n",
    );
    writeln!(
        out,
        "| **Throughput** | {baseline:.2} Gbps | {current:.2} Gbps | {status} \
         {diff:+.2} Gbps ({pct:+.1}%) |\n"
    )?;
    if pct < -5.0 {
        out.push_str(
            "⚠️ **Warning**: Throughput has decreased by more than 5% compared to \
             baseline.\n\n",
        );
    } else if pct > 5.0 {
        out.push_str(
            "🎉 **Great**: Throughput has improved by more than 5% compared to \
             baseline!\n\n",
        );
    }
    Ok((baseline - current) / baseline * 100.0)
}

fn profile(measurement: &Value) -> &str {
    // CI results predating the profile field used release.
    measurement["build_profile"].as_str().unwrap_or("release")
}

pub fn render(
    current: &Value,
    baseline: Option<&Value>,
) -> Result<(String, Option<f64>)> {
    ensure!(has_fields(current), "Could not load current results");
    let mut out = String::from("## 🚀 TUN Throughput Benchmark Results\n\n");
    let env = &current["environment"];
    if has_fields(env) {
        environment(&mut out, env)?;
    }
    current_performance(&mut out, current)?;
    let baseline = baseline.filter(|data| has_fields(data));
    let current_profile = profile(current);
    let mut regression = None;
    if let Some(data) = baseline
        && profile(data) == current_profile
        && has_fields(&data["tun"])
        && has_fields(&current["tun"])
    {
        regression =
            Some(compare_throughput(&mut out, &current["tun"], &data["tun"])?);
    }
    let comp = &current["comparison"];
    if has_fields(comp) {
        out.push_str("### Direct vs TUN Comparison (Local)\n\n");
        out.push_str(METRICS);
        writeln!(
            out,
            "| **Direct Connection** | {:.2} Gbps |",
            number(comp, "baseline_gbps")?
        )?;
        writeln!(
            out,
            "| **Through TUN** | {:.2} Gbps |",
            number(comp, "tun_gbps")?
        )?;
        writeln!(
            out,
            "| **Overhead** | {:.1}% |\n",
            number(comp, "overhead_percent")?
        )?;
    }
    let duration = label(&current["duration"]).unwrap_or_else(|| "10".into());
    write!(
        out,
        "<sub>🤖 Benchmark run on GitHub Actions CI • \nTest duration: {duration}s"
    )?;
    if let Some(system) = label(&env["os"]["system"]) {
        write!(
            out,
            " • {system} {}",
            env["os"]["machine"].as_str().unwrap_or("")
        )?;
    }
    if env["cpu_cores"].as_f64() != Some(0.0)
        && let Some(cores) = label(&env["cpu_cores"])
    {
        write!(out, " • {cores} cores")?;
    }
    write!(out, "\n</sub>\n\nCargo profile: `{current_profile}`.")?;
    if let Some(other) = baseline.map(profile).filter(|p| *p != current_profile) {
        write!(out, " Skipped comparison with the `{other}` baseline.")?;
    }
    Ok((out, regression))
}
