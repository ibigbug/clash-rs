---
[package]
edition = "2024"

[dependencies]
anyhow = "1"
clap = { version = "4", features = ["derive"] }
serde_json = "1"

[dev-dependencies]
tempfile = "3"
---

use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{Context, Result};
use clap::Parser;
use serde_json::Value;

mod tun_report;

#[derive(Parser)]
#[command(about = "Compare TUN benchmark results and generate a PR comment")]
struct Args {
    /// Path to the current benchmark results JSON
    #[arg(long)]
    current: PathBuf,
    /// Path to the master benchmark results JSON
    #[arg(long)]
    baseline: Option<PathBuf>,
    /// Output file for the Markdown comment
    #[arg(long, default_value = "benchmark-comment.md")]
    output: PathBuf,
    /// Fail if throughput decreases by more than this percentage
    #[arg(long, allow_negative_numbers = true)]
    fail_on_regression: Option<f64>,
}

fn read(path: &Path) -> Result<Option<Value>> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            eprintln!("Warning: Results file not found: {}", path.display());
            return Ok(None);
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("Reading {}", path.display()));
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(value) => Ok(Some(value)),
        Err(error) => {
            eprintln!(
                "Error: Failed to parse JSON from {}: {error}",
                path.display()
            );
            Ok(None)
        }
    }
}

fn main() -> Result<ExitCode> {
    run(Args::parse())
}

fn run(args: Args) -> Result<ExitCode> {
    let current = read(&args.current)?.context("Could not load current results")?;
    let baseline = match &args.baseline {
        Some(path) => read(path)?,
        None => None,
    };
    let (comment, regression) = tun_report::render(&current, baseline.as_ref())?;
    fs::write(&args.output, &comment)
        .with_context(|| format!("Writing {}", args.output.display()))?;
    println!(
        "Comment written to {}\n\n--- Comment Preview ---\n{comment}\n--- End \
         Preview ---\n",
        args.output.display()
    );
    if let (Some(threshold), Some(pct)) =
        (args.fail_on_regression.filter(|t| *t != 0.0), regression)
    {
        if pct > threshold {
            println!(
                "❌ REGRESSION DETECTED: {pct:.1}% decrease (threshold: \
                 {threshold:?}%)"
            );
            return Ok(ExitCode::FAILURE);
        }
        println!(
            "✅ Performance acceptable: {pct:.1}% change (threshold: \
             {threshold:?}%)"
        );
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn writes_report_before_failing_on_regression() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let args = Args {
            current: dir.path().join("current.json"),
            baseline: Some(dir.path().join("baseline.json")),
            output: dir.path().join("report.md"),
            fail_on_regression: Some(5.0),
        };
        let measurement = json!({"tun": {"throughput_bps": 900000000, "bytes_transferred": 1000, "duration_seconds": 1}});
        fs::write(&args.current, measurement.to_string())?;
        fs::write(
            dir.path().join("baseline.json"),
            r#"{"tun":{"throughput_bps":1000000000}}"#,
        )?;
        let output = args.output.clone();
        assert_eq!(run(args)?, ExitCode::FAILURE);
        let report = fs::read_to_string(output)?;
        assert!(report.contains("900.00 Mbps"));
        assert!(report.contains("(-10.0%)"));
        Ok(())
    }

    #[test]
    fn failed_tun_retains_direct_measurement() -> Result<()> {
        let data = json!({"tun": null, "baseline": {"throughput_bps": 10000}, "environment": {"interfaces": ["lo", {"name":"eth0","speed_mbps":1000}]}});
        let (report, regression) = tun_report::render(&data, None)?;
        assert!(report.contains("Benchmark Failed"));
        assert!(report.contains("10.00 Kbps"));
        assert!(report.contains("lo, eth0 (1000 Mbps)"));
        assert_eq!(regression, None);
        Ok(())
    }
}
