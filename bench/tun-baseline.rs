---
[package]
edition = "2024"

[dependencies]
anyhow = "1"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
tempfile = "3"
---

use std::{
    env, fs,
    io::{Seek, Write},
    path::Path,
    process::{Command, Stdio},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const FILE: &str = "tun-benchmark.json";
const CURRENT: &str = "benchmark-pr.json";
const REPORT: &str = "benchmark-comment.md";
const MASTER: &str = "refs/heads/master";

#[derive(Deserialize, Serialize)]
struct Source {
    repository: String,
    #[serde(rename = "ref")]
    git_ref: String,
    sha: String,
    run_id: u64,
    run_number: u64,
}

fn gist_endpoint(id: &str) -> Result<String> {
    ensure!(
        !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "Set TUN_BENCHMARK_GIST_ID to the benchmark Gist ID."
    );
    Ok(format!("gists/{id}"))
}

fn check_measurement(data: &Value) -> Result<()> {
    ensure!(
        data["tun"]["throughput_bps"]
            .as_f64()
            .is_some_and(|n| n > 0.0),
        "Invalid TUN benchmark throughput."
    );
    Ok(())
}

fn baseline(gist: &[u8], repo: &str) -> Result<Option<(Value, Source)>> {
    let gist: Value = serde_json::from_slice(gist)?;
    let files = gist["files"].as_object().context("Invalid Gist response")?;
    let Some(file) = files.get(FILE) else {
        return Ok(None);
    };
    ensure!(file["truncated"] != true, "Truncated master baseline.");
    let data: Value = serde_json::from_str(
        file["content"]
            .as_str()
            .context("Missing Gist file content")?,
    )?;
    if data == json!({}) {
        return Ok(None);
    }
    check_measurement(&data)?;
    let source: Source = serde_json::from_value(data["source"].clone())?;
    ensure!(
        !repo.is_empty()
            && source.repository == repo
            && source.git_ref == MASTER
            && source.sha.len() == 40
            && source
                .sha
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
        "Invalid master benchmark source."
    );
    Ok(Some((data, source)))
}

fn fetch(command: &mut Command) -> Result<Vec<u8>> {
    let output = command.stderr(Stdio::inherit()).output()?;
    ensure!(
        output.status.success(),
        "Gist fetch failed ({})",
        output.status
    );
    Ok(output.stdout)
}

fn compare(
    dir: &Path,
    gist: Option<Result<Vec<u8>>>,
    repo: &str,
    server: &str,
) -> Result<()> {
    let mut report = Command::new("python3");
    report
        .current_dir(dir)
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("compare_results.py"))
        .args(["--current", CURRENT, "--output", REPORT]);
    let mut file;
    let note = match gist {
        None => "Master baseline Gist is not configured.".into(),
        Some(Err(error)) => {
            eprintln!("{error}");
            "Master baseline Gist is unavailable.".into()
        }
        Some(Ok(bytes)) => match baseline(&bytes, repo) {
            Err(error) => {
                eprintln!("Invalid master baseline: {error}");
                "Master baseline Gist contains an invalid benchmark.".into()
            }
            Ok(None) => "No master benchmark has been published yet.".into(),
            Ok(Some((data, source))) => {
                file = tempfile::NamedTempFile::new()?;
                serde_json::to_writer(&mut file, &data)?;
                report.arg("--baseline").arg(file.path());
                let url = format!("{server}/{repo}");
                let Source { sha, run_id, .. } = source;
                format!(
                    "Baseline: [master@{}]({url}/commit/{sha}) ([run \
                     {run_id}]({url}/actions/runs/{run_id})).",
                    &sha[..8]
                )
            }
        },
    };
    ensure!(
        report.status()?.success(),
        "Benchmark report generation failed."
    );
    let mut comment = fs::OpenOptions::new().append(true).open(dir.join(REPORT))?;
    writeln!(comment, "\n\n{note}")?;
    Ok(())
}

fn publish(endpoint: &str, repo: &str) -> Result<()> {
    ensure!(
        env::var("GITHUB_REF")? == MASTER
            && matches!(
                env::var("GITHUB_EVENT_NAME")?.as_str(),
                "push" | "workflow_dispatch"
            ),
        "Only master pushes and manual master runs can publish."
    );
    let bytes = fetch(Command::new("gh").args(["api", endpoint]))?;
    let previous = baseline(&bytes, repo)?;
    let mut current: Value = serde_json::from_slice(&fs::read(CURRENT)?)?;
    check_measurement(&current)?;
    let run_number = env::var("GITHUB_RUN_NUMBER")?.parse::<u64>()?;
    if previous.is_some_and(|(_, source)| source.run_number > run_number) {
        println!("A newer master run has already published a baseline.");
        return Ok(());
    }
    current["source"] = serde_json::to_value(Source {
        repository: repo.into(),
        git_ref: MASTER.into(),
        sha: env::var("GITHUB_SHA")?,
        run_id: env::var("GITHUB_RUN_ID")?.parse()?,
        run_number,
    })?;
    let mut payload = tempfile::tempfile()?;
    serde_json::to_writer(
        &mut payload,
        &json!({"files": { (FILE): { "content": current.to_string() } }}),
    )?;
    payload.rewind()?;
    let status = Command::new("gh")
        .args([
            "api", "--method", "PATCH", endpoint, "--input", "-", "--silent",
        ])
        .stdin(payload)
        .status()?;
    ensure!(status.success(), "Gist publication failed ({status}).");
    Ok(())
}

fn main() -> Result<()> {
    let id = env::var("TUN_BENCHMARK_GIST_ID").unwrap_or_default();
    match env::args().nth(1).as_deref() {
        Some("compare") => {
            let gist = if id.is_empty() {
                None
            } else {
                let url = format!("https://api.github.com/{}", gist_endpoint(&id)?);
                Some(fetch(Command::new("curl").args([
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--retry",
                    "3",
                    &url,
                ])))
            };
            compare(
                Path::new("."),
                gist,
                &env::var("GITHUB_REPOSITORY").unwrap_or_default(),
                &env::var("GITHUB_SERVER_URL")
                    .unwrap_or_else(|_| "https://github.com".into()),
            )
        }
        Some("publish") => {
            publish(&gist_endpoint(&id)?, &env::var("GITHUB_REPOSITORY")?)
        }
        _ => bail!("Expected compare or publish."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REPO: &str = "example/clash-rs";
    const SERVER: &str = "https://github.com";

    fn current() -> Value {
        json!({"build_profile": "dev", "tun": {"throughput_bps": 2_000_000_000_u64, "bytes_transferred": 1000, "duration_seconds": 10}})
    }

    fn comment(gist: Option<Result<Vec<u8>>>) -> Result<String> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join(CURRENT), current().to_string())?;
        compare(dir.path(), gist, REPO, SERVER)?;
        Ok(fs::read_to_string(dir.path().join(REPORT))?)
    }

    #[test]
    fn unavailable_gist_reports_current_measurement() -> Result<()> {
        let report = comment(Some(Err(anyhow::anyhow!("fetch failed"))))?;
        assert!(report.contains("2.00 Gbps"));
        assert!(report.contains("Master baseline Gist is unavailable."));
        assert!(!report.contains("Comparison with Baseline"));
        Ok(())
    }

    #[test]
    fn invalid_stored_benchmark_reports_current_measurement() -> Result<()> {
        let gist = json!({"files": {(FILE): {"content": "{"}}});
        let report = comment(Some(Ok(serde_json::to_vec(&gist)?)))?;
        assert!(report.contains("2.00 Gbps"));
        assert!(
            report.contains("Master baseline Gist contains an invalid benchmark.")
        );
        assert!(!report.contains("Comparison with Baseline"));
        Ok(())
    }

    #[test]
    fn available_gist_compares_with_master() -> Result<()> {
        let mut data = current();
        data["tun"]["throughput_bps"] = json!(1_000_000_000);
        data["source"] = json!({"repository": REPO, "ref": MASTER, "sha": "a".repeat(40), "run_id": 7, "run_number": 1});
        let gist = json!({"files": {(FILE): {"content": data.to_string()}}});
        let report = comment(Some(Ok(serde_json::to_vec(&gist)?)))?;
        assert!(report.contains("Comparison with Baseline (master)"));
        assert!(report.contains("+100.0%"));
        assert!(report.contains("/actions/runs/7"));

        data.as_object_mut()
            .context("expected measurement object")?
            .remove("build_profile");
        let gist = json!({"files": {(FILE): {"content": data.to_string()}}});
        let report = comment(Some(Ok(serde_json::to_vec(&gist)?)))?;
        assert!(report.contains("2.00 Gbps"));
        assert!(report.contains("Skipped comparison with the `release` baseline."));
        assert!(!report.contains("Comparison with Baseline"));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn publication_requires_a_successful_fetch() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir()?;
        let gh = dir.path().join("gh");
        fs::write(
            &gh,
            "#!/bin/sh\nif [ \"$2\" = --method ]; then cat > patch.json; else cat \
             gist.json; fi\n",
        )?;
        fs::set_permissions(gh, fs::Permissions::from_mode(0o755))?;
        fs::write(dir.path().join(CURRENT), current().to_string())?;
        let path = env::join_paths(std::iter::once(dir.path().to_owned()).chain(
            env::split_paths(&env::var_os("PATH").context("missing PATH")?),
        ))?;
        let mut publish = Command::new(env!("CARGO"));
        publish
            .current_dir(dir.path())
            .args([
                "--offline",
                "-Zscript",
                env!("CARGO_MANIFEST_PATH"),
                "publish",
            ])
            .env("PATH", path)
            .env("TUN_BENCHMARK_GIST_ID", "abc")
            .env("GITHUB_REPOSITORY", REPO)
            .env("GITHUB_REF", MASTER)
            .env("GITHUB_EVENT_NAME", "workflow_dispatch")
            .env("GITHUB_SHA", "a".repeat(40))
            .env("GITHUB_RUN_ID", "7")
            .env("GITHUB_RUN_NUMBER", "2");
        let failed = publish.output()?;
        assert!(!failed.status.success());
        assert!(
            String::from_utf8_lossy(&failed.stderr).contains("Gist fetch failed")
        );
        let patch = dir.path().join("patch.json");
        assert!(!patch.exists());

        let invalid = json!({"files": {(FILE): {"content": "{"}}});
        fs::write(dir.path().join("gist.json"), serde_json::to_vec(&invalid)?)?;
        assert!(!publish.output()?.status.success());
        assert!(!patch.exists());

        fs::write(dir.path().join("gist.json"), r#"{"files":{}}"#)?;
        assert!(publish.status()?.success());
        let payload: Value = serde_json::from_slice(&fs::read(&patch)?)?;
        let result: Value = serde_json::from_str(
            payload["files"][FILE]["content"]
                .as_str()
                .context("missing content")?,
        )?;
        assert_eq!(result["tun"], current()["tun"]);
        assert_eq!(result["source"]["run_number"], 2);

        fs::rename(&patch, dir.path().join("gist.json"))?;
        assert!(publish.env("GITHUB_RUN_NUMBER", "1").status()?.success());
        assert!(!patch.exists());
        Ok(())
    }
}
