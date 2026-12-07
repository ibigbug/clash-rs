#![cfg(unix)]

use std::{
    fs,
    io::{Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Child, Command},
    time::{Duration, Instant},
};

const TIMEOUT: Duration = Duration::from_secs(60);

/// Wait until the API of `child` answers on `socket`.
fn wait_for_api(child: &mut Child, socket: &Path) -> anyhow::Result<()> {
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = loop {
        if let Ok(stream) = UnixStream::connect(socket) {
            break stream;
        }
        if let Some(status) = child.try_wait()? {
            anyhow::bail!("exited with {status} before its API came up");
        }
        anyhow::ensure!(Instant::now() < deadline, "API did not come up");
        std::thread::sleep(Duration::from_millis(100));
    };
    stream.set_read_timeout(Some(TIMEOUT))?;
    write!(
        stream,
        "GET /version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    anyhow::ensure!(response.contains(r#""version""#), "{response}");
    Ok(())
}

/// The binary stops cleanly on `signal`, rather than being killed by it.
fn stops_cleanly_on(signal: &str) -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    fs::write(temp.path().join("config.yaml"), "mode: direct")?;
    // Present so that startup does not download them.
    fs::write(
        temp.path().join("Country.mmdb"),
        include_bytes!("../../clash-lib/tests/data/geo-update.mmdb"),
    )?;
    fs::write(temp.path().join("geosite.dat"), "")?;
    let socket = temp.path().join("api.sock");
    // Shown when the test fails.
    let output = temp.path().join("output.log");

    let log = fs::File::create(&output)?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_clash-rs"))
        .args(["--compatibility", "-d"])
        .arg(temp.path())
        .arg("--ext-ctl-unix")
        .arg(&socket)
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;

    let result = (|| -> anyhow::Result<()> {
        wait_for_api(&mut child, &socket)?;
        let sent = Command::new("kill")
            .args(["-s", signal, &child.id().to_string()])
            .status()?;
        anyhow::ensure!(sent.success(), "kill -s {signal} failed");
        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            anyhow::ensure!(Instant::now() < deadline, "still running");
            std::thread::sleep(Duration::from_millis(100));
        };
        // Killed by the signal, the process would have no exit code.
        anyhow::ensure!(status.code() == Some(0), "exited with {status}");
        Ok(())
    })();
    let _ = child.kill();
    let _ = child.wait();
    result.map_err(|e| {
        let output = fs::read_to_string(&output).unwrap_or_default();
        e.context(format!("output of clash-rs:\n{output}"))
    })
}

#[test]
fn stops_cleanly_on_sigterm() -> anyhow::Result<()> {
    stops_cleanly_on("TERM")
}

#[test]
fn stops_cleanly_on_sigint() -> anyhow::Result<()> {
    stops_cleanly_on("INT")
}
