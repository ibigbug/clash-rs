#![cfg(unix)]

use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::net::UnixStream,
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(60);

/// Send a request to the API, waiting for the socket to accept connections.
fn request(socket: &Path, method: &str, path: &str) -> anyhow::Result<String> {
    let mut stream = (0..600)
        .find_map(|_| {
            UnixStream::connect(socket).ok().or_else(|| {
                std::thread::sleep(Duration::from_millis(100));
                None
            })
        })
        .ok_or_else(|| anyhow::anyhow!("API did not come up"))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Compatibility mode changes the working directory to the one given by `-d`. A
/// restart must still resolve a relative `-d` from where it was launched.
#[test]
fn restart_resolves_relative_directory_in_compatibility_mode() -> anyhow::Result<()>
{
    // The emulator would have to run the restarted binary too.
    if std::env::var_os("CROSS_TARGET_RUNNER").is_some_and(|v| !v.is_empty()) {
        return Ok(());
    }
    let temp = tempfile::tempdir()?;
    let home = temp.path().join("conf");
    fs::create_dir(&home)?;
    fs::write(home.join("config.yaml"), "mode: direct")?;
    // Present so that startup does not download them.
    fs::write(
        home.join("Country.mmdb"),
        include_bytes!("../../clash-lib/tests/data/geo-update.mmdb"),
    )?;
    fs::write(home.join("geosite.dat"), "")?;
    let socket = home.join("api.sock");

    let mut child = Command::new(env!("CARGO_BIN_EXE_clash-rs"))
        .args([
            "--compatibility",
            "-d",
            "conf",
            "--ext-ctl-unix",
            "api.sock",
        ])
        .current_dir(temp.path())
        .stdout(Stdio::piped())
        .spawn()?;

    // Printed once the configuration is loaded, by both processes. The channel
    // closes if the process exits.
    let stdout = BufReader::new(child.stdout.take().unwrap());
    let (started, starts) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stdout.lines().map_while(Result::ok) {
            if line.starts_with("Compatibility mode enabled")
                && started.send(()).is_err()
            {
                break;
            }
        }
    });

    let result = (|| -> anyhow::Result<String> {
        starts.recv_timeout(TIMEOUT)?;
        let restart = request(&socket, "POST", "/restart")?;
        anyhow::ensure!(restart.contains(r#""status":"ok""#), "{restart}");
        starts
            .recv_timeout(TIMEOUT)
            .map_err(|e| anyhow::anyhow!("not restarted: {e}"))?;
        request(&socket, "GET", "/version")
    })();
    child.kill()?;
    child.wait()?;
    let version = result?;
    assert!(version.contains(r#""version""#), "{version}");
    Ok(())
}
