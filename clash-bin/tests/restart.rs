#![cfg(unix)]

use std::{
    fs,
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    process::{Command, Stdio},
    time::Duration,
};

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
    let stdout = BufReader::new(child.stdout.take().unwrap());

    let request = (0..300).find_map(|_| {
        std::thread::sleep(Duration::from_millis(100));
        UnixStream::connect(home.join("api.sock")).ok()
    });
    let sent = request.as_ref().is_some_and(|mut stream| {
        stream
            .write_all(b"POST /restart HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .is_ok()
    });
    // Printed once the configuration is loaded, by both processes. The output
    // ends early if the restarted one exits.
    let starts = sent.then(|| {
        stdout
            .lines()
            .map_while(Result::ok)
            .filter(|line| line.starts_with("Compatibility mode enabled"))
            .take(2)
            .count()
    });
    child.kill()?;
    child.wait()?;
    assert_eq!(starts, Some(2));
    Ok(())
}
