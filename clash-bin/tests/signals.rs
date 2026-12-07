#![cfg(unix)]

use std::{
    fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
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

/// A command that runs the clash-rs binary. Under `cross`, the binary is for
/// another architecture and runs through the same emulator as the tests.
fn clash_rs() -> Command {
    let exe = env!("CARGO_BIN_EXE_clash-rs");
    let runner = std::env::var("CROSS_TARGET_RUNNER").unwrap_or_default();
    let mut runner = runner.split_whitespace();
    match runner.next() {
        Some(program) => {
            let mut command = Command::new(program);
            command.args(runner).arg(exe);
            command
        }
        None => Command::new(exe),
    }
}

/// clash-rs started in a temporary directory with `config`, its output going
/// to a log there.
struct Instance {
    temp: tempfile::TempDir,
    child: Child,
}

impl Instance {
    fn start(config: &str) -> anyhow::Result<Self> {
        let temp = tempfile::tempdir()?;
        fs::write(temp.path().join("config.yaml"), config)?;
        // Present so that startup does not download them.
        fs::write(
            temp.path().join("Country.mmdb"),
            include_bytes!("../../clash-lib/tests/data/geo-update.mmdb"),
        )?;
        fs::write(temp.path().join("geosite.dat"), "")?;
        let log = fs::File::create(temp.path().join("output.log"))?;
        let child = clash_rs()
            .args(["--compatibility", "-d"])
            .arg(temp.path())
            .arg("--ext-ctl-unix")
            .arg(temp.path().join("api.sock"))
            .stdout(log.try_clone()?)
            .stderr(log)
            .spawn()?;
        Ok(Self { temp, child })
    }

    fn socket(&self) -> std::path::PathBuf {
        self.temp.path().join("api.sock")
    }

    fn signal(&self, signal: &str) -> anyhow::Result<()> {
        let sent = Command::new("kill")
            .args(["-s", signal, &self.child.id().to_string()])
            .status()?;
        anyhow::ensure!(sent.success(), "kill -s {signal} failed");
        Ok(())
    }

    fn wait(&mut self) -> anyhow::Result<std::process::ExitStatus> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            anyhow::ensure!(Instant::now() < deadline, "still running");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Wait for a connection from the instance to `server`.
    fn accept(&mut self, server: &TcpListener) -> anyhow::Result<TcpStream> {
        server.set_nonblocking(true)?;
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match server.accept() {
                Ok((stream, _)) => return Ok(stream),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            if let Some(status) = self.child.try_wait()? {
                anyhow::bail!("exited with {status} before connecting");
            }
            anyhow::ensure!(Instant::now() < deadline, "did not connect");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Run `test`, adding the output of clash-rs to its error.
    fn check(
        mut self,
        test: impl FnOnce(&mut Self) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        let result = test(&mut self);
        let _ = self.child.kill();
        let _ = self.child.wait();
        result.map_err(|e| {
            let output = fs::read_to_string(self.temp.path().join("output.log"))
                .unwrap_or_default();
            e.context(format!("output of clash-rs:\n{output}"))
        })
    }
}

/// The binary stops cleanly on `signal`, rather than being killed by it.
fn stops_cleanly_on(signal: &str) -> anyhow::Result<()> {
    Instance::start("mode: direct")?.check(|instance| {
        let socket = instance.socket();
        wait_for_api(&mut instance.child, &socket)?;
        instance.signal(signal)?;
        let status = instance.wait()?;
        // Killed by the signal, the process would have no exit code.
        anyhow::ensure!(status.code() == Some(0), "exited with {status}");
        Ok(())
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

/// A second signal exits right away, even while starting up is stuck.
#[test]
fn second_signal_exits_right_away() -> anyhow::Result<()> {
    // Accepts the dashboard download and never answers it.
    let server = TcpListener::bind("127.0.0.1:0")?;
    let config = format!(
        "mode: direct\nexternal-ui: ui\nexternal-ui-url: http://{}/ui.zip\n",
        server.local_addr()?
    );
    Instance::start(&config)?.check(|instance| {
        let _download = instance.accept(&server)?;
        instance.signal("TERM")?;
        std::thread::sleep(Duration::from_millis(500));
        anyhow::ensure!(
            instance.child.try_wait()?.is_none(),
            "did not wait for startup"
        );
        instance.signal("TERM")?;
        let status = instance.wait()?;
        anyhow::ensure!(status.code() == Some(130), "exited with {status}");
        Ok(())
    })
}
