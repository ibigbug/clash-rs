use crate::benchmark_process::checked;
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};
use uuid::Uuid;

const NETSHOOT: &str =
    "docker.io/nicolaka/netshoot@sha256:\
     b09d9b21381f47a79b3cbcb30da25266dc17186ea00ae65e99fdc51396f48e70";
pub type Bindings = HashMap<String, String>;

pub fn render(value: &mut Value, bindings: &Bindings) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (key, mut val) in std::mem::take(map) {
                render(&mut val, bindings)?;
                let key = if key.starts_with('$') {
                    bindings
                        .get(&key)
                        .with_context(|| {
                            format!("unknown benchmark placeholder {key}")
                        })?
                        .clone()
                } else {
                    key
                };
                map.insert(key, val);
            }
        }
        Value::Array(items) => {
            for item in items {
                render(item, bindings)?;
            }
        }
        Value::String(s) if s.starts_with('$') => {
            *s = bindings
                .get(s)
                .with_context(|| format!("unknown benchmark placeholder {s}"))?
                .clone()
        }
        _ => {}
    }
    Ok(())
}

#[derive(Clone, Deserialize)]
pub struct Server {
    pub name: String,
    image: String,
    #[serde(default)]
    configs: BTreeMap<String, Value>,
    #[serde(default)]
    mounts: BTreeMap<String, PathBuf>,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    entrypoint: Option<String>,
    pub egress: Option<String>,
    #[serde(default)]
    pub netem: bool,
}

pub fn servers(bindings: &Bindings) -> Result<Vec<Server>> {
    let mut data: Value =
        serde_yaml::from_str(include_str!("throughput-servers.yaml"))?;
    render(&mut data, bindings)?;
    let mut servers: Vec<Server> = serde_json::from_value(data)?;
    for (label, base) in [
        ("ss-plain", "ss"),
        ("trojan-tcp", "trojan-tcp"),
        ("hysteria2-plain", "hysteria2-plain"),
        ("shadowquic-plain", "shadowquic"),
    ] {
        let server = servers
            .iter()
            .find(|s| s.name == base)
            .context("missing netem base server")?
            .clone();
        servers.push(Server {
            name: format!("{label}-netem"),
            netem: true,
            ..server
        });
    }
    Ok(servers)
}

pub struct Bridge {
    engine: String,
    name: String,
    log: File,
    containers: Vec<(String, String)>,
}

impl Bridge {
    pub fn create(log: File) -> Result<Self> {
        let engine =
            std::env::var("CONTAINER_ENGINE").unwrap_or_else(|_| "docker".into());
        let name = format!("throughput-{}", Uuid::new_v4().simple());
        checked(&engine, &["network", "create", &name])?;
        Ok(Self {
            engine,
            name,
            log,
            containers: Vec::new(),
        })
    }

    pub fn start(&mut self, dir: &Path, server: Server) -> Result<(String, String)> {
        let name = &server.name;
        let mut cmd = Command::new(&self.engine);
        cmd.args([
            "run",
            "-d",
            "--network",
            &self.name,
            "--network-alias",
            name,
        ]);
        let config_dir = dir.join(name);
        fs::create_dir(&config_dir)?;
        for (target, path) in server.mounts {
            cmd.args([
                "-v",
                &format!("{}:{target}:ro", path.canonicalize()?.display()),
            ]);
        }
        for (target, content) in server.configs {
            let path = config_dir.join(
                Path::new(&target)
                    .file_name()
                    .context("invalid config path")?,
            );
            fs::write(
                &path,
                match content {
                    Value::String(s) => s,
                    other => other.to_string(),
                },
            )?;
            cmd.args(["-v", &format!("{}:{target}:ro", path.display())]);
        }
        for (key, value) in server.env {
            cmd.arg("-e").arg(format!("{key}={value}"));
        }
        if let Some(entry) = server.entrypoint {
            cmd.args(["--entrypoint", &entry]);
        }
        let out = cmd
            .arg(server.image)
            .args(server.command)
            .stderr(self.log.try_clone()?)
            .output()?;
        ensure!(
            out.status.success(),
            "could not start {name}; see throughput-servers.log"
        );
        let id = String::from_utf8(out.stdout)?.trim().to_owned();
        self.containers.push((name.clone(), id.clone()));
        if server.netem {
            checked(
                &self.engine,
                &[
                    "run",
                    "--rm",
                    "--cap-add",
                    "NET_ADMIN",
                    "--network",
                    &format!("container:{id}"),
                    NETSHOOT,
                    "tc",
                    "qdisc",
                    "add",
                    "dev",
                    "eth0",
                    "root",
                    "netem",
                    "delay",
                    "50ms",
                    "loss",
                    "1%",
                ],
            )?;
        }
        let info: Value = serde_json::from_slice(
            &checked(&self.engine, &["inspect", &id])?.stdout,
        )?;
        let ep = &info[0]["NetworkSettings"]["Networks"][&self.name];
        let ip = ep["IPAddress"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing bridge IP")?;
        ensure!(
            info[0]["State"]["Running"] == true,
            "{name} exited; see throughput-servers.log"
        );
        Ok((
            ip.into(),
            ep["Gateway"]
                .as_str()
                .context("missing bridge gateway")?
                .into(),
        ))
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        for (name, id) in self.containers.iter().rev() {
            let _ = writeln!(self.log, "--- {name} ---");
            if let (Ok(stdout), Ok(stderr)) =
                (self.log.try_clone(), self.log.try_clone())
            {
                let _ = Command::new(&self.engine)
                    .args(["logs", "--tail", "40", id])
                    .stdout(stdout)
                    .stderr(stderr)
                    .status();
            }
            let _ = Command::new(&self.engine).args(["rm", "-fv", id]).output();
        }
        let _ = Command::new(&self.engine)
            .args(["network", "rm", &self.name])
            .output();
    }
}
