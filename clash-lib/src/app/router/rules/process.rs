use super::RuleMatcher;

pub struct Process {
    pub name: String,
    pub target: String,
    #[allow(dead_code)]
    pub name_only: bool,
}

impl std::fmt::Display for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} process {}", self.target, self.name)
    }
}

impl RuleMatcher for Process {
    fn apply(&self, sess: &crate::session::Session) -> bool {
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        {
            use crate::session::Network;
            use tracing::debug;

            sess.process_name(|&(network, source, destination)| {
                sock2proc::find_process_name(
                    Some(source),
                    destination,
                    match network {
                        Network::Tcp => sock2proc::NetworkProtocol::TCP,
                        Network::Udp => sock2proc::NetworkProtocol::UDP,
                    },
                )
            })
            .is_some_and(|proc| {
                debug!("Matching process name: {} with {}", proc, self.name);
                if self.name_only {
                    *proc == *self.name
                } else {
                    proc.contains(self.name.as_str())
                }
            })
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "macos",
            target_os = "windows"
        )))]
        {
            use tracing::info;

            info!("PROCESS-NAME not supported on this platform: {}", &sess);
            false
        }
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.name.clone()
    }

    fn type_name(&self) -> &str {
        "Process"
    }
}
