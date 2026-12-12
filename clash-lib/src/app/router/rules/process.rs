use crate::session::Session;

use super::RuleMatcher;

#[cfg(any(
    target_os = "linux",
    target_os = "macos",
    windows,
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
mod lookup;

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    windows,
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
)))]
mod lookup {
    use crate::session::{Network, ProcessInfo};

    pub(crate) async fn find_process(
        _: std::net::SocketAddr,
        _: Network,
    ) -> Option<ProcessInfo> {
        None
    }
}

pub(crate) use lookup::find_process;

pub struct Process {
    pub name: String,
    pub target: String,
    pub name_only: bool,
}

impl std::fmt::Display for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} process {}", self.target, self.name)
    }
}

impl RuleMatcher for Process {
    fn apply(&self, sess: &Session) -> bool {
        sess.process.as_ref().is_some_and(|process| {
            let value = if self.name_only {
                &process.name
            } else {
                &process.path
            };
            !value.is_empty()
                && if cfg!(windows) {
                    value.eq_ignore_ascii_case(&self.name)
                } else {
                    value == &self.name
                }
        })
    }

    fn target(&self) -> &str {
        &self.target
    }

    fn payload(&self) -> String {
        self.name.clone()
    }

    fn type_name(&self) -> &str {
        if self.name_only {
            "ProcessName"
        } else {
            "ProcessPath"
        }
    }

    fn should_find_process(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::ProcessInfo;

    #[test]
    fn matches_only_the_requested_process_field_in_full() {
        let rule = |name: &str, name_only| Process {
            name: name.to_owned(),
            target: "DIRECT".to_owned(),
            name_only,
        };
        let mut sess = Session::default();
        assert!(!rule("curl", true).apply(&sess));
        assert!(!rule("/usr/bin/curl", false).apply(&sess));
        assert!(!sess.as_map().contains_key("process"));
        assert!(!sess.as_map().contains_key("processPath"));

        sess.process = Some(
            ProcessInfo {
                pid: 42,
                name: "curl".into(),
                path: "/usr/bin/curl".into(),
            }
            .into(),
        );
        assert!(rule("curl", true).apply(&sess));
        assert!(rule("/usr/bin/curl", false).apply(&sess));
        assert!(!rule("cur", true).apply(&sess));
        assert!(!rule("/usr/bin/curl", true).apply(&sess));
        assert!(!rule("curl", false).apply(&sess));
        assert!(!rule("/usr/bin/cur", false).apply(&sess));
        assert_eq!(rule("CURL", true).apply(&sess), cfg!(windows));
        assert_eq!(rule("/USR/BIN/curl", false).apply(&sess), cfg!(windows));
        assert_eq!(rule("curl", true).type_name(), "ProcessName");
        assert_eq!(rule("/usr/bin/curl", false).type_name(), "ProcessPath");
    }
}
