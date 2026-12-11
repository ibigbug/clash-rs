use std::{net::IpAddr, sync::Arc};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderValue, StatusCode, Uri, header, uri::Authority};
use tower_http::cors::{AllowOrigin, Any};
use tracing::warn;

/// Browser origins allowed to use the controller. Requests without an
/// `Origin` header come from non-browser clients and are not restricted here.
#[derive(Debug, Default)]
pub struct OriginPolicy {
    any: bool,
    loopback: bool,
    origins: Vec<HeaderValue>,
}

impl OriginPolicy {
    pub fn new(configured: Option<&[String]>, has_secret: bool) -> Self {
        let Some(configured) = configured else {
            // Without a secret only pages served from this machine may call
            // the API; with one, hosted dashboards keep working.
            return Self {
                any: has_secret,
                loopback: !has_secret,
                ..Default::default()
            };
        };
        if configured.iter().any(|o| o.trim() == "*") {
            if configured.iter().any(|o| o.trim() != "*") {
                warn!(
                    "CORS origin '*' enables all origins; ignoring additional \
                     configured origins"
                );
            }
            if !has_secret {
                warn!(
                    "CORS origin '*' without a secret lets any website control the \
                     API server"
                );
            }
            return Self {
                any: true,
                ..Default::default()
            };
        }
        let origins = configured
            .iter()
            .filter_map(|v| {
                // Browsers send origins lowercased and without a path.
                let normalized = v.trim().trim_end_matches('/').to_ascii_lowercase();
                match normalized.parse() {
                    Ok(origin) => Some(origin),
                    Err(e) => {
                        warn!("ignored invalid CORS origin '{}': {}", v, e);
                        None
                    }
                }
            })
            .collect();
        Self {
            origins,
            ..Default::default()
        }
    }

    pub fn allows(&self, origin: &HeaderValue) -> bool {
        self.any
            || self.origins.contains(origin)
            || (self.loopback
                && origin_host(origin).is_some_and(|h| is_loopback_host(&h)))
    }

    pub fn cors_allow_origin(self: &Arc<Self>) -> AllowOrigin {
        if self.any {
            return Any.into();
        }
        let policy = self.clone();
        AllowOrigin::predicate(move |origin, _| policy.allows(origin))
    }

    /// `host` is a `Host` header value: loopback, or the exact authority of a
    /// configured origin.
    fn allows_host(&self, host: &str) -> bool {
        authority_host(host).is_some_and(|h| is_loopback_host(&h))
            || self.origins.iter().any(|o| {
                origin_uri(o).is_some_and(|u| {
                    u.authority()
                        .is_some_and(|a| a.as_str().eq_ignore_ascii_case(host))
                })
            })
    }
}

/// Rejects browser requests from origins outside the policy, which CORS alone
/// does not stop (simple requests, WebSockets). Without a secret, a loopback
/// listener also rejects any `Host` that is not local, which defeats DNS
/// rebinding.
#[derive(Clone)]
pub struct RequestGuard {
    policy: Arc<OriginPolicy>,
    check_host: bool,
}

impl RequestGuard {
    pub fn new(
        policy: Arc<OriginPolicy>,
        loopback_listener: bool,
        has_secret: bool,
    ) -> Self {
        // A secret already stops rebound pages, and must keep working behind
        // reverse proxies that forward their own Host.
        let check_host = loopback_listener && !has_secret && !policy.any;
        Self { policy, check_host }
    }

    fn check(&self, headers: &HeaderMap, uri: &Uri) -> Result<(), &'static str> {
        let host = match headers.get(header::HOST) {
            Some(v) => Some(v.to_str().map_err(|_| "forbidden host")?),
            None => uri.authority().map(|a| a.as_str()),
        };
        if self.check_host
            && let Some(host) = host
            && !self.policy.allows_host(host)
        {
            return Err("forbidden host");
        }
        if let Some(origin) = headers.get(header::ORIGIN)
            && !self.is_trusted_same_origin(origin, host)
            && !self.policy.allows(origin)
        {
            return Err("forbidden origin");
        }
        Ok(())
    }

    /// Same-origin pages (the embedded dashboard) pass, except that when the
    /// Host is checked a configured name must match its origin exactly.
    fn is_trusted_same_origin(
        &self,
        origin: &HeaderValue,
        host: Option<&str>,
    ) -> bool {
        let Some(host) = host else { return false };
        let same = origin_uri(origin).is_some_and(|u| {
            u.authority()
                .is_some_and(|a| a.as_str().eq_ignore_ascii_case(host))
        });
        same && (!self.check_host
            || authority_host(host).is_some_and(|h| is_loopback_host(&h)))
    }
}

pub async fn guard_request(
    State(guard): State<RequestGuard>,
    req: Request,
    next: Next,
) -> Response {
    match guard.check(req.headers(), req.uri()) {
        Ok(()) => next.run(req).await,
        Err(msg) => (StatusCode::FORBIDDEN, msg).into_response(),
    }
}

fn origin_uri(origin: &HeaderValue) -> Option<Uri> {
    let uri: Uri = origin.to_str().ok()?.parse().ok()?;
    let authority = uri.authority()?;
    (uri.scheme().is_some()
        && !authority.as_str().contains('@')
        && uri.path_and_query().is_none_or(|p| p.as_str() == "/"))
    .then_some(uri)
}

fn origin_host(origin: &HeaderValue) -> Option<String> {
    origin_uri(origin)?
        .authority()
        .and_then(|a| authority_host(a.as_str()))
}

/// Lowercased host of `host[:port]`, without IPv6 brackets.
fn authority_host(authority: &str) -> Option<String> {
    let authority: Authority = authority.parse().ok()?;
    let host = authority.host();
    let port_len = match authority.port() {
        Some(p) if p.as_str().bytes().all(|b| b.is_ascii_digit()) => {
            p.as_str().len() + 1
        }
        Some(_) => return None,
        None => 0,
    };
    // Reject userinfo and anything trailing the host the parser lets through.
    if authority.as_str().len() != host.len() + port_len {
        return None;
    }
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host == "localhost"
        || (host.len() > ".localhost".len() && host.ends_with(".localhost"))
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVIL: &str = "https://evil.example";

    /// Runs the guard for a loopback listener.
    fn check(
        configured: Option<&[&str]>,
        secret: bool,
        host: &str,
        origin: Option<&str>,
    ) -> Result<(), &'static str> {
        check_on(true, configured, secret, host, origin)
    }

    fn check_on(
        loopback: bool,
        configured: Option<&[&str]>,
        secret: bool,
        host: &str,
        origin: Option<&str>,
    ) -> Result<(), &'static str> {
        let configured: Option<Vec<String>> =
            configured.map(|c| c.iter().map(|s| s.to_string()).collect());
        let policy = OriginPolicy::new(configured.as_deref(), secret);
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, host.parse().unwrap());
        if let Some(o) = origin {
            headers.insert(header::ORIGIN, o.parse().unwrap());
        }
        RequestGuard::new(Arc::new(policy), loopback, secret)
            .check(&headers, &Uri::from_static("/"))
    }

    #[test]
    fn default_without_secret_allows_only_local_origins() {
        let h = "127.0.0.1:9090";
        assert!(check(None, false, h, None).is_ok());
        assert!(check(None, false, h, Some("http://127.0.0.1:9090")).is_ok());
        assert!(check(None, false, h, Some("http://localhost:5173")).is_ok());
        assert!(check(None, false, "[::1]:9090", Some("http://[::1]:3000")).is_ok());
        assert!(check(None, false, h, Some("http://tauri.localhost")).is_ok());
        assert!(check(None, false, h, Some(EVIL)).is_err());
        assert!(check(None, false, h, Some("null")).is_err());
        assert!(check(None, false, h, Some("http://.localhost")).is_err());
        assert!(
            check(None, false, h, Some("http://127.0.0.1@evil.example")).is_err()
        );
    }

    #[test]
    fn default_with_secret_allows_any_origin_and_host() {
        assert!(check(None, true, "127.0.0.1:9090", Some(EVIL)).is_ok());
        // Reverse proxies forwarding their own Host keep working.
        assert!(check(None, true, "clash.example.com", None).is_ok());
    }

    #[test]
    fn configured_list_is_enforced() {
        let cfg: &[&str] = &["https://Dash.Example/"];
        let h = "10.0.0.1:9090";
        assert!(
            check_on(false, Some(cfg), true, h, Some("https://dash.example"))
                .is_ok()
        );
        // Same-origin pages, such as the embedded dashboard, always pass.
        assert!(
            check_on(false, Some(cfg), true, h, Some("http://10.0.0.1:9090"))
                .is_ok()
        );
        assert!(check_on(false, Some(cfg), true, h, Some(EVIL)).is_err());
        assert!(
            check_on(false, Some(cfg), true, h, Some("http://localhost:1")).is_err()
        );
    }

    #[test]
    fn wildcard_allows_any_origin() {
        assert!(check(Some(&["*"]), false, "127.0.0.1:9090", Some(EVIL)).is_ok());
    }

    #[test]
    fn loopback_listener_without_secret_rejects_rebound_host() {
        let rebound = "rebind.evil.example:9090";
        assert_eq!(
            check(
                None,
                false,
                rebound,
                Some("http://rebind.evil.example:9090")
            ),
            Err("forbidden host")
        );
        assert!(check(None, false, rebound, None).is_err());
        assert!(check_on(false, None, true, rebound, None).is_ok());
        assert!(check(None, false, "LOCALHOST", None).is_ok());
        assert!(check(None, false, "127.0.0.2:9090", None).is_ok());
        assert!(check(None, false, "127.0.0.1:9090@evil.example", None).is_err());
        assert!(check(None, false, "localhost:80/evil", None).is_err());
        assert!(check(None, false, "[::1]evil.example", None).is_err());
    }

    #[test]
    fn configured_origin_host_must_match_exactly() {
        let cfg: &[&str] = &["http://clash.lan:9090", "https://dash.example"];
        assert!(
            check(
                Some(cfg),
                false,
                "clash.lan:9090",
                Some("http://clash.lan:9090")
            )
            .is_ok()
        );
        // A rebound name with the controller's port is not the configured
        // origin, even though the host name matches.
        assert_eq!(
            check(Some(cfg), false, "dash.example:9090", None),
            Err("forbidden host")
        );
        assert!(check(Some(cfg), false, "clash.lan:9091", None).is_err());
        assert!(
            check(
                Some(cfg),
                false,
                "dash.example",
                Some("http://dash.example")
            )
            .is_err()
        );
    }
}
