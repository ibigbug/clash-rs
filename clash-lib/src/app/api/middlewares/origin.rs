use std::{net::IpAddr, sync::Arc};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderValue, StatusCode, Uri, header};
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
            .filter_map(|v| match v.trim().parse() {
                Ok(origin) => Some(origin),
                Err(e) => {
                    warn!("ignored invalid CORS origin '{}': {}", v, e);
                    None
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
            || (self.loopback && origin_host(origin).is_some_and(is_loopback_host))
    }

    pub fn cors_allow_origin(self: &Arc<Self>) -> AllowOrigin {
        if self.any {
            return Any.into();
        }
        let policy = self.clone();
        AllowOrigin::predicate(move |origin, _| policy.allows(origin))
    }

    fn allows_host(&self, host: &str) -> bool {
        is_loopback_host(host)
            || self
                .origins
                .iter()
                .filter_map(origin_host)
                .any(|h| h.eq_ignore_ascii_case(host))
    }
}

/// Rejects browser requests from origins outside the policy, which CORS alone
/// does not stop (simple requests, WebSockets), and on a loopback listener
/// any `Host` that is not local, which defeats DNS rebinding.
#[derive(Clone)]
pub struct RequestGuard {
    policy: Arc<OriginPolicy>,
    check_host: bool,
}

impl RequestGuard {
    pub fn new(policy: Arc<OriginPolicy>, check_host: bool) -> Self {
        Self { policy, check_host }
    }

    fn check(&self, headers: &HeaderMap, uri: &Uri) -> Result<(), &'static str> {
        let host = match headers.get(header::HOST) {
            Some(v) => Some(v.to_str().map_err(|_| "forbidden host")?),
            None => uri.authority().map(|a| a.as_str()),
        };
        if self.check_host
            && let Some(host) = host
            && !authority_host(host).is_some_and(|h| self.policy.allows_host(h))
        {
            return Err("forbidden host");
        }
        if let Some(origin) = headers.get(header::ORIGIN)
            && !is_same_origin(origin, host)
            && !self.policy.allows(origin)
        {
            return Err("forbidden origin");
        }
        Ok(())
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

fn is_same_origin(origin: &HeaderValue, host: Option<&str>) -> bool {
    let Some(host) = host else { return false };
    origin
        .to_str()
        .ok()
        .and_then(|o| o.parse::<Uri>().ok())
        .and_then(|u| u.authority().map(|a| a.as_str().eq_ignore_ascii_case(host)))
        .unwrap_or(false)
}

fn origin_host(origin: &HeaderValue) -> Option<&str> {
    let rest = origin.to_str().ok()?.split_once("://")?.1;
    authority_host(rest)
}

/// Host part of `host[:port]`, without IPv6 brackets.
fn authority_host(authority: &str) -> Option<&str> {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split_once(']').map(|(h, _)| h);
    }
    let host = authority.rsplit_once(':').map_or(authority, |(h, _)| h);
    (!host.is_empty()).then_some(host)
}

fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost")
        || host
            .len()
            .checked_sub(".localhost".len())
            .is_some_and(|i| host[i..].eq_ignore_ascii_case(".localhost"))
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(
        policy: OriginPolicy,
        check_host: bool,
        host: &str,
        origin: Option<&str>,
    ) -> Result<(), &'static str> {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, host.parse().unwrap());
        if let Some(o) = origin {
            headers.insert(header::ORIGIN, o.parse().unwrap());
        }
        RequestGuard::new(Arc::new(policy), check_host)
            .check(&headers, &Uri::from_static("/"))
    }

    fn list(origins: &[&str]) -> Vec<String> {
        origins.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn default_without_secret_allows_only_local_origins() {
        let p = || OriginPolicy::new(None, false);
        assert!(check(p(), true, "127.0.0.1:9090", None).is_ok());
        assert!(
            check(p(), true, "127.0.0.1:9090", Some("http://127.0.0.1:9090"))
                .is_ok()
        );
        assert!(
            check(p(), true, "127.0.0.1:9090", Some("http://localhost:5173"))
                .is_ok()
        );
        assert!(check(p(), true, "[::1]:9090", Some("http://[::1]:3000")).is_ok());
        assert!(
            check(p(), true, "localhost:9090", Some("http://tauri.localhost"))
                .is_ok()
        );
        assert!(
            check(p(), true, "127.0.0.1:9090", Some("https://evil.example"))
                .is_err()
        );
        assert!(check(p(), true, "127.0.0.1:9090", Some("null")).is_err());
    }

    #[test]
    fn default_with_secret_allows_any_origin() {
        let p = OriginPolicy::new(None, true);
        assert!(
            check(p, true, "127.0.0.1:9090", Some("https://dash.example")).is_ok()
        );
    }

    #[test]
    fn configured_list_is_enforced() {
        let cfg = list(&["https://dash.example"]);
        let p = || OriginPolicy::new(Some(&cfg), true);
        assert!(
            check(p(), false, "10.0.0.1:9090", Some("https://dash.example")).is_ok()
        );
        // Same-origin pages, such as the embedded dashboard, always pass.
        assert!(
            check(p(), false, "10.0.0.1:9090", Some("http://10.0.0.1:9090")).is_ok()
        );
        assert!(
            check(p(), false, "10.0.0.1:9090", Some("https://evil.example"))
                .is_err()
        );
        assert!(
            check(p(), false, "10.0.0.1:9090", Some("http://localhost:1")).is_err()
        );
    }

    #[test]
    fn wildcard_allows_any_origin() {
        let cfg = list(&["*"]);
        let p = OriginPolicy::new(Some(&cfg), false);
        assert!(check(p, true, "127.0.0.1:9090", Some("https://x.example")).is_ok());
    }

    #[test]
    fn loopback_listener_rejects_rebound_host() {
        let p = || OriginPolicy::new(None, false);
        assert_eq!(
            check(
                p(),
                true,
                "rebind.evil.example:9090",
                Some("http://rebind.evil.example:9090")
            ),
            Err("forbidden host")
        );
        assert!(check(p(), true, "rebind.evil.example:9090", None).is_err());
        assert!(check(p(), false, "rebind.evil.example:9090", None).is_ok());
        assert!(check(p(), true, "LOCALHOST", None).is_ok());
        assert!(check(p(), true, "127.0.0.2:9090", None).is_ok());
    }

    #[test]
    fn loopback_listener_allows_configured_origin_hosts() {
        let cfg = list(&["http://clash.lan:9090"]);
        let p = OriginPolicy::new(Some(&cfg), false);
        assert!(
            check(p, true, "clash.lan:9090", Some("http://clash.lan:9090")).is_ok()
        );
    }
}
