use axum::{body::Body, extract::Query, http::Request, response::Response};
use futures::future::BoxFuture;
use http::Method;
use serde::Deserialize;
use tower::{Layer, Service};

use crate::app::api::handlers::utils::is_request_websocket;

#[derive(Debug, Clone, Deserialize)]
struct AuthQuery {
    token: String,
}

#[derive(Debug, Clone)]
pub struct AuthMiddlewareLayer {
    pub token: String,
}

impl AuthMiddlewareLayer {
    pub fn new(token: String) -> Self {
        Self { token }
    }
}

impl<S> Layer<S> for AuthMiddlewareLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware::new(inner, self.token.clone())
    }
}

#[derive(Debug, Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    token: String,
}

impl<S> AuthMiddleware<S> {
    pub fn new(inner: S, token: String) -> Self {
        Self { inner, token }
    }

    fn is_websocket(&self, req: &Request<Body>) -> bool {
        is_request_websocket(req.headers())
    }

    fn token_matches(&self, candidate: &str) -> bool {
        constant_time_eq(candidate.as_bytes(), self.token.as_bytes())
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

impl<S> Service<Request<Body>> for AuthMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Send + 'static,
    S::Future: Send + 'static,
{
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;
    type Response = S::Response;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        if self.token.is_empty() {
            return Box::pin(self.inner.call(req));
        }

        // CORS preflight requests never include credentials per the CORS spec.
        // Pass them through so the CorsLayer can add proper CORS headers.
        if req.method() == Method::OPTIONS
            && req.headers().contains_key(http::header::ORIGIN)
        {
            return Box::pin(self.inner.call(req));
        }

        // /ui is a public endpoint — no auth required regardless of transport
        let path = req.uri().path();
        if path == "/ui" || path.starts_with("/ui/") {
            return Box::pin(self.inner.call(req));
        }
        #[cfg(feature = "mcp")]
        if crate::app::api::mcp::is_public_path(path) {
            return Box::pin(self.inner.call(req));
        }

        if self.is_websocket(&req) {
            let q = Query::<AuthQuery>::try_from_uri(req.uri()).ok();
            if let Some(q) = q
                && self.token_matches(&q.token)
            {
                return Box::pin(self.inner.call(req));
            }
        }

        let bearer = req
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|x| x.to_str().ok())
            .and_then(|x| x.strip_prefix("Bearer "));

        if bearer.is_some_and(|t| self.token_matches(t)) {
            return Box::pin(self.inner.call(req));
        }

        let unauthorised = Response::builder()
            .status(http::StatusCode::UNAUTHORIZED)
            .body("unauthorized".to_string().into())
            .unwrap();
        Box::pin(async move { Ok(unauthorised) })
    }
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use tower::{ServiceExt, service_fn};

    use super::*;

    async fn status(token: &str, req: Request<Body>) -> http::StatusCode {
        let svc = AuthMiddlewareLayer::new(token.to_owned()).layer(service_fn(
            |_req: Request<Body>| async {
                Ok::<_, Infallible>(Response::new(Body::empty()))
            },
        ));
        svc.oneshot(req).await.unwrap().status()
    }

    fn get(uri: &str) -> http::request::Builder {
        Request::builder().uri(uri)
    }

    #[tokio::test]
    async fn bearer_token() {
        let ok = get("/proxies")
            .header("authorization", "Bearer s3cret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status("s3cret", ok).await, http::StatusCode::OK);

        for bad in [
            "Bearer s3cre",
            "Bearer s3cretX",
            "Bearer s3creX",
            "s3cret",
            "",
        ] {
            let req = get("/proxies")
                .header("authorization", bad)
                .body(Body::empty())
                .unwrap();
            assert_eq!(
                status("s3cret", req).await,
                http::StatusCode::UNAUTHORIZED,
                "{bad:?}"
            );
        }
        let none = get("/proxies").body(Body::empty()).unwrap();
        assert_eq!(status("s3cret", none).await, http::StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn websocket_query_token_with_any_upgrade_case() {
        for upgrade in ["websocket", "WebSocket", "WEBSOCKET"] {
            let req = get("/traffic?token=s3cret")
                .header("connection", "Upgrade")
                .header("upgrade", upgrade)
                .body(Body::empty())
                .unwrap();
            assert_eq!(status("s3cret", req).await, http::StatusCode::OK);
        }
        let ws_bearer = get("/traffic?token=s3creX")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("authorization", "Bearer s3cret")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status("s3cret", ws_bearer).await, http::StatusCode::OK);
        let wrong = get("/traffic?token=s3creX")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status("s3cret", wrong).await,
            http::StatusCode::UNAUTHORIZED
        );
        let not_ws = get("/traffic?token=s3cret").body(Body::empty()).unwrap();
        assert_eq!(
            status("s3cret", not_ws).await,
            http::StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn empty_token_and_public_paths_pass() {
        let req = get("/proxies").body(Body::empty()).unwrap();
        assert_eq!(status("", req).await, http::StatusCode::OK);
        for path in ["/ui", "/ui/index.html"] {
            let ui = get(path).body(Body::empty()).unwrap();
            assert_eq!(status("s3cret", ui).await, http::StatusCode::OK, "{path}");
        }
        let not_ui = get("/uix").body(Body::empty()).unwrap();
        assert_eq!(
            status("s3cret", not_ui).await,
            http::StatusCode::UNAUTHORIZED
        );
        let preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri("/proxies")
            .header("origin", "http://localhost")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status("s3cret", preflight).await, http::StatusCode::OK);
        let no_origin = Request::builder()
            .method(Method::OPTIONS)
            .uri("/proxies")
            .body(Body::empty())
            .unwrap();
        assert_eq!(
            status("s3cret", no_origin).await,
            http::StatusCode::UNAUTHORIZED
        );
    }
}
