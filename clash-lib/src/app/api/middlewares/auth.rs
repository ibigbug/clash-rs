use std::sync::Arc;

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
    token: Option<Arc<str>>,
}

impl AuthMiddlewareLayer {
    pub fn new(token: String) -> Self {
        Self {
            token: (!token.is_empty()).then(|| token.into()),
        }
    }
}

impl<S> Layer<S> for AuthMiddlewareLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            token: self.token.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    token: Option<Arc<str>>,
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a, b).is_ok()
}

fn is_authorized(token: &str, req: &Request<Body>) -> bool {
    let matches =
        |candidate: &str| constant_time_eq(candidate.as_bytes(), token.as_bytes());

    if is_request_websocket(req.headers())
        && let Ok(q) = Query::<AuthQuery>::try_from_uri(req.uri())
        && matches(&q.token)
    {
        return true;
    }

    req.headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|x| x.to_str().ok())
        .and_then(|x| x.strip_prefix("Bearer "))
        .is_some_and(matches)
}

fn unauthorized() -> Response {
    Response::builder()
        .status(http::StatusCode::UNAUTHORIZED)
        .body("unauthorized".into())
        .expect("static response")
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
        let Some(token) = &self.token else {
            return Box::pin(self.inner.call(req));
        };

        // CORS preflight requests never include credentials per the CORS spec.
        // Pass them through so the CorsLayer can add proper CORS headers.
        if req.method() == Method::OPTIONS
            && req.headers().contains_key(http::header::ORIGIN)
        {
            return Box::pin(self.inner.call(req));
        }

        // /ui is a public endpoint — no auth required regardless of transport
        let path = req.uri().path();
        if path == "/ui" || path.starts_with("/ui/") || is_authorized(token, &req) {
            return Box::pin(self.inner.call(req));
        }
        #[cfg(feature = "mcp")]
        if crate::app::api::mcp::is_public_path(path) {
            return Box::pin(self.inner.call(req));
        }

        Box::pin(async { Ok(unauthorized()) })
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
