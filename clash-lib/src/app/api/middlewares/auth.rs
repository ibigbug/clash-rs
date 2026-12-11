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

        let unauthorised = Response::builder()
            .status(http::StatusCode::UNAUTHORIZED)
            .body("unauthorized".to_string().into())
            .unwrap();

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

        Box::pin(async move { Ok(unauthorised) })
    }
}
