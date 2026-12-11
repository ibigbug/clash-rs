use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use axum::{Router, ServiceExt, middleware};
use tower::{Layer, util::MapRequestLayer};
use tracing::{error, info};

use super::middlewares::{
    auth::AuthMiddlewareLayer,
    origin::{OriginPolicy, RequestGuard, guard_request},
    websocket_uri_rewrite::rewrite_websocket_uri,
};

static LOOPBACK_CONTROLLER_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

/// Whether `addr` reaches a controller listening on loopback; such a
/// controller must not be reachable by proxying to this host's loopback.
pub(crate) fn is_loopback_controller(addr: &SocketAddr) -> bool {
    let ip = addr.ip().to_canonical();
    (ip.is_loopback() || ip.is_unspecified())
        && LOOPBACK_CONTROLLER_PORTS
            .lock()
            .unwrap()
            .contains(&addr.port())
}

pub(crate) struct LoopbackControllerPort(u16);

impl LoopbackControllerPort {
    pub(crate) fn register(port: u16) -> Self {
        LOOPBACK_CONTROLLER_PORTS.lock().unwrap().push(port);
        Self(port)
    }
}

impl Drop for LoopbackControllerPort {
    fn drop(&mut self) {
        let mut ports = LOOPBACK_CONTROLLER_PORTS.lock().unwrap();
        if let Some(i) = ports.iter().position(|p| *p == self.0) {
            ports.swap_remove(i);
        }
    }
}

pub async fn serve_tcp(
    bind_addr: String,
    router: Router,
    auth_secret: String,
    cors_allow_origins: Option<Vec<String>>,
    origin_policy: Arc<OriginPolicy>,
) -> Result<(), crate::Error> {
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let is_loopback = local_addr.ip().to_canonical().is_loopback();
    info!("API server is listening on TCP address {}", local_addr);
    // TCP related security checks
    if !is_loopback && auth_secret.is_empty() {
        error!(
            "API server is listening on a non-loopback address without a secret. \
             This is insecure!"
        );
        error!("Please set a secret in the configuration to secure the API server.");
        return Err(crate::Error::Operation(
            "API server is listening on a non-loopback address without a secret. \
             This is insecure!"
                .to_string(),
        ));
    }
    if !is_loopback && cors_allow_origins.is_none() {
        error!(
            "API server is listening on a non-loopback address without CORS \
             origins configured. This is insecure!"
        );
        error!(
            "Please set CORS origins in the configuration to secure the API server."
        );
        return Err(crate::Error::Operation(
            "API server is listening on a non-loopback address without CORS \
             origins configured. This is insecure!"
                .to_string(),
        ));
    }
    let _port =
        is_loopback.then(|| LoopbackControllerPort::register(local_addr.port()));
    let guard = RequestGuard::new(origin_policy, is_loopback);
    let app = router
        .route_layer(AuthMiddlewareLayer::new(auth_secret))
        .layer(middleware::from_fn_with_state(guard, guard_request));
    let app = MapRequestLayer::new(rewrite_websocket_uri).layer(app);
    axum::serve(listener, app.into_make_service())
        .await
        .map_err(|x| {
            error!("TCP API server error: {}", x);
            crate::Error::Operation(format!("API server error: {x}"))
        })
}
