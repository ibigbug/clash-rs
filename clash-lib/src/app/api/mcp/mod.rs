//! MCP server for AI agents, authorized with OAuth 2.1 + Client ID Metadata
//! Documents. Served on its own loopback-only listener.

mod oauth;
mod store;
mod tools;

use std::{
    path::Path,
    sync::{Arc, RwLock},
};

use axum::{
    Json, Router,
    extract::{Path as UrlPath, State},
    http::StatusCode,
    middleware,
    response::IntoResponse,
    routing::get,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService,
    session::local::LocalSessionManager,
};
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::{RuntimeComponents, app::api::AppState};

const STATE_FILE: &str = "mcp.yaml";

pub struct McpShared {
    store: store::Store,
    pending: oauth::Pending,
    secret: Option<String>,
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl McpShared {
    pub fn new(
        cwd: &str,
        secret: Option<String>,
        components: Arc<RwLock<Arc<RuntimeComponents>>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            store: store::Store::load(&Path::new(cwd).join(STATE_FILE)),
            pending: Default::default(),
            secret: secret.filter(|s| !s.is_empty()),
            components,
        })
    }
}

fn router(shared: Arc<McpShared>, cancel: CancellationToken) -> Router {
    let components = shared.components.clone();
    let mcp = StreamableHttpService::new(
        move || Ok(tools::ClashMcp::new(components.clone())),
        LocalSessionManager::default().into(),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .with_cancellation_token(cancel),
    );
    let mcp =
        Router::new()
            .fallback_service(mcp)
            .layer(middleware::from_fn_with_state(
                shared.clone(),
                oauth::require_token,
            ));

    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth::protected_resource),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth::authorization_server),
        )
        .route(
            "/.well-known/openid-configuration",
            get(oauth::authorization_server),
        )
        .route(
            "/oauth/authorize",
            get(oauth::authorize_get).post(oauth::authorize_post),
        )
        .route("/oauth/token", axum::routing::post(oauth::token))
        .with_state(shared)
        .nest("/mcp", mcp)
}

pub async fn serve(
    bind_addr: String,
    shared: Arc<McpShared>,
    cancel: CancellationToken,
) -> Result<(), crate::Error> {
    // A reload may still be releasing the previous listener.
    let mut attempt = 0;
    let listener = loop {
        match tokio::net::TcpListener::bind(&bind_addr).await {
            Ok(l) => break l,
            Err(e) if attempt < 10 && e.kind() == std::io::ErrorKind::AddrInUse => {
                attempt += 1;
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
            Err(e) => return Err(e.into()),
        }
    };
    let addr = listener.local_addr()?;
    if !addr.ip().is_loopback() {
        return Err(crate::Error::Operation(format!(
            "MCP listen address {addr} must be a loopback address"
        )));
    }
    info!("MCP server is listening on http://{addr}/mcp");
    axum::serve(listener, router(shared, cancel.clone()))
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .map_err(|e| crate::Error::Operation(format!("MCP server error: {e}")))
}

/// Controller API for dashboards: list and revoke authorized clients.
pub fn admin_routes(shared: Arc<McpShared>) -> Router<Arc<AppState>> {
    Router::new()
        .route("/clients", get(list_clients))
        .route("/clients/{id}", axum::routing::delete(revoke_client))
        .with_state(shared)
}

async fn list_clients(State(shared): State<Arc<McpShared>>) -> impl IntoResponse {
    let clients: Vec<_> = shared
        .store
        .grants()
        .into_iter()
        .map(|(id, g)| {
            serde_json::json!({
                "id": id,
                "clientId": g.client_id,
                "clientName": g.client_name,
                "scope": g.scope,
                "createdAt": g.created_at,
                "lastUsed": g.last_used,
            })
        })
        .collect();
    Json(serde_json::json!({ "clients": clients }))
}

async fn revoke_client(
    State(shared): State<Arc<McpShared>>,
    UrlPath(id): UrlPath<String>,
) -> impl IntoResponse {
    if shared.store.revoke(&id) {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}
