//! MCP server at `/mcp` on the controller. Dashboards authenticate with the
//! controller secret; AI agents on this machine use OAuth 2.1 with Client ID
//! Metadata Documents.

mod audit;
mod fetch;
mod logs;
mod oauth;
mod store;
mod suggest;
mod tools;

pub use logs::LogBuffer;
pub use tools::ClashMcp;

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex, RwLock, Weak},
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

use crate::RuntimeComponents;

const STATE_FILE: &str = "mcp.yaml";

pub struct McpShared {
    store: Arc<store::Store>,
    pending: oauth::Pending,
    secret: Option<String>,
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
}

impl McpShared {
    pub fn new(
        cwd: &str,
        secret: Option<String>,
        components: Arc<RwLock<Arc<RuntimeComponents>>>,
    ) -> std::io::Result<Arc<Self>> {
        Ok(Arc::new(Self {
            store: shared_store(&Path::new(cwd).join(STATE_FILE))?,
            pending: Default::default(),
            secret: secret.filter(|s| !s.is_empty()),
            components,
        }))
    }
}

/// One store per state file, so a controller reload never has two copies of
/// the grants racing each other.
fn shared_store(path: &Path) -> std::io::Result<Arc<store::Store>> {
    static STORES: LazyLock<Mutex<HashMap<PathBuf, Weak<store::Store>>>> =
        LazyLock::new(Default::default);
    let mut stores = STORES.lock().unwrap();
    stores.retain(|_, w| w.strong_count() > 0);
    if let Some(store) = stores.get(path).and_then(Weak::upgrade) {
        return Ok(store);
    }
    let store = Arc::new(store::Store::load(path)?);
    stores.insert(path.to_owned(), Arc::downgrade(&store));
    Ok(store)
}

fn mcp_service(
    tools: ClashMcp,
    config: StreamableHttpServerConfig,
) -> StreamableHttpService<ClashMcp, LocalSessionManager> {
    StreamableHttpService::new(
        move || Ok(tools.clone()),
        LocalSessionManager::default().into(),
        config
            .with_legacy_session_mode(false)
            .with_json_response(true),
    )
}

/// State for the `/mcp` gate.
pub struct Gate {
    secret: Option<String>,
    shared: Option<Arc<McpShared>>,
}

/// Paths that skip the controller secret check, as they do their own.
pub fn is_public_path(path: &str) -> bool {
    matches!(
        path,
        "/mcp"
            | "/.well-known/oauth-protected-resource"
            | "/.well-known/oauth-protected-resource/mcp"
            | "/.well-known/oauth-authorization-server"
            | "/.well-known/openid-configuration"
            | "/oauth/authorize"
            | "/oauth/token"
    )
}

/// Controller routes: `/mcp`, the OAuth endpoints when the grant store is
/// available, and `/mcp/clients` for listing and revoking grants.
pub fn routes(
    tools: ClashMcp,
    shared: Option<Arc<McpShared>>,
    secret: Option<String>,
    cancel: CancellationToken,
) -> Router {
    // The gate checks Host where it matters; the secret works from LAN.
    let mcp = mcp_service(
        tools,
        StreamableHttpServerConfig::default()
            .disable_allowed_hosts()
            .with_cancellation_token(cancel),
    );
    let gate = Arc::new(Gate {
        secret: secret.filter(|s| !s.is_empty()),
        shared: shared.clone(),
    });
    let router = Router::new()
        .route_service("/mcp", mcp)
        .layer(middleware::from_fn_with_state(gate, oauth::require_token));
    let Some(shared) = shared else {
        return router;
    };
    let oauth = Router::new()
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
        .layer(middleware::from_fn(oauth::require_loopback_host));
    router.merge(
        oauth
            .route("/mcp/clients", get(list_clients))
            .route("/mcp/clients/{id}", axum::routing::delete(revoke_client))
            .with_state(shared),
    )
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
    match shared.store.revoke(&id) {
        Ok(true) => StatusCode::NO_CONTENT,
        Ok(false) => StatusCode::NOT_FOUND,
        Err(e) => {
            tracing::error!("revoked MCP client {id} in memory only: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}
