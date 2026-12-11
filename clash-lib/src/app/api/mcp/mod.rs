//! MCP server. AI agents use the loopback listener with OAuth 2.1 + Client
//! ID Metadata Documents; dashboards use `/mcp/rpc` on the controller, which
//! the controller secret already protects.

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
use tracing::info;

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

fn router(
    shared: Arc<McpShared>,
    tools: ClashMcp,
    cancel: CancellationToken,
) -> Router {
    let mcp = mcp_service(
        tools,
        StreamableHttpServerConfig::default().with_cancellation_token(cancel),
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
        .layer(middleware::from_fn(oauth::require_loopback_host))
}

pub async fn serve(
    bind_addr: String,
    shared: Arc<McpShared>,
    tools: ClashMcp,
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
    axum::serve(listener, router(shared, tools, cancel.clone()))
        .with_graceful_shutdown(cancel.cancelled_owned())
        .await
        .map_err(|e| crate::Error::Operation(format!("MCP server error: {e}")))
}

/// Controller routes under `/mcp`: the MCP endpoint for dashboards, plus
/// listing and revoking OAuth clients when the agent listener is enabled.
pub fn controller_routes(
    tools: ClashMcp,
    shared: Option<Arc<McpShared>>,
    cancel: CancellationToken,
) -> Router {
    // The controller may listen on LAN; the secret, not Host, guards it.
    let rpc = mcp_service(
        tools,
        StreamableHttpServerConfig::default()
            .disable_allowed_hosts()
            .with_cancellation_token(cancel),
    );
    let router = Router::new().route_service("/rpc", rpc).layer(
        middleware::from_fn(
            |mut req: axum::extract::Request, next: middleware::Next| async move {
                req.extensions_mut().insert(oauth::McpAuth::controller());
                next.run(req).await
            },
        ),
    );
    match shared {
        Some(shared) => router.merge(
            Router::new()
                .route("/clients", get(list_clients))
                .route("/clients/{id}", axum::routing::delete(revoke_client))
                .with_state(shared),
        ),
        None => router,
    }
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
