use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, RwLock},
    time::Duration,
};

use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig},
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use super::{
    audit,
    logs::LogBuffer,
    oauth::McpAuth,
    store::{SCOPE_ADMIN, SCOPE_WRITE},
    suggest,
};
use crate::{
    RuntimeComponents,
    app::{api::handlers::flows::build_flow_records, dispatcher::DialFailure},
    config::{
        def::RunMode,
        internal::{facts::ConfigFacts, rule::composite_leaves},
    },
    proxy::OutboundType,
    session::{Network, Session, SocksAddr, Type},
};

const VERSION: &str = env!("CLASH_VERSION_OVERRIDE");
const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

/// Shared by every MCP request; `api` is the controller's REST router, called
/// in-process so tools behave exactly like the REST API.
#[derive(Clone)]
pub struct ClashMcp {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
    api: axum::Router,
    logs: Arc<LogBuffer>,
}

fn ok(v: Value) -> Result<CallToolResult, ErrorData> {
    Ok(CallToolResult::structured(v))
}

fn invalid(msg: impl Into<String>) -> ErrorData {
    ErrorData::invalid_params(msg.into(), None)
}

fn to_json<T: serde::Serialize>(v: &T) -> Result<Value, ErrorData> {
    serde_json::to_value(v)
        .map_err(|e| ErrorData::internal_error(e.to_string(), None))
}

/// Keep local process details out of the `clash:read` connection view.
fn mcp_connection(mut conn: Value) -> Value {
    if let Some(Value::Object(meta)) = conn.get_mut("metadata") {
        meta.remove("process");
        meta.remove("processPath");
    }
    // The matching rule can repeat the executable name or path.
    redact_rule(&mut conn, "rule", "rulePayload");
    conn
}

fn redact_rule(row: &mut Value, kind: &str, payload: &str) {
    if let (Some(ty), Some(value)) = (row[kind].as_str(), row[payload].as_str())
        && is_process_rule(ty, value)
    {
        row[payload] = json!("");
    }
}

fn is_process_rule(kind: &str, payload: &str) -> bool {
    match kind {
        "ProcessName" | "ProcessPath" => true,
        "AND" | "OR" | "NOT" => composite_leaves(payload)
            .any(|(ty, _)| matches!(ty, "PROCESS-NAME" | "PROCESS-PATH")),
        _ => false,
    }
}

/// URL and timeout for a latency probe. A custom URL makes the core fetch
/// an address the caller picks, so it needs write access.
fn probe_target<'a>(
    ctx: &RequestContext<RoleServer>,
    url: Option<&'a str>,
    timeout_ms: Option<u64>,
) -> Result<(&'a str, Duration), ErrorData> {
    let url = match url {
        None => DEFAULT_TEST_URL,
        Some(u) => {
            require(ctx, SCOPE_WRITE)?;
            let parsed = url::Url::parse(u)
                .map_err(|e| invalid(format!("invalid url: {e}")))?;
            let host_ok = parsed.host_str().is_some_and(|h| h.len() <= 253);
            if !matches!(parsed.scheme(), "http" | "https") || !host_ok {
                return Err(invalid("url must be http(s) with a valid host"));
            }
            u
        }
    };
    let timeout = timeout_ms.unwrap_or(5000).clamp(100, 30_000);
    Ok((url, Duration::from_millis(timeout)))
}

fn require(ctx: &RequestContext<RoleServer>, scope: &str) -> Result<(), ErrorData> {
    let allowed = ctx
        .extensions
        .get::<http::request::Parts>()
        .and_then(|p| p.extensions.get::<McpAuth>())
        .is_some_and(|a| a.has(scope));
    if allowed {
        Ok(())
    } else {
        Err(ErrorData::invalid_request(
            format!("this tool needs the {scope} scope; reconnect and grant it"),
            None,
        ))
    }
}

/// Opens and drops one connection through `handler`. Unlike a health check
/// it leaves the proxy's liveness and delay history alone.
async fn probe_connect(
    handler: &crate::proxy::AnyOutboundHandler,
    host: &str,
    port: u16,
    resolver: crate::app::dns::ThreadSafeDNSResolver,
) -> Value {
    let destination = match host.parse::<IpAddr>() {
        Ok(ip) => SocksAddr::from((ip, port)),
        Err(_) => match SocksAddr::try_from((host.to_owned(), port)) {
            Ok(a) => a,
            Err(e) => return json!({ "ok": false, "error": e.to_string() }),
        },
    };
    let sess = Session {
        typ: Type::Http,
        destination,
        iface: crate::app::net::DEFAULT_OUTBOUND_INTERFACE
            .read()
            .await
            .clone(),
        ..Default::default()
    };
    let start = std::time::Instant::now();
    match tokio::time::timeout(
        Duration::from_secs(5),
        handler.connect_stream(&sess, resolver),
    )
    .await
    {
        Ok(Ok(_)) => json!({ "ok": true, "connectMs": start.elapsed().as_millis() }),
        Ok(Err(e)) => json!({ "ok": false, "error": e.to_string() }),
        Err(_) => json!({ "ok": false, "error": "timed out" }),
    }
}

/// Percent-encodes one path segment.
fn seg(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC)
        .to_string()
}

#[derive(Deserialize, JsonSchema)]
pub struct ListProxiesArgs {
    /// Return the members of this group, with their latency history.
    /// Omit to list all groups and their current selection.
    group: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct DelayArgs {
    /// Proxy or group name.
    name: String,
    /// URL to probe. Defaults to a 204 endpoint; another URL needs
    /// clash:write.
    url: Option<String>,
    /// Timeout in milliseconds, default 5000, at most 30000.
    timeout_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ListRulesArgs {
    /// Index of the first rule, default 0.
    offset: Option<usize>,
    /// Number of rules, default 100.
    limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ExplainRouteArgs {
    /// Destination domain or IP address.
    host: String,
    /// Destination port, default 443.
    port: Option<u16>,
    /// "tcp" (default) or "udp".
    network: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ListConnectionsArgs {
    /// Only connections whose host or destination IP contains this text.
    filter: Option<String>,
    /// Maximum number of connections, default 50.
    limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
pub struct DnsQueryArgs {
    /// Domain name to resolve.
    name: String,
    /// Resolve IPv6 instead of IPv4.
    ipv6: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct SelectProxyArgs {
    /// Selector group name.
    group: String,
    /// Member of the group to select.
    proxy: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct SetModeArgs {
    /// "rule", "global" or "direct".
    mode: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct CloseConnectionsArgs {
    /// Connection id to close. Omit to close all connections.
    id: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FlushDnsArgs {
    /// Also flush the fake-ip pool.
    fakeip: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct UpdateConfigArgs {
    /// "rule", "global" or "direct".
    mode: Option<String>,
    /// "trace", "debug", "info", "warning", "error" or "silent".
    log_level: Option<String>,
    allow_lan: Option<bool>,
    ipv6: Option<bool>,
    unified_delay: Option<bool>,
    port: Option<u16>,
    socks_port: Option<u16>,
    mixed_port: Option<u16>,
    redir_port: Option<u16>,
    tproxy_port: Option<u16>,
    bind_address: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct ReloadConfigArgs {
    /// Config file to load, relative to the working directory. Omit to reload
    /// the current file.
    path: Option<String>,
    /// Full YAML config to load instead of a file.
    payload: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct NameArgs {
    /// Provider name.
    name: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct RuleProviderMatchArgs {
    /// Rule provider name.
    name: String,
    /// Domain or IP, optionally with :port.
    target: String,
}

#[derive(Deserialize, JsonSchema)]
pub struct GroupMembersArgs {
    /// Group name.
    group: String,
    /// URL to probe. Defaults to a 204 endpoint; another URL needs
    /// clash:write.
    url: Option<String>,
    /// Timeout in milliseconds, default 5000, at most 30000.
    timeout_ms: Option<u64>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FlowsArgs {
    /// Number of destinations, default 20.
    top: Option<usize>,
    /// Include recently closed connections, default true.
    include_closed: Option<bool>,
}

#[derive(Deserialize, JsonSchema)]
pub struct LogsArgs {
    /// Minimum level: "debug", "info", "warning" or "error". Default all.
    level: Option<String>,
    /// Only lines containing this text.
    contains: Option<String>,
    /// Most recent lines to return, default 100.
    limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
pub struct FailuresArgs {
    /// Only failures whose host contains this text.
    filter: Option<String>,
    /// Most recent failures to return, default 50.
    limit: Option<usize>,
}

#[derive(Deserialize, JsonSchema)]
pub struct SuggestRulesArgs {
    /// Proxy or group that failing DIRECT traffic should go through. Defaults
    /// to the first selector group that is not GLOBAL.
    target: Option<String>,
    /// Minimum failures for a destination to be reported, default 2.
    min_failures: Option<usize>,
    /// Probe each destination through DIRECT and the target to confirm the
    /// suggestion. Slower, default false.
    verify: Option<bool>,
    /// Maximum suggestions, default 20.
    limit: Option<usize>,
}

#[tool_router]
impl ClashMcp {
    pub fn new(
        components: Arc<RwLock<Arc<RuntimeComponents>>>,
        api: axum::Router,
        logs: Arc<LogBuffer>,
    ) -> Self {
        Self {
            components,
            api,
            logs,
        }
    }

    /// Calls the controller REST API in-process. Non-2xx becomes a tool error.
    async fn call_api(
        &self,
        method: http::Method,
        uri: &str,
        body: Option<Value>,
    ) -> Result<CallToolResult, ErrorData> {
        use tower::ServiceExt;
        let mut req = http::Request::builder().method(method).uri(uri);
        let body = match body {
            Some(v) => {
                req = req.header(http::header::CONTENT_TYPE, "application/json");
                axum::body::Body::from(v.to_string())
            }
            None => axum::body::Body::empty(),
        };
        let req = req
            .body(body)
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let res = match self.api.clone().oneshot(req).await {
            Ok(res) => res,
            Err(never) => match never {},
        };
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 8 << 20)
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let body = serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| {
            Value::String(String::from_utf8_lossy(&bytes).into_owned())
        });
        if status.is_success() {
            ok(if bytes.is_empty() {
                json!({ "status": status.as_u16() })
            } else {
                body
            })
        } else {
            Ok(CallToolResult::structured_error(
                json!({ "status": status.as_u16(), "error": body }),
            ))
        }
    }

    fn comps(&self) -> Arc<RuntimeComponents> {
        self.components.read().unwrap().clone()
    }

    #[tool(
        description = "Version, run mode, traffic totals and connection count.",
        annotations(read_only_hint = true)
    )]
    async fn get_status(&self) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let snap = to_json(&c.statistics_manager.snapshot().await)?;
        let (up, down) = c.statistics_manager.now();
        ok(json!({
            "version": VERSION,
            "uploadRate": up,
            "downloadRate": down,
            "memoryInuse": c.statistics_manager.memory_usage(),
            "mode": c.dispatcher.get_mode().await.to_string(),
            "connections": snap["connections"].as_array().map_or(0, Vec::len),
            "uploadTotal": snap["uploadTotal"],
            "downloadTotal": snap["downloadTotal"],
        }))
    }

    #[tool(
        description = "List proxy groups with their current selection, or the \
                       members of one group.",
        annotations(read_only_hint = true)
    )]
    async fn list_proxies(
        &self,
        Parameters(args): Parameters<ListProxiesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let om = self.comps().outbound_manager.clone();
        if let Some(group) = args.group {
            let proxy = om
                .get_outbound(&group)
                .await
                .ok_or_else(|| invalid(format!("no proxy named {group}")))?;
            let mut info = to_json(&om.get_proxy(&proxy).await)?;
            let all = to_json(&om.get_proxies().await)?;
            if let Some(members) = info["all"].as_array() {
                let detail: Vec<Value> = members
                    .iter()
                    .filter_map(Value::as_str)
                    .map(|m| {
                        let p = &all[m];
                        json!({
                            "name": m,
                            "type": p["type"],
                            "alive": p["alive"],
                            "lastDelay": p["history"]
                                .as_array()
                                .and_then(|h| h.last())
                                .map(|h| h["delay"].clone()),
                        })
                    })
                    .collect();
                info["members"] = Value::Array(detail);
            }
            return ok(info);
        }
        let all = to_json(&om.get_proxies().await)?;
        let groups: Vec<Value> = all
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, p)| p.get("all").is_some())
            .map(|(name, p)| {
                json!({
                    "name": name,
                    "type": p["type"],
                    "now": p["now"],
                    "members": p["all"].as_array().map_or(0, Vec::len),
                })
            })
            .collect();
        ok(json!({ "groups": groups }))
    }

    #[tool(
        description = "Measure latency through a proxy or group.",
        annotations(read_only_hint = true)
    )]
    async fn test_delay(
        &self,
        Parameters(args): Parameters<DelayArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let (url, timeout) =
            probe_target(&ctx, args.url.as_deref(), args.timeout_ms)?;
        let om = self.comps().outbound_manager.clone();
        let proxy = om
            .get_outbound(&args.name)
            .await
            .ok_or_else(|| invalid(format!("no proxy named {}", args.name)))?;
        // A plain test: unlike the REST group delay it never forces a
        // url-test group to switch.
        let res = om
            .url_test(&vec![proxy], url, timeout, true)
            .await
            .into_iter()
            .next()
            .expect("one result per proxy");
        match res {
            Ok((delay, overall)) => ok(json!({
                "name": args.name,
                "delayMs": delay.as_millis(),
                "overallMs": overall.as_millis(),
            })),
            Err(e) => ok(json!({ "name": args.name, "error": e.to_string() })),
        }
    }

    #[tool(
        description = "List routing rules in match order.",
        annotations(read_only_hint = true)
    )]
    async fn list_rules(
        &self,
        Parameters(args): Parameters<ListRulesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let rules = c.router.get_all_rules();
        let offset = args.offset.unwrap_or(0);
        let limit = args.limit.unwrap_or(100);
        let page: Vec<Value> = rules
            .iter()
            .enumerate()
            .skip(offset)
            .take(limit)
            .map(|(i, r)| {
                let mut v = to_json(&r.as_map()).unwrap_or_default();
                redact_rule(&mut v, "type", "payload");
                v["index"] = i.into();
                v
            })
            .collect();
        ok(json!({ "total": rules.len(), "rules": page }))
    }

    #[tool(
        description = "Explain how a destination would be routed: the run mode, \
                       matching rule, target and the proxy chain each group \
                       currently selects. Opens no connection.",
        annotations(read_only_hint = true)
    )]
    async fn explain_route(
        &self,
        Parameters(args): Parameters<ExplainRouteArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let port = args.port.unwrap_or(443);
        let mut destination = match args.host.parse::<IpAddr>() {
            Ok(ip) => SocksAddr::from((ip, port)),
            Err(_) => SocksAddr::try_from((args.host.clone(), port))
                .map_err(|e| invalid(e.to_string()))?,
        };
        if let Some(real) =
            crate::app::dispatcher::reverse_lookup(&c.dns_resolver, &destination)
                .await
        {
            destination = real;
        }
        let network = match args.network.as_deref() {
            None | Some("tcp") => Network::Tcp,
            Some("udp") => Network::Udp,
            Some(n) => return Err(invalid(format!("unknown network {n}"))),
        };
        let mut sess = Session {
            network,
            typ: Type::Http,
            destination,
            ..Default::default()
        };
        let mode = c.dispatcher.get_mode().await;
        let (target, rule) = match mode {
            RunMode::Global => ("GLOBAL".to_owned(), Value::Null),
            RunMode::Direct => ("DIRECT".to_owned(), Value::Null),
            RunMode::Rule => {
                let (t, r) = c.router.match_route(&mut sess).await;
                let rule = match r {
                    Some(r) => {
                        let mut rule = to_json(&r.as_map())?;
                        redact_rule(&mut rule, "type", "payload");
                        rule
                    }
                    None => Value::Null,
                };
                (t.to_owned(), rule)
            }
        };

        let om = c.outbound_manager.clone();
        let mut chain = vec![target.clone()];
        let mut cur = target.clone();
        while chain.len() < 16 {
            let Some(p) = om.get_outbound(&cur).await else {
                break;
            };
            if p.try_as_group_handler().is_none() {
                break;
            }
            let info = to_json(&om.get_proxy(&p).await)?;
            match info["now"].as_str() {
                Some(next) if !next.is_empty() => {
                    cur = next.to_owned();
                    chain.push(cur.clone());
                }
                _ => break,
            }
        }
        ok(json!({
            "mode": mode.to_string(),
            "rule": rule,
            "target": target,
            "chain": chain,
            "resolvedIp": sess.resolved_ip.map(|ip| ip.to_string()),
            "country": sess.country,
            "asn": sess.asn,
        }))
    }

    #[tool(
        description = "List active connections with their rule and proxy chain. \
                       Local process names and paths are omitted.",
        annotations(read_only_hint = true)
    )]
    async fn list_connections(
        &self,
        Parameters(args): Parameters<ListConnectionsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let snap = to_json(&self.comps().statistics_manager.snapshot().await)?;
        let filter = args.filter.unwrap_or_default();
        let conns = snap["connections"].as_array().cloned().unwrap_or_default();
        let total = conns.len();
        let picked: Vec<Value> = conns
            .into_iter()
            .filter(|c| {
                filter.is_empty()
                    || [&c["metadata"]["host"], &c["metadata"]["destinationIP"]]
                        .iter()
                        .any(|v| v.as_str().is_some_and(|s| s.contains(&filter)))
            })
            .take(args.limit.unwrap_or(50))
            .map(mcp_connection)
            .collect();
        ok(json!({ "total": total, "connections": picked }))
    }

    #[tool(
        description = "Resolve a domain with the ClashRS DNS resolver.",
        annotations(read_only_hint = true)
    )]
    async fn dns_query(
        &self,
        Parameters(args): Parameters<DnsQueryArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let resolver = self.comps().dns_resolver.clone();
        let res = if args.ipv6.unwrap_or(false) {
            resolver
                .resolve_v6(&args.name, false)
                .await
                .map(|ip| ip.map(|ip| ip.to_string()))
        } else {
            resolver
                .resolve_v4(&args.name, false)
                .await
                .map(|ip| ip.map(|ip| ip.to_string()))
        };
        match res {
            Ok(ip) => ok(json!({
                "name": args.name,
                "ip": ip,
                "fakeIp": resolver.fake_ip_enabled(),
            })),
            Err(e) => ok(json!({ "name": args.name, "error": e.to_string() })),
        }
    }

    #[tool(
        description = "Select a member of a selector group. Needs clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn select_proxy(
        &self,
        Parameters(args): Parameters<SelectProxyArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let c = self.comps();
        let ctrl = c
            .outbound_manager
            .get_selector_control(&args.group)
            .ok_or_else(|| {
                invalid(format!("{} is not a selector group", args.group))
            })?;
        ctrl.select(&args.proxy)
            .await
            .map_err(|e| invalid(e.to_string()))?;
        c.cache_store.set_selected(&args.group, &args.proxy).await;
        ok(json!({ "group": args.group, "now": args.proxy }))
    }

    #[tool(
        description = "Set the run mode: rule, global or direct. Needs clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn set_mode(
        &self,
        Parameters(args): Parameters<SetModeArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let mode: RunMode = serde_json::from_value(Value::String(args.mode.clone()))
            .map_err(|_| invalid(format!("unknown mode {}", args.mode)))?;
        self.comps().dispatcher.set_mode(mode).await;
        ok(json!({ "mode": mode.to_string() }))
    }

    #[tool(
        description = "Close one connection by id, or all connections. Needs \
                       clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn close_connections(
        &self,
        Parameters(args): Parameters<CloseConnectionsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let mgr = self.comps().statistics_manager.clone();
        match args.id {
            Some(id) => {
                let id = id.parse().map_err(|_| invalid("id must be a UUID"))?;
                mgr.close(id).await;
                ok(json!({ "closed": id.to_string() }))
            }
            None => {
                mgr.close_all().await;
                ok(json!({ "closed": "all" }))
            }
        }
    }

    #[tool(
        description = "Clear the DNS cache, and optionally the fake-ip pool. Needs \
                       clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn flush_dns_cache(
        &self,
        Parameters(args): Parameters<FlushDnsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let resolver = self.comps().dns_resolver.clone();
        resolver.clear_cache().await;
        let fakeip = args.fakeip.unwrap_or(false) && resolver.fake_ip_enabled();
        if fakeip {
            resolver.flush_fakeip().await;
        }
        ok(json!({ "dnsCache": "cleared", "fakeIp": fakeip }))
    }

    #[tool(
        description = "Current general settings: ports, mode, log level, \
                       allow-lan, ipv6 and more.",
        annotations(read_only_hint = true)
    )]
    async fn get_config(&self) -> Result<CallToolResult, ErrorData> {
        self.call_api(http::Method::GET, "/configs", None).await
    }

    #[tool(
        description = "Change general settings at runtime (not written to the \
                       config file). Needs clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn update_config(
        &self,
        Parameters(a): Parameters<UpdateConfigArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let mut body = serde_json::Map::new();
        let mut put = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                body.insert(k.to_owned(), v);
            }
        };
        put("mode", a.mode.map(Value::from));
        put("log-level", a.log_level.map(Value::from));
        put("allow-lan", a.allow_lan.map(Value::from));
        put("ipv6", a.ipv6.map(Value::from));
        put("unified-delay", a.unified_delay.map(Value::from));
        put("port", a.port.map(Value::from));
        put("socks-port", a.socks_port.map(Value::from));
        put("mixed-port", a.mixed_port.map(Value::from));
        put("redir-port", a.redir_port.map(Value::from));
        put("tproxy-port", a.tproxy_port.map(Value::from));
        put("bind-address", a.bind_address.map(Value::from));
        if body.is_empty() {
            return Err(invalid("nothing to change"));
        }
        self.call_api(http::Method::PATCH, "/configs", Some(Value::Object(body)))
            .await
    }

    #[tool(
        description = "Reload the config from a file or YAML text. Drops runtime \
                       changes. Needs clash:admin.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn reload_config(
        &self,
        Parameters(a): Parameters<ReloadConfigArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_ADMIN)?;
        self.call_api(
            http::Method::PUT,
            "/configs?force=true",
            Some(
                json!({ "path": a.path.unwrap_or_default(), "payload": a.payload }),
            ),
        )
        .await
    }

    #[tool(
        description = "Restart the ClashRS process. Needs clash:admin.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn restart(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_ADMIN)?;
        self.call_api(http::Method::POST, "/restart", None).await
    }

    #[tool(
        description = "Download fresh GeoIP/GeoSite/ASN databases. Needs \
                       clash:admin.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn update_geo_databases(
        &self,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_ADMIN)?;
        self.call_api(http::Method::POST, "/configs/geo", None)
            .await
    }

    #[tool(
        description = "List proxy providers (subscriptions) with their update time \
                       and proxy count.",
        annotations(read_only_hint = true)
    )]
    async fn list_proxy_providers(&self) -> Result<CallToolResult, ErrorData> {
        let res = self
            .call_api(http::Method::GET, "/providers/proxies", None)
            .await?;
        let Some(all) = res
            .structured_content
            .as_ref()
            .filter(|_| res.is_error != Some(true))
        else {
            return Ok(res);
        };
        let providers: Vec<Value> = all["providers"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(name, p)| {
                json!({
                    "name": name,
                    "type": p["type"],
                    "vehicleType": p["vehicleType"],
                    "updatedAt": p["updatedAt"],
                    "proxies": p["proxies"].as_array().map_or(0, Vec::len),
                    "subscriptionInfo": p["subscriptionInfo"],
                })
            })
            .collect();
        ok(json!({ "providers": providers }))
    }

    #[tool(
        description = "Fetch a proxy provider (subscription) again. Needs \
                       clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn update_proxy_provider(
        &self,
        Parameters(a): Parameters<NameArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let uri = format!("/providers/proxies/{}", seg(&a.name));
        self.call_api(http::Method::PUT, &uri, None).await
    }

    #[tool(
        description = "Health-check every proxy of a proxy provider.",
        annotations(read_only_hint = true)
    )]
    async fn healthcheck_proxy_provider(
        &self,
        Parameters(a): Parameters<NameArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let uri = format!("/providers/proxies/{}/healthcheck", seg(&a.name));
        self.call_api(http::Method::GET, &uri, None).await
    }

    #[tool(
        description = "List rule providers with their behavior, rule count and \
                       update time.",
        annotations(read_only_hint = true)
    )]
    async fn list_rule_providers(&self) -> Result<CallToolResult, ErrorData> {
        self.call_api(http::Method::GET, "/providers/rules", None)
            .await
    }

    #[tool(
        description = "Fetch a rule provider again. Needs clash:write.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn update_rule_provider(
        &self,
        Parameters(a): Parameters<NameArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require(&ctx, SCOPE_WRITE)?;
        let uri = format!("/providers/rules/{}", seg(&a.name));
        self.call_api(http::Method::PUT, &uri, None).await
    }

    #[tool(
        description = "Check whether a domain or IP is in a rule provider.",
        annotations(read_only_hint = true)
    )]
    async fn match_rule_provider(
        &self,
        Parameters(a): Parameters<RuleProviderMatchArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        // The endpoint wants host:port; add 443 when no port is given.
        let target = if let Ok(ip) = a.target.parse::<std::net::IpAddr>() {
            std::net::SocketAddr::new(ip, 443).to_string()
        } else if a.target.parse::<std::net::SocketAddr>().is_ok()
            || a.target
                .rsplit_once(':')
                .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        {
            a.target
        } else {
            format!("{}:443", a.target)
        };
        let uri = format!(
            "/providers/rules/{}/match?target={}",
            seg(&a.name),
            seg(&target)
        );
        self.call_api(http::Method::GET, &uri, None).await
    }

    #[tool(
        description = "Measure latency of every member of a group, to pick a good \
                       node.",
        annotations(read_only_hint = true)
    )]
    async fn test_group_members(
        &self,
        Parameters(a): Parameters<GroupMembersArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        let (url, timeout) = probe_target(&ctx, a.url.as_deref(), a.timeout_ms)?;
        let om = self.comps().outbound_manager.clone();
        let group = om
            .get_outbound(&a.group)
            .await
            .ok_or_else(|| invalid(format!("no proxy named {}", a.group)))?;
        let members = group
            .try_as_group_handler()
            .ok_or_else(|| invalid(format!("{} is not a group", a.group)))?
            .get_proxies()
            .await;
        let results = om.url_test(&members, url, timeout, true).await;
        let mut rows: Vec<Value> = members
            .iter()
            .zip(results)
            .map(|(p, r)| match r {
                Ok((delay, _)) => {
                    json!({ "name": p.name(), "delayMs": delay.as_millis() })
                }
                Err(e) => json!({ "name": p.name(), "error": e.to_string() }),
            })
            .collect();
        rows.sort_by_key(|r| r["delayMs"].as_u64().unwrap_or(u64::MAX));
        ok(json!({ "group": a.group, "members": rows }))
    }

    #[tool(
        description = "Top destinations by traffic, aggregated from active and \
                       recently closed connections.",
        annotations(read_only_hint = true)
    )]
    async fn get_flows(
        &self,
        Parameters(a): Parameters<FlowsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let mut flows = build_flow_records(
            &self.comps().statistics_manager,
            a.top.unwrap_or(20).clamp(1, 500),
            a.include_closed.unwrap_or(true),
        )
        .await;
        for flow in &mut flows {
            if is_process_rule(&flow.rule, &flow.rule_payload) {
                flow.rule_payload.clear();
            }
        }
        ok(to_json(&flows)?)
    }

    #[tool(
        description = "Recent log lines kept in memory (up to 1000).",
        annotations(read_only_hint = true)
    )]
    async fn get_recent_logs(
        &self,
        Parameters(a): Parameters<LogsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        const ORDER: &[&str] = &["trace", "debug", "info", "warning", "error"];
        let rank = |l: &str| {
            let l = if l.eq_ignore_ascii_case("warn") {
                "warning"
            } else {
                l
            };
            ORDER
                .iter()
                .position(|o| o.eq_ignore_ascii_case(l))
                .unwrap_or(0)
        };
        let min = a.level.as_deref().map(rank).unwrap_or(0);
        let contains = a.contains.unwrap_or_default();
        let mut lines: Vec<_> = self
            .logs
            .snapshot()
            .into_iter()
            .filter(|l| rank(&l.level) >= min && l.message.contains(&contains))
            .collect();
        let limit = a.limit.unwrap_or(100);
        let skip = lines.len().saturating_sub(limit);
        let lines: Vec<_> = lines.drain(skip..).collect();
        ok(json!({ "lines": to_json(&lines)? }))
    }

    #[tool(
        description = "Recent failed outbound connects: destination, the outbound \
                       and rule used, and the error.",
        annotations(read_only_hint = true)
    )]
    async fn list_connection_failures(
        &self,
        Parameters(a): Parameters<FailuresArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let filter = a.filter.unwrap_or_default();
        let mut failures: Vec<DialFailure> = self
            .comps()
            .statistics_manager
            .dial_failures()
            .into_iter()
            .filter(|f| f.host.contains(&filter))
            .collect();
        let total = failures.len();
        let skip = total.saturating_sub(a.limit.unwrap_or(50));
        let mut recent: Vec<_> = failures.drain(skip..).rev().collect();
        for failure in &mut recent {
            if is_process_rule(&failure.rule, &failure.rule_payload) {
                failure.rule_payload.clear();
            }
        }
        ok(json!({ "total": total, "failures": to_json(&recent)? }))
    }

    #[tool(
        description = "Suggest routing rules from recent failures: destinations \
                       that fail or get no response through their current \
                       outbound. Returns rule lines to add above the rule that \
                       matched them. With verify, opens one test connection \
                       through DIRECT and the target. Changes nothing.",
        annotations(read_only_hint = true)
    )]
    async fn suggest_rules(
        &self,
        Parameters(a): Parameters<SuggestRulesArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let failures = c.statistics_manager.dial_failures();
        let closed = c.statistics_manager.closed_flows_snapshot().await;
        let clusters =
            suggest::cluster(&failures, &closed, a.min_failures.unwrap_or(2));

        let om = c.outbound_manager.clone();
        let target = match a.target {
            Some(t) => {
                om.get_outbound(&t)
                    .await
                    .ok_or_else(|| invalid(format!("no proxy named {t}")))?;
                Some(t)
            }
            None => {
                let all = to_json(&om.get_proxies().await)?;
                all.as_object().and_then(|m| {
                    let mut names: Vec<_> = m
                        .iter()
                        .filter(|(n, p)| *n != "GLOBAL" && p["type"] == "Selector")
                        .map(|(n, _)| n.clone())
                        .collect();
                    names.sort();
                    names.into_iter().next()
                })
            }
        };

        let rules = c.router.get_all_rules();
        let rule_index = |typ: &str, payload: &str| {
            rules.iter().position(|r| {
                let m = r.matcher();
                m.type_name() == typ && m.payload() == payload
            })
        };
        let verify = a.verify.unwrap_or(false);
        let direct = om.get_outbound("DIRECT").await;
        let target_handler = match &target {
            Some(t) => om.get_outbound(t).await,
            None => None,
        };

        let mut out = vec![];
        for cl in clusters.into_iter().take(a.limit.unwrap_or(20)) {
            let via_direct = cl.outbound == "DIRECT";
            let suggested = if via_direct {
                target.clone()
            } else {
                Some("DIRECT".to_owned())
            };
            let mut probe = Value::Null;
            if verify && let (Some(d), Some(t)) = (&direct, &target_handler) {
                let host =
                    cl.hosts.first().cloned().unwrap_or_else(|| cl.key.clone());
                let resolver = c.dns_resolver.clone();
                probe = json!({
                    "target": format!("{host}:{}", cl.port),
                    "direct": probe_connect(d, &host, cl.port, resolver.clone()).await,
                    "viaTarget": probe_connect(t, &host, cl.port, resolver).await,
                });
            }
            let reason = match (
                via_direct,
                cl.signals.contains(&suggest::Signal::DialFailed),
            ) {
                (true, true) => "connects fail through DIRECT",
                (true, false) => "no response through DIRECT",
                (false, true) => {
                    "connects fail through the proxy; DIRECT may work, or the node \
                     is down"
                }
                (false, false) => "no response through the proxy",
            };
            out.push(json!({
                "destination": cl.key,
                "hosts": cl.hosts,
                "failures": cl.count,
                "signals": to_json(&cl.signals)?,
                "currentOutbound": cl.outbound,
                "matchedRule": if is_process_rule(&cl.rule, &cl.rule_payload) {
                    format!("{},", cl.rule)
                } else {
                    format!("{},{}", cl.rule, cl.rule_payload)
                },
                "insertBeforeIndex": rule_index(&cl.rule, &cl.rule_payload),
                "suggestedRule": suggested.as_deref().map(|t| suggest::rule_line(&cl, t)),
                "reason": reason,
                "sampleErrors": cl.sample_errors,
                "probe": probe,
            }));
        }
        ok(json!({
            "target": target,
            "suggestions": out,
            "note": "Rules are not applied. Add them to the config above the \
                     matched rule, then reload.",
        }))
    }

    #[tool(
        description = "Check the loaded configuration for problems: proxies open \
                       to the LAN without a password, weak controller secrets, \
                       rules that never match or are hidden by earlier ones, empty \
                       or unused proxy groups, and DNS/TUN settings that conflict. \
                       Returns findings with severity and a fix. Changes nothing.",
        annotations(read_only_hint = true)
    )]
    async fn audit_config(&self) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let mode = c.dispatcher.get_mode().await;
        let findings = audit::audit(&live_facts(&c).await, &rule_views(&c), mode);
        ok(json!({
            "summary": summarize(&findings),
            "findings": to_json(&findings)?,
        }))
    }

    #[tool(
        description = "Look for DNS and routing leaks: rules that resolve proxied \
                       domains with local DNS, plain-text nameservers, DNS or IPv6 \
                       traffic that bypasses TUN. With probe, also compares the \
                       public IP seen through DIRECT and through the proxy (via \
                       api.ipify.org) and asks which resolver reaches \
                       authoritative DNS (whoami.akamai.net). Nameserver routes \
                       are where a new connection would go now; open DNS \
                       connections keep the route they were opened with. Changes \
                       nothing.",
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn check_leaks(
        &self,
        Parameters(args): Parameters<CheckLeaksArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let mode = c.dispatcher.get_mode().await;
        let facts = live_facts(&c).await;
        let routes = dns_egress(&c, &facts).await;
        let mut findings = audit::static_leaks(
            &facts,
            &rule_views(&c),
            mode,
            host_has_global_v6(),
            &routes,
        );
        let mut probe = Value::Null;
        if args.probe.unwrap_or(false) {
            let (p, extra) = leak_probe(&c, args.via, mode).await;
            probe = p;
            findings.extend(extra);
        }
        findings.sort_by_key(|f| f.severity);
        ok(json!({
            "summary": summarize(&findings),
            "findings": to_json(&findings)?,
            "probe": probe,
            "note": "DNS routes are predicted for new connections from the current \
                     group selections. A TCP or DoT connection opened earlier keeps \
                     its route until it reconnects, for example after a network \
                     change or a restart.",
        }))
    }
}

#[derive(Deserialize, JsonSchema)]
pub struct CheckLeaksArgs {
    /// Also run live checks: public IP via DIRECT and via the proxy, and the
    /// resolver that reaches authoritative DNS. Default false.
    probe: Option<bool>,
    /// Proxy or group to compare against DIRECT. Defaults to the target of
    /// the final MATCH rule (GLOBAL in global mode).
    via: Option<String>,
}

fn rule_views(c: &RuntimeComponents) -> Vec<audit::RuleView> {
    c.router
        .get_all_rules()
        .iter()
        .map(|r| r.matcher())
        .map(|r| audit::RuleView {
            kind: r.type_name().to_owned(),
            payload: r.payload(),
            target: r.target().to_owned(),
            resolves_ip: r.should_resolve_ip(),
            src: r.matches_source(),
        })
        .collect()
}

/// The loaded config, with listeners and ipv6 as they are now: `PATCH
/// /configs` changes them, and inbound providers add listeners.
async fn live_facts(c: &RuntimeComponents) -> ConfigFacts {
    let mut f = (*c.config_facts).clone();
    f.listeners = c
        .inbound_manager
        .listener_opts()
        .await
        .iter()
        .map(Into::into)
        .collect();
    f.ipv6 = c.dns_resolver.ipv6();
    f
}

/// Where an outbound sends traffic now, following group selections.
/// Results by outbound name, so shared relay chains are walked once.
type EgressMemo = Arc<std::sync::Mutex<HashMap<String, audit::Egress>>>;

async fn egress_of(
    c: &RuntimeComponents,
    name: &str,
    memo: &EgressMemo,
) -> Option<audit::Egress> {
    let h = c.outbound_manager.get_outbound(name).await?;
    Some(egress_of_handler(h, 16, memo.clone()).await)
}

fn egress_of_handler(
    h: crate::proxy::AnyOutboundHandler,
    depth: u8,
    memo: EgressMemo,
) -> futures::future::BoxFuture<'static, audit::Egress> {
    Box::pin(async move {
        let name = h.name().to_owned();
        if let Some(e) = memo.lock().unwrap().get(&name) {
            return *e;
        }
        let e = egress_uncached(h, depth, memo.clone()).await;
        memo.lock().unwrap().insert(name, e);
        e
    })
}

async fn egress_uncached(
    h: crate::proxy::AnyOutboundHandler,
    depth: u8,
    memo: EgressMemo,
) -> audit::Egress {
    {
        if depth == 0 {
            return audit::Egress::Unknown;
        }
        match h.proto() {
            OutboundType::Direct => return audit::Egress::Direct,
            OutboundType::Reject => return audit::Egress::Blocked,
            _ => {}
        }
        let Some(g) = h.try_as_group_handler() else {
            return audit::Egress::Proxied;
        };
        if matches!(h.proto(), OutboundType::Relay) {
            // Proxied if any hop is a proxy; DIRECT only if every hop is.
            let hops = g.get_proxies().await;
            if hops.is_empty() {
                return audit::Egress::Unknown;
            }
            let mut all = vec![];
            for hop in hops {
                all.push(egress_of_handler(hop, depth - 1, memo.clone()).await);
            }
            return if all.contains(&audit::Egress::Blocked) {
                audit::Egress::Blocked
            } else if all.contains(&audit::Egress::Proxied) {
                audit::Egress::Proxied
            } else if all.iter().all(|e| *e == audit::Egress::Direct) {
                audit::Egress::Direct
            } else {
                audit::Egress::Unknown
            };
        }
        if matches!(h.proto(), OutboundType::UrlTest) {
            // Its active-proxy lookup commits a selection, and it can switch
            // at any time, so judge it by its members.
            let mut all = vec![];
            for m in g.get_proxies().await {
                all.push(egress_of_handler(m, depth - 1, memo.clone()).await);
            }
            return match all.first() {
                Some(e) if all.iter().all(|x| x == e) => *e,
                _ => audit::Egress::Unknown,
            };
        }
        match g.get_active_proxy().await {
            Some(next) => egress_of_handler(next, depth - 1, memo.clone()).await,
            None => audit::Egress::Unknown,
        }
    }
}

/// Where each plain nameserver's queries go, keyed by [`audit::endpoint`].
async fn dns_egress(
    c: &RuntimeComponents,
    f: &ConfigFacts,
) -> HashMap<String, audit::Egress> {
    let mut out = HashMap::new();
    let memo = EgressMemo::default();
    for n in f.dns.upstreams().filter(|n| n.plaintext()) {
        // DHCP resolvers always go direct, whatever `#proxy` says.
        let e = if n.net == "dhcp" {
            audit::Egress::Direct
        } else if let Some(p) = &n.proxy {
            // A missing outbound falls back to DIRECT at runtime.
            egress_of(c, p, &memo)
                .await
                .unwrap_or(audit::Egress::Direct)
        } else if !f.dns.respect_rules {
            audit::Egress::Direct
        } else if let Some(ip) = n.ip() {
            // Built as the DNS runtime builds it when dialing upstreams.
            let mut sess = Session {
                source: if ip.is_ipv4() {
                    (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
                } else {
                    (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
                },
                network: if n.net == "tcp" {
                    Network::Tcp
                } else {
                    Network::Udp
                },
                typ: Type::Ignore,
                destination: SocksAddr::from((ip, n.port)),
                ..Default::default()
            };
            let (target, _) = c.router.match_route(&mut sess).await;
            // As the DNS runtime does: an unknown target falls back to DIRECT.
            egress_of(c, target, &memo)
                .await
                .unwrap_or(audit::Egress::Direct)
        } else {
            // Routed by the address the hostname resolves to.
            audit::Egress::Unknown
        };
        out.insert(audit::endpoint(n), e);
    }
    out
}

fn summarize(findings: &[audit::Finding]) -> Value {
    let mut counts = serde_json::Map::new();
    for f in findings {
        let key = serde_json::to_value(f.severity)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        let n = counts.get(&key).and_then(Value::as_u64).unwrap_or(0);
        counts.insert(key, (n + 1).into());
    }
    Value::Object(counts)
}

fn host_has_global_v6() -> bool {
    use network_interface::{Addr, NetworkInterface, NetworkInterfaceConfig};
    NetworkInterface::show()
        .unwrap_or_default()
        .iter()
        .any(|i| {
            i.addr.iter().any(|a| {
            matches!(a, Addr::V6(v6) if super::fetch::is_public(IpAddr::V6(v6.ip)))
        })
        })
}

const IP_ECHO: &str = "api.ipify.org";
const RESOLVER_ECHO: &str = "whoami.akamai.net";

async fn public_ip_via(
    handler: &crate::proxy::AnyOutboundHandler,
    resolver: crate::app::dns::ThreadSafeDNSResolver,
) -> Result<IpAddr, String> {
    let dest =
        SocksAddr::try_from((IP_ECHO.to_owned(), 443)).map_err(|e| e.to_string())?;
    let name = rustls::pki_types::ServerName::try_from(IP_ECHO)
        .map_err(|e| e.to_string())?;
    let body = tokio::time::timeout(
        Duration::from_secs(10),
        super::fetch::https_get_via(handler, dest, name, IP_ECHO, "/", resolver, 64),
    )
    .await
    .map_err(|_| "timed out".to_owned())??;
    String::from_utf8_lossy(&body)
        .trim()
        .parse()
        .map_err(|_| "unexpected answer".to_owned())
}

/// Asks upstream (not the cache) which resolver reaches authoritative DNS.
async fn resolver_echo(
    resolver: &crate::app::dns::ThreadSafeDNSResolver,
) -> Result<IpAddr, String> {
    use hickory_proto::{
        op::{Message, Query},
        rr::{Name, RData, RecordType},
    };
    let name =
        Name::from_ascii(format!("{RESOLVER_ECHO}.")).map_err(|e| e.to_string())?;
    let mut m = Message::query();
    m.add_query(Query::query(name, RecordType::A));
    m.metadata.recursion_desired = true;
    // The system resolver has no message API; its lookup is the OS's own.
    if !matches!(resolver.kind(), crate::app::dns::ResolverKind::Clash) {
        return resolver
            .resolve_v4(RESOLVER_ECHO, false)
            .await
            .map_err(|e| e.to_string())?
            .map(IpAddr::V4)
            .ok_or_else(|| "no answer".to_owned());
    }
    let reply = resolver
        .exchange_uncached(&m)
        .await
        .map_err(|e| e.to_string())?;
    reply
        .answers
        .iter()
        .find_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(**a)),
            _ => None,
        })
        .ok_or_else(|| "no answer".to_owned())
}

async fn leak_probe(
    c: &RuntimeComponents,
    via: Option<String>,
    mode: RunMode,
) -> (Value, Vec<audit::Finding>) {
    let om = c.outbound_manager.clone();
    let via = match via {
        Some(v) => v,
        None => match mode {
            RunMode::Global => "GLOBAL".to_owned(),
            RunMode::Direct => "DIRECT".to_owned(),
            _ => c
                .router
                .get_all_rules()
                .iter()
                .map(|r| r.matcher())
                .find(|r| r.type_name() == "Match")
                .map(|r| r.target().to_owned())
                .unwrap_or_else(|| "DIRECT".to_owned()),
        },
    };
    let resolver = c.dns_resolver.clone();
    let direct = match om.get_outbound("DIRECT").await {
        Some(d) => public_ip_via(&d, resolver.clone()).await,
        None => Err("no DIRECT outbound".into()),
    };
    let proxied = if via == "DIRECT" {
        Err("the comparison target is DIRECT; pass `via`".to_owned())
    } else {
        match om.get_outbound(&via).await {
            Some(h) => public_ip_via(&h, resolver.clone()).await,
            None => Err(format!("no proxy or group named {via}")),
        }
    };
    let dns_egress =
        tokio::time::timeout(Duration::from_secs(10), resolver_echo(&resolver))
            .await
            .map_err(|_| "timed out".to_owned())
            .and_then(|r| r);

    let mut findings = vec![];
    if let (Ok(d), Ok(p)) = (&direct, &proxied)
        && d == p
    {
        findings.push(audit::Finding::probe(
            "exit-ip-unchanged",
            audit::Severity::High,
            format!("Traffic through {via} leaves from your own IP"),
            format!("{IP_ECHO} saw {d} both through DIRECT and through {via}."),
            format!("Check that {via} selects a working proxy, not DIRECT."),
        ));
    }
    if let Ok(ip) = &dns_egress {
        let own = direct.as_ref().is_ok_and(|d| d == ip);
        findings.push(audit::Finding::probe(
            "dns-egress",
            if own {
                audit::Severity::Medium
            } else {
                audit::Severity::Info
            },
            format!("Authoritative DNS sees lookups from {ip}"),
            if own {
                "Lookups reach authoritative servers from your own public IP, so \
                 they are not hidden by the proxy."
                    .to_owned()
            } else {
                format!(
                    "{ip} is the resolver that queries on your behalf. If it is \
                     your ISP's, the ISP sees every name you look up."
                )
            },
            "Use DoH/DoT nameservers, or route DNS through the proxy.".to_owned(),
        ));
    }
    let show = |r: &Result<IpAddr, String>| match r {
        Ok(ip) => json!({ "ip": ip }),
        Err(e) => json!({ "error": e }),
    };
    (
        json!({
            "via": via,
            "direct": show(&direct),
            "proxied": show(&proxied),
            "dnsEgress": show(&dns_egress),
        }),
        findings,
    )
}

#[tool_handler]
impl ServerHandler for ClashMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("clash-rs", VERSION))
            .with_instructions(
                "Inspect and control the ClashRS proxy. Read state before changing \
                 it. Use explain_route to see why a destination goes through a \
                 given proxy.",
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_rule_views_hide_process_conditions_only() {
        let mut rule =
            json!({"type": "ProcessPath", "payload": "/home/alice/bin/client"});
        redact_rule(&mut rule, "type", "payload");
        assert_eq!(rule, json!({"type": "ProcessPath", "payload": ""}));
        let mut domain = json!({"type": "Domain", "payload": "example.org"});
        redact_rule(&mut domain, "type", "payload");
        assert_eq!(domain["payload"], "example.org");
    }

    #[test]
    fn composite_redaction_uses_leaf_types_only() {
        assert!(!is_process_rule("NOT", "((DOMAIN,PROCESS-PATH.example))"));
        assert!(!is_process_rule(
            "NOT",
            "((DOMAIN-REGEX,(PROCESS-NAME,test)))"
        ));
        assert!(is_process_rule(
            "AND",
            "((NETWORK,TCP),(NOT,(( PROCESS-PATH ,/bin/app))))"
        ));
    }

    #[test]
    fn mcp_connections_omit_process_details_and_matching_payloads() {
        let path = "/home/alice/bin/client";
        let sess = Session {
            process: Some(Arc::new(crate::session::ProcessInfo {
                pid: 42,
                name: "client".into(),
                path: path.into(),
            })),
            ..Default::default()
        };
        let snapshot = json!({
            "metadata": sess.as_map(),
            "rule": "Domain",
            "rulePayload": "example.org",
        });
        assert_eq!(snapshot["metadata"]["processPath"], path);
        let public = mcp_connection(snapshot.clone());
        assert!(public["metadata"].get("process").is_none());
        assert!(public["metadata"].get("processPath").is_none());
        assert!(public["metadata"].get("host").is_some());
        assert_eq!(public["rulePayload"], "example.org");

        for (rule, payload) in [
            ("ProcessPath", path),
            ("ProcessName", "client"),
            ("NOT", "((PROCESS-PATH,/home/alice/bin/client))"),
        ] {
            let mut conn = snapshot.clone();
            conn["rule"] = json!(rule);
            conn["rulePayload"] = json!(payload);
            let public = mcp_connection(conn);
            assert_eq!(public["rule"], rule);
            assert_eq!(public["rulePayload"], "");
        }
    }
}
