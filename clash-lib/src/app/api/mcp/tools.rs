use std::{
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

use super::oauth::McpAuth;
use crate::{
    RuntimeComponents,
    app::api::handlers::utils::group_url_test,
    config::def::RunMode,
    session::{Network, Session, SocksAddr, Type},
};

const VERSION: &str = env!("CLASH_VERSION_OVERRIDE");
const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";

#[derive(Clone)]
pub struct ClashMcp {
    components: Arc<RwLock<Arc<RuntimeComponents>>>,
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

fn require_write(ctx: &RequestContext<RoleServer>) -> Result<(), ErrorData> {
    let allowed = ctx
        .extensions
        .get::<http::request::Parts>()
        .and_then(|p| p.extensions.get::<McpAuth>())
        .is_some_and(McpAuth::can_write);
    if allowed {
        Ok(())
    } else {
        Err(ErrorData::invalid_request(
            "this tool needs the clash:write scope; reconnect and grant write \
             access",
            None,
        ))
    }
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
    /// URL to probe. Defaults to a 204 endpoint.
    url: Option<String>,
    /// Timeout in milliseconds, default 5000.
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

#[tool_router]
impl ClashMcp {
    pub fn new(components: Arc<RwLock<Arc<RuntimeComponents>>>) -> Self {
        Self { components }
    }

    fn comps(&self) -> Arc<RuntimeComponents> {
        self.components.read().unwrap().clone()
    }

    #[tool(description = "Version, run mode, traffic totals and connection count.")]
    async fn get_status(&self) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let snap = to_json(&c.statistics_manager.snapshot().await)?;
        ok(json!({
            "version": VERSION,
            "mode": c.dispatcher.get_mode().await.to_string(),
            "connections": snap["connections"].as_array().map_or(0, Vec::len),
            "uploadTotal": snap["uploadTotal"],
            "downloadTotal": snap["downloadTotal"],
        }))
    }

    #[tool(
        description = "List proxy groups with their current selection, or the \
                       members of one group."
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

    #[tool(description = "Measure latency through a proxy or group.")]
    async fn test_delay(
        &self,
        Parameters(args): Parameters<DelayArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let om = self.comps().outbound_manager.clone();
        let proxy = om
            .get_outbound(&args.name)
            .await
            .ok_or_else(|| invalid(format!("no proxy named {}", args.name)))?;
        let url = args.url.as_deref().unwrap_or(DEFAULT_TEST_URL);
        let timeout = Duration::from_millis(args.timeout_ms.unwrap_or(5000));
        let res = if proxy.try_as_group_handler().is_some() {
            group_url_test(&om, proxy, url, timeout).await
        } else {
            om.url_test(&vec![proxy], url, timeout, true)
                .await
                .into_iter()
                .next()
                .expect("one result per proxy")
        };
        match res {
            Ok((delay, overall)) => ok(json!({
                "name": args.name,
                "delayMs": delay.as_millis(),
                "overallMs": overall.as_millis(),
            })),
            Err(e) => ok(json!({ "name": args.name, "error": e.to_string() })),
        }
    }

    #[tool(description = "List routing rules in match order.")]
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
                v["index"] = i.into();
                v
            })
            .collect();
        ok(json!({ "total": rules.len(), "rules": page }))
    }

    #[tool(description = "Explain how a destination would be routed: the run \
                          mode, matching rule, target and the proxy chain each \
                          group currently selects. Opens no connection.")]
    async fn explain_route(
        &self,
        Parameters(args): Parameters<ExplainRouteArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let c = self.comps();
        let port = args.port.unwrap_or(443);
        let destination = match args.host.parse::<IpAddr>() {
            Ok(ip) => SocksAddr::from((ip, port)),
            Err(_) => SocksAddr::try_from((args.host.clone(), port))
                .map_err(|e| invalid(e.to_string()))?,
        };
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
                    Some(r) => to_json(&r.as_map())?,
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

    #[tool(description = "List active connections with their rule and proxy chain.")]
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
            .collect();
        ok(json!({ "total": total, "connections": picked }))
    }

    #[tool(description = "Resolve a domain with the ClashRS DNS resolver.")]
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

    #[tool(description = "Select a member of a selector group. Needs clash:write.")]
    async fn select_proxy(
        &self,
        Parameters(args): Parameters<SelectProxyArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require_write(&ctx)?;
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
        description = "Set the run mode: rule, global or direct. Needs clash:write."
    )]
    async fn set_mode(
        &self,
        Parameters(args): Parameters<SetModeArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require_write(&ctx)?;
        let mode: RunMode = serde_json::from_value(Value::String(args.mode.clone()))
            .map_err(|_| invalid(format!("unknown mode {}", args.mode)))?;
        self.comps().dispatcher.set_mode(mode).await;
        ok(json!({ "mode": mode.to_string() }))
    }

    #[tool(description = "Close one connection by id, or all connections. Needs \
                          clash:write.")]
    async fn close_connections(
        &self,
        Parameters(args): Parameters<CloseConnectionsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require_write(&ctx)?;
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

    #[tool(description = "Clear the DNS cache, and optionally the fake-ip pool. \
                          Needs clash:write.")]
    async fn flush_dns_cache(
        &self,
        Parameters(args): Parameters<FlushDnsArgs>,
        ctx: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        require_write(&ctx)?;
        let resolver = self.comps().dns_resolver.clone();
        resolver.clear_cache().await;
        let fakeip = args.fakeip.unwrap_or(false) && resolver.fake_ip_enabled();
        if fakeip {
            resolver.flush_fakeip().await;
        }
        ok(json!({ "dnsCache": "cleared", "fakeIp": fakeip }))
    }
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
