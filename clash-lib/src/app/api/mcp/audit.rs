//! Static checks of the loaded configuration: `audit_config` (security,
//! rules, groups, DNS, TUN) and the static half of `check_leaks`.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use ipnet::IpNet;
use serde::Serialize;

use crate::config::{
    def::RunMode,
    internal::facts::{ConfigFacts, DnsHijackFacts, NameServerFacts},
};

/// Where a nameserver's queries actually go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Egress {
    Direct,
    Proxied,
    Blocked,
    /// Depends on something the audit cannot see, e.g. a load-balance pick.
    Unknown,
}

/// Key for a nameserver in the egress map.
pub fn endpoint(n: &NameServerFacts) -> String {
    let base = format!("{}://{}:{}", n.net, n.host, n.port);
    match &n.proxy {
        Some(p) => format!("{base}#{p}"),
        None => base,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    High,
    Medium,
    Low,
    Info,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub id: &'static str,
    pub severity: Severity,
    pub area: &'static str,
    pub title: String,
    pub detail: String,
    pub fix: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<usize>,
}

impl Finding {
    fn new(
        id: &'static str,
        severity: Severity,
        area: &'static str,
        title: impl Into<String>,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            id,
            severity,
            area,
            title: title.into(),
            detail: detail.into(),
            fix: fix.into(),
            rules: vec![],
        }
    }

    pub fn probe(
        id: &'static str,
        severity: Severity,
        title: String,
        detail: String,
        fix: String,
    ) -> Self {
        Self::new(id, severity, "probe", title, detail, fix)
    }

    fn at(mut self, rules: Vec<usize>) -> Self {
        self.rules = rules;
        self
    }
}

/// One routing rule, as the router holds it.
#[derive(Debug, Clone)]
pub struct RuleView {
    pub kind: String,
    pub payload: String,
    pub target: String,
    pub resolves_ip: bool,
    /// IP-CIDR on the source address.
    pub src: bool,
}

const MAX_LISTED: usize = 10;

fn listed(v: &[usize]) -> String {
    let mut s = v
        .iter()
        .take(MAX_LISTED)
        .map(|i| format!("#{i}"))
        .collect::<Vec<_>>()
        .join(", ");
    if v.len() > MAX_LISTED {
        s.push_str(&format!(" and {} more", v.len() - MAX_LISTED));
    }
    s
}

fn is_loopback_host(addr: &str) -> bool {
    let host = addr
        .rsplit_once(':')
        .map_or(addr, |(h, _)| h)
        .trim_matches(['[', ']']);
    host.is_empty()
        || host == "localhost"
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn sort(mut v: Vec<Finding>) -> Vec<Finding> {
    v.sort_by_key(|f| f.severity);
    v
}

pub fn audit(
    facts: &ConfigFacts,
    rules: &[RuleView],
    mode: RunMode,
) -> Vec<Finding> {
    let mut out = vec![];
    security(facts, &mut out);
    mode_check(mode, &mut out);
    rule_checks(rules, &mut out);
    group_checks(facts, rules, &mut out);
    dns_tun_checks(facts, &mut out);
    sort(out)
}

fn mode_check(mode: RunMode, out: &mut Vec<Finding>) {
    match mode {
        RunMode::Direct => out.push(Finding::new(
            "direct-mode",
            Severity::High,
            "mode",
            "Direct mode: nothing goes through a proxy",
            "The core runs in direct mode, so rules and proxies are ignored.",
            "Switch to rule or global mode.",
        )),
        RunMode::Global => out.push(Finding::new(
            "global-mode",
            Severity::Info,
            "mode",
            "Global mode: rules are not used",
            "All traffic goes to GLOBAL; the rule findings apply once you switch \
             back to rule mode.",
            "Switch to rule mode to use the rules.",
        )),
        RunMode::Rule => {}
    }
}

fn security(f: &ConfigFacts, out: &mut Vec<Finding>) {
    let open: Vec<_> = f
        .listeners
        .iter()
        .filter(|l| l.uses_proxy_auth && l.allow_lan && !l.listen.is_loopback())
        .map(|l| format!("{} ({}:{})", l.name, l.listen, l.port))
        .collect();
    if !open.is_empty() && !f.proxy_auth {
        out.push(Finding::new(
            "lan-open-proxy",
            Severity::High,
            "security",
            "Proxy reachable from the network without a password",
            format!(
                "allow-lan is on and no `authentication` is set, so anyone who can \
                 reach these listeners can use the proxy: {}.",
                open.join(", ")
            ),
            "Set `authentication: [\"user:pass\"]`, bind to 127.0.0.1, or turn off \
             allow-lan.",
        ));
    }
    if let Some(ctl) = &f.controller.external_controller
        && !is_loopback_host(ctl)
        && f.controller.secret_len < 16
    {
        out.push(Finding::new(
            "weak-secret",
            Severity::Medium,
            "security",
            "Short controller secret on a network-facing controller",
            format!(
                "The controller listens on {ctl} and its secret has {} characters; \
                 the secret grants full control of the core.",
                f.controller.secret_len
            ),
            "Use a random secret of at least 16 characters.",
        ));
    }
    if f.controller.cors_wildcard && f.controller.secret_len == 0 {
        out.push(Finding::new(
            "cors-wildcard",
            Severity::High,
            "security",
            "Any website can control the core",
            "CORS allows `*` and there is no secret, so any page you open can call \
             the controller.",
            "Set a `secret`, or list the dashboard origins in \
             `external-controller-cors`.",
        ));
    } else if f.controller.secret_len > 0
        && (f.controller.cors_wildcard || !f.controller.cors_configured)
    {
        out.push(Finding::new(
            "cors-wildcard",
            Severity::Low,
            "security",
            "Any website may call the controller",
            "With a secret and no origin list (or `*`), any page that obtains the \
             secret can drive the controller from a browser.",
            "List the dashboard origins you use in `external-controller-cors`.",
        ));
    }
}

/// Earliest suffix rule covering `domain`: the name itself or a parent.
fn covering_suffix(
    suffixes: &HashMap<String, usize>,
    domain: &str,
) -> Option<usize> {
    std::iter::once(domain)
        .chain(domain.match_indices('.').map(|(i, _)| &domain[i + 1..]))
        .filter_map(|s| suffixes.get(s).copied())
        .min()
}

fn rule_checks(rules: &[RuleView], out: &mut Vec<Finding>) {
    let first_match = rules.iter().position(|r| r.kind == "Match");
    match first_match {
        None => out.push(Finding::new(
            "no-final-rule",
            Severity::Medium,
            "rules",
            "No final MATCH rule",
            "Traffic that matches no rule goes DIRECT, which is easy to miss.",
            "End the rules with an explicit `MATCH,<target>`.",
        )),
        Some(i) if i + 1 < rules.len() => out.push(
            Finding::new(
                "unreachable-rules",
                Severity::Medium,
                "rules",
                format!("{} rules after MATCH never apply", rules.len() - i - 1),
                format!(
                    "MATCH at #{i} catches everything, so later rules are dead."
                ),
                "Move these rules above MATCH or remove them.",
            )
            .at(((i + 1)..rules.len()).collect()),
        ),
        _ => {}
    }

    let end = first_match.unwrap_or(rules.len());
    let mut seen: HashMap<(&str, String, bool), usize> = HashMap::new();
    let mut dup = vec![];
    let mut shadow_conflict = vec![];
    let mut shadow_redundant = vec![];
    let mut suffixes: HashMap<String, usize> = HashMap::new();
    // (source rule, network) -> earliest rule index.
    let mut nets: HashMap<(bool, IpNet), usize> = HashMap::new();
    for (i, r) in rules[..end].iter().enumerate() {
        let domain_rule = matches!(r.kind.as_str(), "Domain" | "DomainSuffix");
        // Whether a no-resolve destination IP rule matches depends on whether
        // a rule in between resolved the name, so leave those out.
        let ip_rule = matches!(r.kind.as_str(), "IPCIDR" | "GeoIP" | "RuleSet")
            || ["AND", "OR", "NOT"]
                .iter()
                .any(|k| r.kind.eq_ignore_ascii_case(k));
        if ip_rule && !r.src && !r.resolves_ip {
            continue;
        }
        // PROCESS-NAME and PROCESS-PATH share a kind but match differently.
        if r.kind == "Process" {
            continue;
        }
        let payload = if domain_rule {
            r.payload.to_ascii_lowercase()
        } else {
            r.payload.clone()
        };
        let key = (r.kind.as_str(), payload.clone(), r.src);
        if seen.contains_key(&key) {
            dup.push(i);
            continue;
        }
        seen.insert(key, i);
        let earlier = match r.kind.as_str() {
            "Domain" | "DomainSuffix" => covering_suffix(&suffixes, &payload),
            "IPCIDR" => payload.parse::<IpNet>().ok().and_then(|net| {
                (0..=net.prefix_len())
                    .filter_map(|len| IpNet::new(net.addr(), len).ok())
                    .filter_map(|n| nets.get(&(r.src, n.trunc())).copied())
                    .min()
            }),
            _ => None,
        };
        if let Some(j) = earlier {
            if rules[j].target == r.target {
                shadow_redundant.push(i);
            } else {
                shadow_conflict.push(i);
            }
        }
        if r.kind == "DomainSuffix" {
            suffixes.entry(payload).or_insert(i);
        } else if r.kind == "IPCIDR"
            && let Ok(net) = payload.parse::<IpNet>()
        {
            nets.entry((r.src, net.trunc())).or_insert(i);
        }
    }
    if !shadow_conflict.is_empty() {
        out.push(
            Finding::new(
                "shadowed-rule",
                Severity::Medium,
                "rules",
                "Rules hidden by an earlier, broader rule with another target",
                format!(
                    "An earlier DOMAIN-SUFFIX or IP-CIDR already matches \
                     everything these rules match, so their target is never used: \
                     {}.",
                    listed(&shadow_conflict)
                ),
                "Move each rule above the broader one if its target is intended.",
            )
            .at(shadow_conflict),
        );
    }
    if !shadow_redundant.is_empty() {
        out.push(
            Finding::new(
                "redundant-rule",
                Severity::Low,
                "rules",
                "Rules already covered by an earlier rule with the same target",
                format!(
                    "These rules change nothing: {}.",
                    listed(&shadow_redundant)
                ),
                "Remove them to keep the rule list short.",
            )
            .at(shadow_redundant),
        );
    }
    if !dup.is_empty() {
        out.push(
            Finding::new(
                "duplicate-rule",
                Severity::Low,
                "rules",
                "Duplicate rules",
                format!(
                    "These repeat an earlier rule and never match: {}.",
                    listed(&dup)
                ),
                "Remove the duplicates.",
            )
            .at(dup),
        );
    }
}

fn group_checks(f: &ConfigFacts, rules: &[RuleView], out: &mut Vec<Finding>) {
    let mut used: HashSet<&str> = rules.iter().map(|r| r.target.as_str()).collect();
    for g in &f.groups {
        used.extend(g.members.iter().map(String::as_str));
    }
    used.extend(f.listeners.iter().filter_map(|l| l.proxy.as_deref()));
    used.extend(f.dns.all().filter_map(|n| n.proxy.as_deref()));
    used.extend(f.connect_via.iter().map(String::as_str));
    let empty: Vec<_> = f
        .groups
        .iter()
        .filter(|g| g.members.is_empty() && g.providers.is_empty())
        .map(|g| g.name.clone())
        .collect();
    if !empty.is_empty() {
        out.push(Finding::new(
            "empty-group",
            Severity::High,
            "groups",
            "Proxy groups with no members",
            format!(
                "These groups have no proxies and no providers: {}.",
                empty.join(", ")
            ),
            "Add proxies or a provider (`use:`), or remove the group.",
        ));
    }
    let unused: Vec<_> = f
        .groups
        .iter()
        .filter(|g| g.name != "GLOBAL" && !used.contains(g.name.as_str()))
        .map(|g| g.name.clone())
        .collect();
    if !unused.is_empty() {
        out.push(Finding::new(
            "unused-group",
            Severity::Low,
            "groups",
            "Proxy groups no rule or group uses",
            format!(
                "Only reachable through GLOBAL mode: {}. A `dialer-proxy` on a \
                 provider's proxy is not checked.",
                unused.join(", ")
            ),
            "Reference them from a rule, or remove them.",
        ));
    }
    let tested = ["url-test", "fallback", "load-balance", "smart"];
    let fast: Vec<_> = f
        .groups
        .iter()
        .filter(|g| tested.contains(&g.kind.as_str()))
        .filter(|g| g.interval.is_some_and(|i| i > 0 && i < 60))
        .map(|g| format!("{} ({}s)", g.name, g.interval.unwrap_or_default()))
        .collect();
    if !fast.is_empty() {
        out.push(Finding::new(
            "probe-interval",
            Severity::Low,
            "groups",
            "Health checks run very often",
            format!(
                "Checking every few seconds adds traffic and can get nodes \
                 rate-limited: {}.",
                fast.join(", ")
            ),
            "Use an interval of 300 seconds or more unless you need fast failover.",
        ));
    }
    let single: Vec<_> = f
        .groups
        .iter()
        .filter(|g| tested.contains(&g.kind.as_str()))
        .filter(|g| g.members.len() == 1 && g.providers.is_empty())
        .map(|g| g.name.clone())
        .collect();
    if !single.is_empty() {
        out.push(Finding::new(
            "single-member-group",
            Severity::Info,
            "groups",
            "Automatic groups with one member",
            format!(
                "There is nothing to choose between in: {}.",
                single.join(", ")
            ),
            "Add more members, or use the proxy directly.",
        ));
    }
}

fn tun_unavailable() -> Finding {
    Finding::new(
        "tun-unavailable",
        Severity::High,
        "tun",
        "TUN is enabled but this build has no TUN support",
        "`tun.enable` is set, but ClashRS was built without the `tun` feature, so \
         no TUN device runs and only proxy-aware applications are covered.",
        "Use a build with the `tun` feature.",
    )
}

/// Findings for DNS queries that enter TUN but are not answered by ClashRS.
fn dns_hijack_scope(f: &ConfigFacts, id_off: &'static str, out: &mut Vec<Finding>) {
    match &f.tun.dns_hijack {
        DnsHijackFacts::Off => out.push(Finding::new(
            id_off,
            Severity::High,
            "tun",
            "TUN does not answer DNS",
            "DNS queries that enter TUN are routed by the rules like other traffic \
             instead of being answered by ClashRS, so domain rules match less, and \
             a DIRECT route sends them to the system resolver in plain text.",
            "Set `tun.dns-hijack` (for example `[any:53]`).",
        )),
        DnsHijackFacts::Some(list) => out.push(Finding::new(
            "tun-dns-hijack-partial",
            Severity::Medium,
            "tun",
            "TUN answers DNS only for some resolvers",
            format!(
                "Only queries to {} are answered by ClashRS. Queries to other \
                 resolvers are routed by the rules like other traffic.",
                list.join(", ")
            ),
            "Use `tun.dns-hijack: [any:53]` to answer every port-53 query.",
        )),
        DnsHijackFacts::Udp53 => out.push(Finding::new(
            "tun-dns-hijack-udp-only",
            Severity::Low,
            "tun",
            "TUN answers DNS over UDP only",
            "DNS over TCP port 53 is routed by the rules like other traffic.",
            "Use `tun.dns-hijack: [any:53]` to answer TCP queries too.",
        )),
        DnsHijackFacts::All => {}
    }
}

fn dns_tun_checks(f: &ConfigFacts, out: &mut Vec<Finding>) {
    if f.tun.requested && !f.tun.enable {
        out.push(tun_unavailable());
    }
    if f.tun.enable {
        if !f.dns.enable {
            out.push(Finding::new(
                "tun-without-dns",
                Severity::High,
                "tun",
                "TUN is on but the DNS server is off",
                "Domain rules cannot see names for TUN traffic, and fake-ip cannot \
                 work.",
                "Enable `dns` with `enhanced-mode: fake-ip`.",
            ));
        }
        dns_hijack_scope(f, "tun-no-dns-hijack", out);
        if f.tun.auto_route && !f.tun.route_all && f.tun.routes == 0 {
            out.push(Finding::new(
                "tun-no-routes",
                Severity::High,
                "tun",
                "TUN routes no traffic",
                "`route-all` is off and no `routes` are listed.",
                "Set `tun.route-all: true` or list the routes to capture.",
            ));
        }
        // Strict route exists only on Windows.
        if cfg!(windows) && !f.tun.strict_route {
            out.push(Finding::new(
                "tun-no-strict-route",
                Severity::Low,
                "tun",
                "Strict route is off",
                "Traffic can still leave through other interfaces, for example \
                 while the TUN device restarts.",
                "Set `tun.strict-route: true`. It only takes effect with \
                 `tun.auto-route: true`; if you manage routes yourself, add the \
                 blocking policy outside ClashRS.",
            ));
        }
    }
    if f.dns.enable && f.ipv6 != f.dns.ipv6 {
        out.push(Finding::new(
            "ipv6-mismatch",
            Severity::Low,
            "dns",
            "IPv6 is set differently for DNS and the core",
            format!(
                "`ipv6` is {} but `dns.ipv6` is {}, so AAAA answers and IPv6 \
                 connections disagree.",
                f.ipv6, f.dns.ipv6
            ),
            "Set both to the same value.",
        ));
    }
}

/// Static leak checks. `host_global_v6` says whether this machine has a
/// global IPv6 address.
/// `dns_egress` maps a nameserver [`endpoint`] to where its queries go; a
/// missing entry means DIRECT unless it names a proxy.
pub fn static_leaks(
    f: &ConfigFacts,
    rules: &[RuleView],
    mode: RunMode,
    host_global_v6: bool,
    dns_egress: &HashMap<String, Egress>,
) -> Vec<Finding> {
    let mut out = vec![];
    if mode == RunMode::Direct {
        out.push(Finding::new(
            "direct-mode",
            Severity::High,
            "route",
            "Direct mode: nothing goes through a proxy",
            "The core runs in direct mode, so every connection leaves from your \
             own IP.",
            "Switch to rule or global mode.",
        ));
    }
    // Rules are only consulted in rule mode, and none after MATCH.
    let rules = if mode == RunMode::Rule { rules } else { &[] };
    let reachable = rules
        .iter()
        .position(|r| r.kind == "Match")
        .map_or(rules.len(), |i| i + 1);
    let rules = &rules[..reachable];
    let proxied = |r: &RuleView| r.target != "DIRECT" && r.target != "REJECT";
    // A lookup matters only if a proxied rule can still match after it.
    let last_proxied = rules.iter().rposition(proxied);
    let resolving: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(i, r)| r.resolves_ip && last_proxied.is_some_and(|p| p >= *i))
        .map(|(i, _)| i)
        .collect();
    if !resolving.is_empty() {
        out.push(
            Finding::new(
                "dns-resolve-before-proxy",
                Severity::Medium,
                "dns",
                "IP rules look up domains before they are proxied",
                format!(
                    "GEOIP and IP-CIDR rules without `no-resolve` make ClashRS \
                     look up a domain with its configured nameservers before \
                     routing it, so names that a later rule proxies are still sent \
                     to those nameservers: {}.",
                    listed(&resolving)
                ),
                "Add `no-resolve` to these rules, or put the domain rules for \
                 proxied sites above them.",
            )
            .at(resolving),
        );
    }

    if f.dns.enable {
        let egress = |n: &NameServerFacts| {
            dns_egress
                .get(&endpoint(n))
                .copied()
                .unwrap_or(if n.via_proxy() {
                    Egress::Proxied
                } else {
                    Egress::Direct
                })
        };
        // A loopback server is a local stub (e.g. dnscrypt-proxy), not a leak.
        let plain: Vec<_> = f
            .dns
            .upstreams()
            .filter(|n| n.plaintext())
            .filter(|n| !n.ip().is_some_and(|ip| ip.is_loopback()))
            .collect();
        let with = |e: Egress| -> Vec<&NameServerFacts> {
            plain.iter().copied().filter(|n| egress(n) == e).collect()
        };
        let list = |v: &[&NameServerFacts]| {
            v.iter().map(|n| endpoint(n)).collect::<Vec<_>>().join(", ")
        };
        let direct = with(Egress::Direct);
        if !direct.is_empty() {
            let private = direct.iter().any(|n| {
                n.net == "dhcp"
                    || n.ip().is_some_and(|ip| !super::fetch::is_public(ip))
            });
            out.push(Finding::new(
                "plaintext-dns",
                if private { Severity::High } else { Severity::Medium },
                "dns",
                "DNS queries leave unencrypted and outside the proxy",
                format!(
                    "These nameservers get every looked-up name in plain text, \
                     directly from this network{}: {}.",
                    if private {
                        ", including a local or ISP resolver"
                    } else {
                        ""
                    },
                    list(&direct)
                ),
                "Use DoH or DoT nameservers (for example \
                 `https://1.1.1.1/dns-query`), or send them through a proxy \
                 (`#<proxy>` on the server, or `dns.respect-rules` with a rule \
                 that proxies it).",
            ));
        }
        let unknown = with(Egress::Unknown);
        if !unknown.is_empty() {
            out.push(Finding::new(
                "plaintext-dns-unverified",
                Severity::Low,
                "dns",
                "Plain-text DNS whose route could not be checked",
                format!(
                    "These nameservers go through a group whose current choice is \
                     not known, or a hostname whose address decides the route, so \
                     they may go out directly: {}.",
                    list(&unknown)
                ),
                "Use DoH or DoT, or send them through a fixed proxy.",
            ));
        }
        let blocked = with(Egress::Blocked);
        if !blocked.is_empty() {
            out.push(Finding::new(
                "dns-upstream-blocked",
                Severity::Low,
                "dns",
                "Nameservers whose route is REJECT",
                format!(
                    "These servers are routed to REJECT (by `#proxy` or by \
                     `dns.respect-rules`), so they never answer: {}.",
                    list(&blocked)
                ),
                "Route them through a proxy or DIRECT, or remove them.",
            ));
        }
    }

    if f.tun.requested && !f.tun.enable {
        out.push(tun_unavailable());
    }
    if f.tun.enable {
        dns_hijack_scope(f, "tun-dns-bypass", &mut out);
        // Windows strict route blocks IPv6 egress when TUN has no IPv6.
        if !f.tun.ipv6 && !f.tun.strict_route && host_global_v6 {
            out.push(Finding::new(
                "ipv6-bypass",
                Severity::Medium,
                "route",
                "IPv6 traffic may bypass the TUN device",
                "This machine has a global IPv6 address but TUN only routes IPv4. \
                 If the network routes IPv6, applications that prefer it connect \
                 directly.",
                "Enable IPv6 in TUN (`tun.gateway-v6`) with `ipv6: true`, or turn \
                 off IPv6 on the system.",
            ));
        }
    } else if !f.tun.requested {
        out.push(Finding::new(
            "no-tun",
            Severity::Info,
            "route",
            "Only proxy-aware applications are covered",
            "Without TUN, applications that ignore the system proxy settings \
             connect directly.",
            "Enable `tun` if every application should go through ClashRS.",
        ));
    }
    sort(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::internal::facts::{
        GroupFacts, ListenerFacts, NameServerFacts,
    };

    fn rule(kind: &str, payload: &str, target: &str) -> RuleView {
        RuleView {
            kind: kind.into(),
            payload: payload.into(),
            target: target.into(),
            resolves_ip: kind == "GeoIP" || kind == "IPCIDR",
            src: false,
        }
    }

    fn ids(v: &[Finding]) -> Vec<&str> {
        v.iter().map(|f| f.id).collect()
    }

    #[test]
    fn rule_problems() {
        let rules = vec![
            rule("DomainSuffix", "google.com", "Proxy"),
            rule("Domain", "www.google.com", "DIRECT"),
            rule("DomainSuffix", "mail.google.com", "Proxy"),
            rule("IPCIDR", "10.0.0.0/8", "DIRECT"),
            rule("IPCIDR", "10.1.0.0/16", "DIRECT"),
            rule("DomainSuffix", "google.com", "Proxy"),
            rule("Match", "", "Proxy"),
            rule("Domain", "late.example", "DIRECT"),
        ];
        let f = audit(&ConfigFacts::default(), &rules, RunMode::Rule);
        let get = |id| f.iter().find(|x| x.id == id).unwrap();
        assert_eq!(get("shadowed-rule").rules, vec![1]);
        assert_eq!(get("redundant-rule").rules, vec![2, 4]);
        assert_eq!(get("duplicate-rule").rules, vec![5]);
        assert_eq!(get("unreachable-rules").rules, vec![7]);
        assert!(!ids(&f).contains(&"no-final-rule"));
        let f = audit(&ConfigFacts::default(), &rules[..2], RunMode::Rule);
        assert!(ids(&f).contains(&"no-final-rule"));
    }

    #[test]
    fn security_and_groups() {
        let mut facts = ConfigFacts {
            listeners: vec![ListenerFacts {
                name: "MIXED-IN".into(),
                kind: "mixed".into(),
                listen: "0.0.0.0".parse().unwrap(),
                port: 7890,
                allow_lan: true,
                uses_proxy_auth: true,
                proxy: None,
            }],
            groups: vec![
                GroupFacts {
                    name: "Empty".into(),
                    kind: "select".into(),
                    ..Default::default()
                },
                GroupFacts {
                    name: "Auto".into(),
                    kind: "url-test".into(),
                    members: vec!["a".into()],
                    interval: Some(5),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        facts.controller.external_controller = Some("0.0.0.0:9090".into());
        facts.controller.secret_len = 6;
        let f = audit(&facts, &[rule("Match", "", "Auto")], RunMode::Rule);
        let got = ids(&f);
        for id in [
            "lan-open-proxy",
            "weak-secret",
            "empty-group",
            "unused-group",
            "probe-interval",
            "single-member-group",
        ] {
            assert!(got.contains(&id), "missing {id} in {got:?}");
        }
        assert_eq!(f[0].severity, Severity::High);
        facts.proxy_auth = true;
        facts.controller.external_controller = Some("127.0.0.1:9090".into());
        let got = audit(&facts, &[rule("Match", "", "Auto")], RunMode::Rule);
        assert!(!ids(&got).contains(&"lan-open-proxy"));
        assert!(!ids(&got).contains(&"weak-secret"));
    }

    #[test]
    fn no_resolve_and_modes() {
        let mut r = vec![
            rule("GeoIP", "CN", "DIRECT"),
            rule("GeoIP", "CN", "Proxy"),
            rule("IPCIDR", "10.0.0.0/8", "DIRECT"),
            rule("IPCIDR", "10.1.0.0/16", "Proxy"),
            rule("Match", "", "Proxy"),
        ];
        r[0].resolves_ip = false;
        r[2].resolves_ip = false;
        let f = audit(&ConfigFacts::default(), &r, RunMode::Rule);
        assert!(!ids(&f).contains(&"duplicate-rule"), "{:?}", ids(&f));
        assert!(!ids(&f).contains(&"shadowed-rule"), "{:?}", ids(&f));

        let f = static_leaks(
            &ConfigFacts::default(),
            &r,
            RunMode::Direct,
            false,
            &HashMap::new(),
        );
        assert_eq!(f[0].id, "direct-mode");
        let f = static_leaks(
            &ConfigFacts::default(),
            &r,
            RunMode::Global,
            false,
            &HashMap::new(),
        );
        assert!(!ids(&f).contains(&"dns-resolve-before-proxy"));
    }

    #[test]
    fn coderabbit_cases() {
        // Case-insensitive suffix shadowing.
        let r = vec![
            rule("DomainSuffix", "EXAMPLE.COM", "DIRECT"),
            rule("Domain", "www.example.com", "Proxy"),
            rule("Match", "", "Proxy"),
        ];
        let f = audit(&ConfigFacts::default(), &r, RunMode::Rule);
        assert!(ids(&f).contains(&"shadowed-rule"));
        // A rule in between may resolve the name: no duplicate.
        let mut r = vec![
            rule("IPCIDR", "1.1.1.0/24", "DIRECT"),
            rule("IPCIDR", "10.0.0.0/8", "DIRECT"),
            rule("IPCIDR", "1.1.1.0/24", "Proxy"),
            rule("Match", "", "DIRECT"),
        ];
        r[0].resolves_ip = false;
        r[2].resolves_ip = false;
        let f = audit(&ConfigFacts::default(), &r, RunMode::Rule);
        assert!(!ids(&f).contains(&"duplicate-rule"), "{:?}", ids(&f));

        // Plain DNS: explicit DIRECT and policy servers leak; respect-rules
        // only helps when the rule proxies the server.
        let ns = |host: &str, proxy: Option<&str>| NameServerFacts {
            net: "udp".into(),
            host: host.into(),
            port: 53,
            proxy: proxy.map(Into::into),
        };
        let mut facts = ConfigFacts::default();
        facts.dns.enable = true;
        facts.dns.nameservers = vec![ns("8.8.8.8", Some("DIRECT"))];
        facts.dns.policy = vec![ns("9.9.9.9", None)];
        facts.tun.enable = true;
        facts.tun.dns_hijack = DnsHijackFacts::All;
        facts.tun.ipv6 = true;
        let r = [rule("Match", "", "DIRECT")];
        let f = static_leaks(&facts, &r, RunMode::Rule, false, &HashMap::new());
        let d = &f.iter().find(|x| x.id == "plaintext-dns").unwrap().detail;
        assert!(d.contains("8.8.8.8") && d.contains("9.9.9.9"), "{d}");
        facts.dns.respect_rules = true;
        let routes: HashMap<_, _> = [
            ("udp://8.8.8.8:53".to_owned(), Egress::Direct),
            ("udp://9.9.9.9:53".to_owned(), Egress::Proxied),
        ]
        .into();
        let f = static_leaks(&facts, &r, RunMode::Rule, false, &routes);
        let d = &f.iter().find(|x| x.id == "plaintext-dns").unwrap().detail;
        assert!(d.contains("8.8.8.8") && !d.contains("9.9.9.9"), "{d}");
    }

    #[test]
    fn coderabbit_second_pass() {
        // Identical keyword rules are duplicates; trailing dots stay distinct.
        let r = vec![
            rule("DomainKeyword", "ads", "REJECT"),
            rule("DomainKeyword", "ads", "DIRECT"),
            rule("Domain", "example.com.", "DIRECT"),
            rule("Domain", "example.com", "Proxy"),
            rule("IPCIDR", "10.0.0.0/8", "DIRECT"),
            rule("IPCIDR", "10.1.2.0/24", "Proxy"),
            rule("Match", "", "DIRECT"),
        ];
        let f = audit(&ConfigFacts::default(), &r, RunMode::Rule);
        let dup = f.iter().find(|x| x.id == "duplicate-rule").unwrap();
        assert_eq!(dup.rules, vec![1]);
        let sh = f.iter().find(|x| x.id == "shadowed-rule").unwrap();
        assert_eq!(sh.rules, vec![5]);

        // Proxied only before the resolving rule: no resolve warning.
        let r = vec![
            rule("Domain", "example.com", "Proxy"),
            rule("IPCIDR", "10.0.0.0/8", "DIRECT"),
            rule("Match", "", "DIRECT"),
            rule("Domain", "late.com", "Proxy"),
        ];
        let f = static_leaks(
            &ConfigFacts::default(),
            &r,
            RunMode::Rule,
            false,
            &HashMap::new(),
        );
        assert!(
            !ids(&f).contains(&"dns-resolve-before-proxy"),
            "{:?}",
            ids(&f)
        );

        // Dialer-proxy targets are used; empty CORS list is configured.
        let mut facts = ConfigFacts {
            groups: vec![GroupFacts {
                name: "Transport".into(),
                kind: "select".into(),
                members: vec!["a".into(), "b".into()],
                ..Default::default()
            }],
            connect_via: vec!["Transport".into()],
            ..Default::default()
        };
        facts.controller.external_controller = Some("0.0.0.0:9090".into());
        facts.controller.secret_len = 32;
        facts.controller.cors_configured = true;
        let f = audit(&facts, &[rule("Match", "", "DIRECT")], RunMode::Rule);
        assert!(!ids(&f).contains(&"unused-group"), "{:?}", ids(&f));
        assert!(!ids(&f).contains(&"cors-wildcard"), "{:?}", ids(&f));

        // Blocked and unknown DNS routes are not reported as direct.
        let ns = |host: &str| NameServerFacts {
            net: "udp".into(),
            host: host.into(),
            port: 53,
            proxy: None,
        };
        let mut facts = ConfigFacts::default();
        facts.dns.enable = true;
        facts.dns.nameservers = vec![ns("8.8.8.8"), ns("9.9.9.9")];
        facts.tun.requested = true;
        facts.tun.dns_hijack = DnsHijackFacts::Some(vec!["192.168.1.53:53".into()]);
        let routes: HashMap<_, _> = [
            ("udp://8.8.8.8:53".to_owned(), Egress::Blocked),
            ("udp://9.9.9.9:53".to_owned(), Egress::Unknown),
        ]
        .into();
        let f = static_leaks(&facts, &[], RunMode::Rule, false, &routes);
        let ids = ids(&f);
        assert!(!ids.contains(&"plaintext-dns"), "{ids:?}");
        assert!(ids.contains(&"plaintext-dns-unverified"), "{ids:?}");
        assert!(ids.contains(&"dns-upstream-blocked"), "{ids:?}");
        // Requested but not running (no TUN in this build) is reported, and
        // so is a partial hijack list once TUN runs.
        assert!(ids.contains(&"tun-unavailable"), "{ids:?}");
        facts.tun.enable = true;
        facts.tun.ipv6 = true;
        let f = static_leaks(&facts, &[], RunMode::Rule, false, &routes);
        assert!(f.iter().any(|x| x.id == "tun-dns-hijack-partial"));
    }

    #[test]
    fn leaks() {
        let mut facts = ConfigFacts::default();
        facts.dns.enable = true;
        facts.dns.nameservers = vec![NameServerFacts {
            net: "udp".into(),
            host: "192.168.1.1".into(),
            port: 53,
            proxy: None,
        }];
        facts.tun.enable = true;
        let rules = vec![rule("GeoIP", "CN", "DIRECT"), rule("Match", "", "Proxy")];
        let f = static_leaks(&facts, &rules, RunMode::Rule, true, &HashMap::new());
        let got = ids(&f);
        for id in [
            "dns-resolve-before-proxy",
            "plaintext-dns",
            "tun-dns-bypass",
            "ipv6-bypass",
        ] {
            assert!(got.contains(&id), "missing {id} in {got:?}");
        }
        assert_eq!(
            f.iter().find(|x| x.id == "plaintext-dns").unwrap().severity,
            Severity::High
        );

        facts.dns.nameservers[0].net = "doh".into();
        facts.tun.dns_hijack = DnsHijackFacts::All;
        facts.tun.ipv6 = true;
        let mut r = rules;
        r[0].resolves_ip = false;
        assert!(
            static_leaks(&facts, &r, RunMode::Rule, true, &HashMap::new())
                .is_empty()
        );
    }
}
