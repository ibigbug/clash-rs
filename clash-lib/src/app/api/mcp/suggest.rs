//! Turns recent connection failures into rule suggestions.

use std::{collections::HashMap, net::IpAddr};

use serde::Serialize;

use crate::app::dispatcher::{ClosedFlowInfo, DialFailure};

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Signal {
    /// The outbound connect failed.
    DialFailed,
    /// Connected and sent data, but nothing came back.
    NoResponse,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Cluster {
    /// Domain suffix, or a bare IP for IP destinations.
    pub key: String,
    pub is_ip: bool,
    pub outbound: String,
    pub rule: String,
    pub rule_payload: String,
    pub count: usize,
    pub signals: Vec<Signal>,
    pub hosts: Vec<String>,
    /// Port of the first failure, used to probe.
    pub port: u16,
    pub sample_errors: Vec<String>,
}

const TWO_LEVEL_SLDS: &[&str] = &[
    "co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob",
];

/// Approximates the registrable domain without a public suffix list.
pub fn domain_suffix(host: &str) -> String {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    let n = labels.len();
    if n <= 2 {
        return host;
    }
    let keep = if labels[n - 1].len() == 2 && TWO_LEVEL_SLDS.contains(&labels[n - 2])
    {
        3
    } else {
        2
    };
    labels[n - keep..].join(".")
}

struct Event<'a> {
    host: &'a str,
    port: u16,
    outbound: &'a str,
    rule: &'a str,
    rule_payload: &'a str,
    signal: Signal,
    error: Option<&'a str>,
}

pub fn cluster(
    failures: &[DialFailure],
    closed: &[ClosedFlowInfo],
    min_count: usize,
) -> Vec<Cluster> {
    let dials = failures.iter().map(|f| Event {
        host: &f.host,
        port: f.port,
        outbound: &f.outbound,
        rule: &f.rule,
        rule_payload: &f.rule_payload,
        signal: Signal::DialFailed,
        error: Some(&f.error),
    });
    let silent = closed
        .iter()
        .filter(|c| {
            c.download_total == 0 && c.upload_total > 0 && !c.host.is_empty()
        })
        .map(|c| Event {
            host: &c.host,
            port: c.destination_port,
            outbound: c.proxy_chain.first().map_or("", String::as_str),
            rule: &c.rule,
            rule_payload: &c.rule_payload,
            signal: Signal::NoResponse,
            error: None,
        });

    let mut map: HashMap<(String, String), Cluster> = HashMap::new();
    for e in dials.chain(silent) {
        if e.outbound == "REJECT" || e.outbound == "REJECT-DROP" {
            continue;
        }
        let is_ip = e.host.parse::<IpAddr>().is_ok();
        let key = if is_ip {
            e.host.to_owned()
        } else {
            domain_suffix(e.host)
        };
        let c = map
            .entry((key.clone(), e.outbound.to_owned()))
            .or_insert_with(|| Cluster {
                key,
                is_ip,
                outbound: e.outbound.to_owned(),
                rule: e.rule.to_owned(),
                rule_payload: e.rule_payload.to_owned(),
                count: 0,
                signals: vec![],
                hosts: vec![],
                port: e.port,
                sample_errors: vec![],
            });
        c.count += 1;
        if !c.signals.contains(&e.signal) {
            c.signals.push(e.signal);
        }
        if c.hosts.len() < 5 && !c.hosts.iter().any(|h| h == e.host) {
            c.hosts.push(e.host.to_owned());
        }
        if let Some(err) = e.error
            && c.sample_errors.len() < 3
            && !c.sample_errors.iter().any(|s| s == err)
        {
            c.sample_errors.push(err.to_owned());
        }
    }
    let mut out: Vec<Cluster> =
        map.into_values().filter(|c| c.count >= min_count).collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.key.cmp(&b.key)));
    out
}

pub fn rule_line(c: &Cluster, target: &str) -> String {
    if c.is_ip {
        let prefix = if c.key.contains(':') { 128 } else { 32 };
        format!("IP-CIDR,{}/{prefix},{target},no-resolve", c.key)
    } else {
        format!("DOMAIN-SUFFIX,{},{target}", c.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn fail(host: &str, outbound: &str) -> DialFailure {
        DialFailure {
            time: Utc::now(),
            network: "TCP".into(),
            host: host.into(),
            port: 443,
            outbound: outbound.into(),
            rule: "Match".into(),
            rule_payload: String::new(),
            error: "connection reset".into(),
        }
    }

    #[test]
    fn suffix() {
        assert_eq!(domain_suffix("a.b.example.com"), "example.com");
        assert_eq!(domain_suffix("www.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(domain_suffix("example.com."), "example.com");
        assert_eq!(domain_suffix("localhost"), "localhost");
    }

    #[test]
    fn clusters_by_suffix_and_outbound() {
        let f = vec![
            fail("a.example.com", "DIRECT"),
            fail("b.example.com", "DIRECT"),
            fail("c.example.com", "proxy"),
            fail("1.2.3.4", "DIRECT"),
            fail("ads.example.net", "REJECT"),
            fail("ads.example.net", "REJECT"),
        ];
        let c = cluster(&f, &[], 2);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].key, "example.com");
        assert_eq!(c[0].outbound, "DIRECT");
        assert_eq!(c[0].hosts, vec!["a.example.com", "b.example.com"]);
        assert_eq!(rule_line(&c[0], "proxy"), "DOMAIN-SUFFIX,example.com,proxy");

        let c = cluster(&f, &[], 1);
        let ip = c.iter().find(|c| c.is_ip).unwrap();
        assert_eq!(
            rule_line(ip, "proxy"),
            "IP-CIDR,1.2.3.4/32,proxy,no-resolve"
        );
    }
}
