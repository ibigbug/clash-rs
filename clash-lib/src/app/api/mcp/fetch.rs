//! HTTPS GET for client metadata that only ever dials public addresses.

use std::{
    net::{IpAddr, Ipv4Addr},
    sync::Arc,
};

use futures::StreamExt;
use http_body_util::{BodyDataStream, Empty};
use hyper_util::rt::TokioIo;

use crate::{
    app::{
        dns::ThreadSafeDNSResolver, outbound::manager::ThreadSafeOutboundManager,
    },
    common::{http::DEFAULT_USER_AGENT, tls::GLOBAL_ROOT_STORE},
    proxy::AnyOutboundHandler,
    session::{Session, SocksAddr, Type},
};

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (64..128).contains(&o[1])) // CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // IETF assignments
        || (o[0] == 198 && (18..20).contains(&o[1])) // benchmarking, fake-ip
        || o[0] >= 240)
}

/// Whether `ip` is a globally routable unicast address.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let s = v6.segments();
            // NAT64 well-known prefix embeds an IPv4 address.
            if s[0..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [a, b] = s[6].to_be_bytes();
                let [c, d] = s[7].to_be_bytes();
                return is_public_v4(Ipv4Addr::new(a, b, c, d));
            }
            // Global unicast only, minus special-purpose 2001::/23, 6to4 and
            // documentation.
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && s[0] != 0x2002
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && !(s[0] == 0x3fff && s[1] < 0x1000) // documentation 3fff::/20
        }
    }
}

/// GETs `url` (https only) and returns at most `max` body bytes. Every
/// resolved address must be public, and the connection goes to the address
/// that was checked, so DNS rebinding cannot redirect it.
pub async fn get_public_https(
    url: &url::Url,
    resolver: ThreadSafeDNSResolver,
    outbounds: ThreadSafeOutboundManager,
    max: usize,
) -> Result<Vec<u8>, String> {
    if url.scheme() != "https" {
        return Err("only https is allowed".into());
    }
    let host = url.host_str().ok_or("URL has no host")?.to_owned();
    let port = url.port().unwrap_or(443);
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => {
            let v4 = resolver.resolve_v4(&host, false).await.ok().flatten();
            let v6 = if v4.is_none() {
                resolver.resolve_v6(&host, false).await.ok().flatten()
            } else {
                None
            };
            v4.map(IpAddr::V4)
                .or(v6.map(IpAddr::V6))
                .ok_or_else(|| format!("cannot resolve {host}"))?
        }
    };
    if !is_public(ip) {
        return Err(format!("{host} resolves to non-public address {ip}"));
    }

    let direct = outbounds
        .get_outbound("DIRECT")
        .await
        .ok_or("no DIRECT outbound")?;
    let server_name = match url.host() {
        Some(url::Host::Ipv4(v4)) => IpAddr::V4(v4).into(),
        Some(url::Host::Ipv6(v6)) => IpAddr::V6(v6).into(),
        _ => rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| e.to_string())?,
    };
    let path = match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_owned(),
    };
    let authority = match url.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    https_get_via(
        &direct,
        SocksAddr::from((ip, port)),
        server_name,
        &authority,
        &path,
        resolver,
        max,
    )
    .await
}

/// GETs `https://{authority}{path}` through `handler`, connecting to
/// `destination` and verifying the certificate for `server_name`.
pub async fn https_get_via(
    handler: &AnyOutboundHandler,
    destination: SocksAddr,
    server_name: rustls::pki_types::ServerName<'static>,
    authority: &str,
    path: &str,
    resolver: ThreadSafeDNSResolver,
    max: usize,
) -> Result<Vec<u8>, String> {
    let sess = Session {
        typ: Type::Http,
        destination: destination.clone(),
        iface: crate::app::net::DEFAULT_OUTBOUND_INTERFACE
            .read()
            .await
            .clone(),
        ..Default::default()
    };
    let tcp = handler
        .connect_stream(&sess, resolver)
        .await
        .map_err(|e| format!("connect {destination}: {e}"))?;

    let config = rustls::ClientConfig::builder()
        .with_root_certificates(GLOBAL_ROOT_STORE.clone())
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS with {authority}: {e}"))?;

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| e.to_string())?;
    tokio::spawn(conn);
    let req = http::Request::get(path)
        .header(http::header::HOST, authority)
        .header(http::header::USER_AGENT, DEFAULT_USER_AGENT)
        .header(http::header::ACCEPT, "application/json")
        .body(Empty::<bytes::Bytes>::new())
        .map_err(|e| e.to_string())?;
    let res = sender.send_request(req).await.map_err(|e| e.to_string())?;
    if !res.status().is_success() {
        return Err(format!(
            "https://{authority}{path} returned {}",
            res.status()
        ));
    }
    let mut body = Vec::new();
    let mut stream = BodyDataStream::new(res.into_body());
    while let Some(chunk) = stream.next().await {
        body.extend_from_slice(&chunk.map_err(|e| e.to_string())?);
        if body.len() > max {
            return Err("response too large".into());
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_address_filter() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.5",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
            "64:ff9b::a00:1",
            "fec0::1",
            "2001::1",
            "2002:a00:1::1",
            "2001:db8::1",
            "3fff::1",
            "100::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip} must be blocked");
        }
        for ip in [
            "1.1.1.1",
            "160.79.104.10",
            "2606:4700::1111",
            "2001:4860:4860::8888",
            "64:ff9b::101:101",
        ] {
            assert!(is_public(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }
}
