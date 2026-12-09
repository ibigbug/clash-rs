use crate::app::net::{OutboundInterface, SocketMark};
use anyhow::anyhow;
use bytes::{Buf, BufMut};
use erased_serde::Serialize as ESerialize;
use serde::Serialize;
use std::{
    collections::HashMap,
    fmt::{Debug, Display, Formatter},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};
use tokio::io::{AsyncRead, AsyncReadExt};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub enum SocksAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl FromStr for SocksAddr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut s = s.to_string();
        if !s.contains(':') {
            s = format!("{s}:80");
        }
        match SocketAddr::from_str(&s) {
            Ok(v) => Ok(Self::Ip(v)),
            Err(_) => {
                let tokens: Vec<_> = s.split(':').collect();
                if tokens.len() == 2 {
                    let port: u16 = tokens.get(1).unwrap().parse()?;
                    Ok(Self::Domain(tokens.first().unwrap().to_string(), port))
                } else {
                    Err(anyhow!("SocksAddr parse error, value: {s}"))
                }
            }
        }
    }
}
#[test]
fn test_from_str() {
    assert_eq!(
        SocksAddr::from_str("127.0.0.1").unwrap(),
        SocksAddr::Ip(SocketAddr::V4("127.0.0.1:80".parse().unwrap()))
    );
    assert!(SocksAddr::from_str("127.0.0.1:80").is_ok());
    assert!(SocksAddr::from_str("hosta.com").is_ok());
    assert!(SocksAddr::from_str("hosta.com:443").is_ok());
    assert!(SocksAddr::from_str("hosta.:com:443").is_err());
}

impl Default for SocksAddr {
    fn default() -> Self {
        Self::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0))
    }
}

impl Display for SocksAddr {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                SocksAddr::Ip(ip) => ip.to_string(),
                SocksAddr::Domain(host, port) => format!("{host}:{port}"),
            }
        )
    }
}

pub struct SocksAddrType;

impl SocksAddrType {
    pub const DOMAIN: u8 = 0x3;
    pub const V4: u8 = 0x1;
    pub const V6: u8 = 0x4;
}

impl SocksAddr {
    pub fn any_ipv4() -> Self {
        Self::Ip(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0))
    }

    pub fn any_ipv6() -> Self {
        Self::Ip(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 0)),
            0,
        ))
    }

    pub fn write_buf<T: BufMut>(&self, buf: &mut T) {
        match self {
            Self::Ip(addr) => match addr {
                SocketAddr::V4(addr) => {
                    buf.put_u8(SocksAddrType::V4);
                    buf.put_slice(&addr.ip().octets());
                    buf.put_u16(addr.port());
                }
                SocketAddr::V6(addr) => {
                    buf.put_u8(SocksAddrType::V6);
                    buf.put_slice(&addr.ip().octets());
                    buf.put_u16(addr.port());
                }
            },
            Self::Domain(domain, port) => {
                buf.put_u8(SocksAddrType::DOMAIN);
                let dlen = domain.floor_char_boundary(255);
                buf.put_u8(dlen as u8);
                buf.put_slice(&domain.as_bytes()[..dlen]);
                buf.put_u16(*port);
            }
        }
    }

    pub fn is_domain(&self) -> bool {
        match self {
            SocksAddr::Ip(_) => false,
            SocksAddr::Domain(..) => true,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            SocksAddr::Ip(_) => None,
            SocksAddr::Domain(domain, _) => Some(domain.as_str()),
        }
    }

    pub fn must_into_socket_addr(self) -> SocketAddr {
        self.try_into_socket_addr().unwrap_or_else(|| {
            tracing::warn!(
                "must_into_socket_addr: domain address, falling back to 0.0.0.0:0"
            );
            SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0)
        })
    }

    pub fn try_into_socket_addr(self) -> Option<SocketAddr> {
        match self {
            SocksAddr::Ip(addr) => Some(addr),
            SocksAddr::Domain(..) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            SocksAddr::Ip(addr) => Some(addr.ip()),
            SocksAddr::Domain(host, _) => host.parse().ok(),
        }
    }

    pub fn host(&self) -> String {
        match self {
            SocksAddr::Ip(ip) => ip.ip().to_string(),
            SocksAddr::Domain(domain, _) => domain.to_string(),
        }
    }

    pub fn port(&self) -> u16 {
        match self {
            SocksAddr::Ip(ip) => ip.port(),
            SocksAddr::Domain(_, port) => *port,
        }
    }

    pub fn size(&self) -> usize {
        match self {
            // SOCKS5 ATYP
            SocksAddr::Ip(ip) => match ip {
                SocketAddr::V4(_) => 1 + 4 + 2, // ATYP + IPv4 len + port len
                SocketAddr::V6(_) => 1 + 16 + 2,
            },
            SocksAddr::Domain(domain, _) => 1 + 1 + domain.len() + 2,
        }
    }

    pub fn peek_read(buf: &[u8]) -> io::Result<Self> {
        let mut cur = io::Cursor::new(buf);
        Self::peek_cursor(&mut cur)
    }

    #[inline]
    fn peek_cursor<T: AsRef<[u8]>>(cur: &mut io::Cursor<T>) -> io::Result<Self> {
        if cur.remaining() < 2 {
            return Err(io::Error::other("invalid buf"));
        }

        let atyp = cur.get_u8();
        match atyp {
            SocksAddrType::V4 => {
                if cur.remaining() < 4 + 2 {
                    return Err(io::Error::other("invalid buf"));
                }
                let addr = Ipv4Addr::from(cur.get_u32());
                let port = cur.get_u16();
                Ok(Self::Ip((addr, port).into()))
            }
            SocksAddrType::V6 => {
                if cur.remaining() < 16 + 2 {
                    return Err(io::Error::other("invalid buf"));
                }
                let addr = Ipv6Addr::from(cur.get_u128());
                let port = cur.get_u16();
                Ok(Self::Ip((addr, port).into()))
            }
            SocksAddrType::DOMAIN => {
                let domain_len = cur.get_u8() as usize;
                if cur.remaining() < domain_len + 2 {
                    return Err(io::Error::other("invalid buf"));
                }
                let mut buf = vec![0u8; domain_len];
                cur.copy_to_slice(&mut buf);
                let port = cur.get_u16();
                let domain_name =
                    String::from_utf8(buf).map_err(|_x| invalid_domain())?;
                Ok(Self::Domain(domain_name, port))
            }
            _ => Err(invalid_atyp()),
        }
    }

    pub async fn read_from<T: AsyncRead + Unpin>(r: &mut T) -> io::Result<Self> {
        match r.read_u8().await? {
            SocksAddrType::V4 => {
                let ip = Ipv4Addr::from(r.read_u32().await?);
                let port = r.read_u16().await?;
                Ok(Self::Ip((ip, port).into()))
            }
            SocksAddrType::V6 => {
                let ip = Ipv6Addr::from(r.read_u128().await?);
                let port = r.read_u16().await?;
                Ok(Self::Ip((ip, port).into()))
            }
            SocksAddrType::DOMAIN => {
                let domain_len = r.read_u8().await? as usize;
                let mut buf = vec![0u8; domain_len];
                let n = r.read_exact(&mut buf).await?;
                if n != domain_len {
                    return Err(io::Error::other("invalid domain length"));
                }
                let domain = String::from_utf8(buf).map_err(|_| invalid_domain())?;
                let port = r.read_u16().await?;
                Ok(Self::Domain(domain, port))
            }
            _ => Err(invalid_atyp()),
        }
    }
}

impl From<(IpAddr, u16)> for SocksAddr {
    fn from(value: (IpAddr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<(Ipv4Addr, u16)> for SocksAddr {
    fn from(value: (Ipv4Addr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<(Ipv6Addr, u16)> for SocksAddr {
    fn from(value: (Ipv6Addr, u16)) -> Self {
        Self::Ip(value.into())
    }
}

impl From<SocketAddr> for SocksAddr {
    fn from(value: SocketAddr) -> Self {
        Self::Ip(value)
    }
}

impl TryFrom<(String, u16)> for SocksAddr {
    type Error = io::Error;

    fn try_from(value: (String, u16)) -> Result<Self, Self::Error> {
        if let Ok(ip) = value.0.parse::<IpAddr>() {
            return Ok(Self::from((ip, value.1)));
        }
        if value.0.len() > 0xff {
            return Err(io::Error::other("domain too long"));
        }
        Ok(Self::Domain(value.0, value.1))
    }
}

impl TryFrom<&[u8]> for SocksAddr {
    type Error = io::Error;

    fn try_from(buf: &[u8]) -> Result<Self, Self::Error> {
        if buf.is_empty() {
            return Err(insuff_bytes());
        }

        match buf[0] {
            SocksAddrType::V4 => {
                if buf.len() < 1 + 4 + 2 {
                    // ATYP + DST.ADDR + DST.PORT
                    return Err(insuff_bytes());
                }

                let mut ip_bytes = [0u8; 4];
                ip_bytes.copy_from_slice(&buf[1..5]);
                let ip = Ipv4Addr::from(ip_bytes);
                let mut port_bytes = [0u8; 2];
                port_bytes.copy_from_slice(&buf[5..7]);
                let port = u16::from_be_bytes(port_bytes);
                Ok(Self::Ip((ip, port).into()))
            }

            SocksAddrType::V6 => {
                if buf.len() < 1 + 16 + 2 {
                    // ATYP + DST.ADDR + DST.PORT
                    return Err(insuff_bytes());
                }

                let mut ip_bytes = [0u8; 16];
                ip_bytes.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(ip_bytes);
                let mut port_bytes = [0u8; 2];
                port_bytes.copy_from_slice(&buf[17..19]);
                let port = u16::from_be_bytes(port_bytes);
                Ok(Self::Ip((ip, port).into()))
            }

            SocksAddrType::DOMAIN => {
                if buf.len() < 2 {
                    return Err(insuff_bytes());
                }
                let domain_len = buf[1] as usize;
                // ATYP + LEN + DST.ADDR + DST.PORT
                if buf.len() < 1 + 1 + domain_len + 2 {
                    return Err(insuff_bytes());
                }
                let domain = String::from_utf8((buf[2..domain_len + 2]).to_vec())
                    .map_err(|e| io::Error::other(format!("invalid domain: {e}")))?;
                let mut port_bytes = [0u8; 2];
                (port_bytes).copy_from_slice(&buf[domain_len + 2..domain_len + 4]);
                let port = u16::from_be_bytes(port_bytes);
                Ok(Self::Domain(domain, port))
            }

            _ => Err(io::Error::other("invalid ATYP")),
        }
    }
}

impl TryFrom<SocksAddr> for SocketAddr {
    type Error = io::Error;

    fn try_from(s: SocksAddr) -> Result<Self, Self::Error> {
        match s {
            SocksAddr::Ip(ip) => Ok(ip),
            SocksAddr::Domain(..) => Err(io::Error::other("cannot convert")),
        }
    }
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, Serialize)]
pub enum Network {
    Tcp,
    Udp,
}

#[derive(PartialEq, Eq, Hash, Clone, Copy, Debug, Serialize)]
pub enum Type {
    Http,
    HttpConnect,
    Socks5,
    Tun,
    Tproxy,
    Redir,
    Tunnel,
    Shadowsocks,
    Anytls,
    Hysteria2,
    Ignore,
}

impl Display for Type {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Http => "HTTP",
            Self::HttpConnect => "HTTP-CONNECT",
            Self::Socks5 => "SOCKS5",
            Self::Tun => "TUN",
            Self::Tproxy => "TPROXY",
            Self::Redir => "REDIR",
            Self::Tunnel => "TUNNEL",
            Self::Shadowsocks => "SHADOWSOCKS",
            Self::Anytls => "ANYTLS",
            Self::Hysteria2 => "HYSTERIA2",
            Self::Ignore => "IGNORE",
        })
    }
}

impl std::str::FromStr for Type {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("HTTP") {
            Ok(Self::Http)
        } else if s.eq_ignore_ascii_case("HTTPCONNECT")
            || s.eq_ignore_ascii_case("HTTP-CONNECT")
        {
            Ok(Self::HttpConnect)
        } else if s.eq_ignore_ascii_case("SOCKS") || s.eq_ignore_ascii_case("SOCKS5")
        {
            Ok(Self::Socks5)
        } else if s.eq_ignore_ascii_case("TUN") {
            Ok(Self::Tun)
        } else if s.eq_ignore_ascii_case("TPROXY") {
            Ok(Self::Tproxy)
        } else if s.eq_ignore_ascii_case("REDIR") {
            Ok(Self::Redir)
        } else if s.eq_ignore_ascii_case("TUNNEL") {
            Ok(Self::Tunnel)
        } else if s.eq_ignore_ascii_case("SHADOWSOCKS")
            || s.eq_ignore_ascii_case("SS")
        {
            Ok(Self::Shadowsocks)
        } else if s.eq_ignore_ascii_case("ANYTLS") {
            Ok(Self::Anytls)
        } else if s.eq_ignore_ascii_case("HYSTERIA2")
            || s.eq_ignore_ascii_case("HY2")
        {
            Ok(Self::Hysteria2)
        } else if s.eq_ignore_ascii_case("IGNORE") || s.eq_ignore_ascii_case("INNER")
        {
            Ok(Self::Ignore)
        } else {
            Err(crate::Error::InvalidConfig(format!("unknown in-type: {s}")))
        }
    }
}

impl Display for Network {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Network::Tcp => "TCP",
            Network::Udp => "UDP",
        })
    }
}

#[derive(Serialize)]
pub struct Session {
    /// The network type, representing either TCP or UDP.
    pub network: Network,
    /// The type of the inbound connection.
    pub typ: Type,
    /// The socket address of the remote peer of an inbound connection.
    pub source: SocketAddr,
    /// The proxy target address of a proxy connection.
    pub destination: SocksAddr,
    /// The locally resolved IP address of the destination domain.
    pub resolved_ip: Option<IpAddr>,
    /// The packet mark SO_MARK
    pub so_mark: Option<SocketMark>,
    /// The bind interface
    pub iface: Option<OutboundInterface>,
    /// ISO 3166-1 alpha-2 country code from country mmdb. Only for display.
    pub country: Option<String>,
    /// ASN org name from ASN mmdb. Only for display.
    pub asn: Option<String>,
    /// Traffic statistics for intelligent proxy selection
    pub traffic_stats: Option<crate::app::remote_content_manager::TrafficStats>,
    /// Authenticated user name from SS2022 EIH (FAC user_id as string).
    /// Set by the Shadowsocks inbound before dispatch; used for per-user
    /// traffic attribution.
    pub inbound_user: Option<String>,
    /// Owning process of the inbound socket, looked up on first use by a
    /// process rule and shared by every later rule that matches this
    /// session. See [`Session::process_name`].
    #[serde(skip)]
    pub(crate) process: ProcessCache,
}

/// Process-name lookup cached on a [`Session`].
///
/// The key is the socket tuple the lookup was made for, so a session whose
/// addresses changed after the lookup (e.g. a clone retargeted to another
/// destination) looks the process up again instead of reusing a stale
/// answer.
#[derive(Clone, Default)]
pub(crate) struct ProcessCache(
    std::sync::OnceLock<(ProcessKey, Option<std::sync::Arc<str>>)>,
);

type ProcessKey = (Network, SocketAddr, Option<SocketAddr>);

impl Session {
    fn process_key(&self) -> ProcessKey {
        (
            self.network,
            self.source,
            self.destination.clone().try_into_socket_addr(),
        )
    }

    /// Name (or path) of the process that owns this session's inbound
    /// socket, as reported by `lookup`. The lookup runs at most once per
    /// session: finding a process is expensive (on Linux a sock_diag dump
    /// plus a scan of `/proc/*/fd`), and every process rule needs the same
    /// answer.
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", target_os = "windows")),
        allow(dead_code)
    )]
    pub(crate) fn process_name(
        &self,
        lookup: impl FnOnce(&ProcessKey) -> Option<String>,
    ) -> Option<std::sync::Arc<str>> {
        let key = self.process_key();
        if let Some((cached_key, name)) = self.process.0.get()
            && *cached_key == key
        {
            return name.clone();
        }
        let name: Option<std::sync::Arc<str>> = lookup(&key).map(Into::into);
        // Only the first lookup is cached: a session retargeted afterwards
        // keeps looking up its new tuple rather than evicting the original.
        let _ = self.process.0.set((key, name.clone()));
        name
    }

    pub fn as_map(&self) -> HashMap<String, Box<dyn ESerialize + Send + Sync>> {
        let mut rv = HashMap::new();
        rv.insert("network".to_string(), Box::new(self.network) as _);
        rv.insert("type".to_string(), Box::new(self.typ) as _);
        rv.insert("sourceIP".to_string(), Box::new(self.source.ip()) as _);
        rv.insert("sourcePort".to_string(), Box::new(self.source.port()) as _);
        rv.insert("destinationIP".to_string(), {
            let ip = self.resolved_ip.or(self.destination.ip());
            let asn = self.asn.clone();

            let rv = match (ip, asn) {
                (Some(ip), Some(asn)) => format!("{ip}({asn})"),
                (Some(ip), None) => ip.to_string(),
                (None, _) => "".to_string(),
            };
            Box::new(rv) as _
        });
        rv.insert(
            "destinationPort".to_string(),
            Box::new(self.destination.port()) as _,
        );
        rv.insert("host".to_string(), Box::new(self.destination.host()) as _);
        rv.insert("asn".to_string(), Box::new(self.asn.clone()) as _);
        rv.insert("country".to_string(), Box::new(self.country.clone()) as _);
        rv.insert(
            "traffic_stats".to_string(),
            Box::new(self.traffic_stats.clone()) as _,
        );
        if let Some(ref user) = self.inbound_user {
            rv.insert("inboundUser".to_string(), Box::new(user.clone()) as _);
        }
        rv
    }
}

impl Default for Session {
    fn default() -> Self {
        Self {
            network: Network::Tcp,
            typ: Type::Http,
            source: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 0),
            destination: SocksAddr::any_ipv4(),
            resolved_ip: None,
            so_mark: None,
            iface: None,
            country: None,
            asn: None,
            traffic_stats: None,
            inbound_user: None,
            process: ProcessCache::default(),
        }
    }
}

impl Display for Session {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self.resolved_ip {
            Some(ip) => write!(
                f,
                "[{}] {} -> {}[{}]",
                self.network, self.source, self.destination, ip
            ),
            None => write!(
                f,
                "[{}] {} -> {}",
                self.network, self.source, self.destination,
            ),
        }
    }
}

impl Debug for Session {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("network", &self.network)
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("packet_mark", &self.so_mark)
            .field("iface", &self.iface)
            .field("country", &self.country)
            .field("asn", &self.asn)
            .finish()
    }
}

impl Clone for Session {
    fn clone(&self) -> Self {
        Self {
            network: self.network,
            typ: self.typ,
            source: self.source,
            destination: self.destination.clone(),
            resolved_ip: self.resolved_ip,
            so_mark: self.so_mark,
            iface: self.iface.as_ref().cloned(),
            country: self.country.clone(),
            asn: self.asn.clone(),
            traffic_stats: self.traffic_stats.clone(),
            inbound_user: self.inbound_user.clone(),
            process: self.process.clone(),
        }
    }
}

fn invalid_domain() -> io::Error {
    io::Error::other("invalid domain")
}

fn invalid_atyp() -> io::Error {
    io::Error::other("invalid address type")
}

fn insuff_bytes() -> io::Error {
    io::Error::other("insufficient bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_name_is_looked_up_once_per_session() {
        use std::cell::Cell;

        let calls = Cell::new(0);
        let lookup = |_: &ProcessKey| {
            calls.set(calls.get() + 1);
            Some("curl".to_owned())
        };
        let sess = Session {
            source: "127.0.0.1:50000".parse().unwrap(),
            destination: "1.1.1.1:443".parse().unwrap(),
            ..Default::default()
        };

        assert_eq!(sess.process_name(lookup).as_deref(), Some("curl"));
        assert_eq!(sess.process_name(lookup).as_deref(), Some("curl"));
        // A clone of the same connection reuses the answer.
        let mut retargeted = sess.clone();
        assert_eq!(retargeted.process_name(lookup).as_deref(), Some("curl"));
        assert_eq!(calls.get(), 1);

        // Once retargeted to another destination it looks up its own tuple.
        retargeted.destination = "8.8.8.8:53".parse().unwrap();
        assert_eq!(retargeted.process_name(lookup).as_deref(), Some("curl"));
        assert_eq!(calls.get(), 2);
        // The original session still has its cached answer.
        assert_eq!(sess.process_name(lookup).as_deref(), Some("curl"));
        assert_eq!(calls.get(), 2);
    }

    #[test]
    fn missing_process_is_cached_too() {
        use std::cell::Cell;

        let calls = Cell::new(0);
        let lookup = |_: &ProcessKey| {
            calls.set(calls.get() + 1);
            None
        };
        let sess = Session::default();
        assert!(sess.process_name(lookup).is_none());
        assert!(sess.process_name(lookup).is_none());
        assert_eq!(calls.get(), 1);
    }

    #[test]
    fn peek_read_domain_missing_port_is_err() {
        // ATYP=DOMAIN, LEN=3, "abc", no port
        assert!(SocksAddr::peek_read(&[0x03, 3, b'a', b'b', b'c']).is_err());
        // only one byte of port
        assert!(SocksAddr::peek_read(&[0x03, 3, b'a', b'b', b'c', 0]).is_err());
    }

    #[test]
    fn peek_read_domain_ok() {
        let addr =
            SocksAddr::peek_read(&[0x03, 3, b'a', b'b', b'c', 0, 80, 0xff]).unwrap();
        assert_eq!(addr, SocksAddr::Domain("abc".to_owned(), 80));
    }

    #[test]
    fn try_from_slice_domain_truncated_is_err() {
        assert!(SocksAddr::try_from(&[0x03u8][..]).is_err());
        assert!(SocksAddr::try_from(&[0x03u8, 3, b'a', b'b', b'c'][..]).is_err());
        assert!(SocksAddr::try_from(&[0x03u8, 3, b'a', b'b', b'c', 0][..]).is_err());
        let addr =
            SocksAddr::try_from(&[0x03u8, 3, b'a', b'b', b'c', 0, 80][..]).unwrap();
        assert_eq!(addr, SocksAddr::Domain("abc".to_owned(), 80));
    }

    #[test]
    fn socks5_udp_codec_truncated_domain_is_err() {
        use crate::proxy::socks::inbound::Socks5UDPCodec;
        use bytes::BytesMut;
        use tokio_util::codec::Decoder;

        let mut src = BytesMut::from(&[0u8, 0, 0, 0x03, 3, b'a', b'b', b'c'][..]);
        assert!(Socks5UDPCodec.decode(&mut src).is_err());
    }

    #[test]
    fn clone_long_domain_does_not_panic() {
        // Clone used to re-validate through `try_from` and unwrap, which
        // panicked for domains over 255 bytes.
        let addr = SocksAddr::Domain("a".repeat(300), 443);
        assert_eq!(addr.clone(), addr);
    }
}
