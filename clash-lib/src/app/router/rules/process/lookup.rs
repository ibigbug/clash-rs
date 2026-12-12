use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock},
};

use listeners::{Listener, Protocol, SocketState};
use tokio::sync::Mutex;

use crate::{
    app::net::Interface,
    common::singleflight::SingleFlight,
    session::{Network, ProcessInfo},
};

// A missing key has no candidate. A present key with no owner is ambiguous
// and must not fall back to a less specific bind.
type Owners = HashMap<(IpAddr, u16, Protocol), Option<listeners::Process>>;

fn index_sockets(sockets: impl IntoIterator<Item = Listener>) -> Owners {
    let mut owners = Owners::new();
    for row in sockets {
        if row.protocol == Protocol::TCP
            && !matches!(
                row.state,
                SocketState::Established
                    | SocketState::SynSent
                    | SocketState::FinWait1
                    | SocketState::FinWait2
            )
        {
            continue;
        }
        let key = (
            row.socket.ip().to_canonical(),
            row.socket.port(),
            row.protocol,
        );
        owners
            .entry(key)
            .and_modify(|owner| {
                if owner.as_ref().is_some_and(|p| p.pid != row.process.pid) {
                    *owner = None;
                }
            })
            .or_insert(Some(row.process));
    }
    owners
}

static SCAN: Mutex<()> = Mutex::const_new(());
static PENDING: LazyLock<SingleFlight<(), Option<Arc<Owners>>>> =
    LazyLock::new(SingleFlight::default);

async fn socket_table() -> Option<Arc<Owners>> {
    PENDING
        .work((), || async {
            // Queue concurrent lookups for one scan. Close the batch before
            // reading the OS tables: a later socket might not yet be visible.
            let guard = SCAN.lock().await;
            PENDING.clear();
            tokio::task::spawn_blocking(move || {
                let _guard = guard;
                listeners::get_all()
                    .map(|sockets| Arc::new(index_sockets(sockets)))
                    .inspect_err(
                        |err| tracing::debug!(%err, "could not enumerate sockets"),
                    )
                    .ok()
            })
            .await
            .inspect_err(|err| tracing::warn!(%err, "process lookup task failed"))
            .ok()?
        })
        .await
}

/// The client's peer may be a proxy listener, so the proxy target is not
/// part of the socket lookup. A port alone can belong to several processes.
pub(crate) async fn find_process(
    source: SocketAddr,
    network: Network,
) -> Option<ProcessInfo> {
    if source.port() == 0 || source.ip().to_canonical().is_unspecified() {
        return None;
    }
    let protocol = match network {
        Network::Tcp => Protocol::TCP,
        Network::Udp => Protocol::UDP,
    };
    let owners = socket_table().await?;
    let process = socket_owner(source, protocol, &owners).await?;
    Some(ProcessInfo {
        pid: process.pid,
        name: process.name.clone(),
        path: process.path.clone(),
    })
}

async fn socket_owner(
    source: SocketAddr,
    protocol: Protocol,
    owners: &Owners,
) -> Option<&listeners::Process> {
    let ip = source.ip().to_canonical();
    let exact = owners.get(&(ip, source.port(), protocol));
    if protocol != Protocol::UDP {
        return exact?.as_ref();
    }
    let wildcard = match ip {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let Some(wildcard) = owners.get(&(wildcard, source.port(), protocol)) else {
        return exact?.as_ref();
    };
    let owner = wildcard.as_ref()?;
    // Either bind can send from this address, including with SO_REUSEADDR.
    if let Some(exact) = exact {
        return (exact.as_ref()?.pid == owner.pid).then_some(owner);
    }
    // A remote UDP client can share a source port with a local wildcard bind.
    if !ip.is_loopback() {
        tokio::task::spawn_blocking(move || Interface::IpAddr(ip).resolve())
            .await
            .ok()??;
    }
    Some(owner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use listeners::{
        Protocol::{TCP, UDP},
        SocketState::*,
    };

    fn row(
        socket: &str,
        protocol: Protocol,
        state: SocketState,
        pid: u32,
    ) -> Listener {
        Listener {
            socket: socket.parse().unwrap(),
            protocol,
            state,
            process: listeners::Process {
                pid,
                name: "client".into(),
                path: "/bin/client".into(),
            },
        }
    }

    async fn pid(
        source: &str,
        protocol: Protocol,
        sockets: &[Listener],
    ) -> Option<u32> {
        let owners = index_sockets(sockets.iter().cloned());
        socket_owner(source.parse().unwrap(), protocol, &owners)
            .await
            .map(|p| p.pid)
    }

    #[tokio::test]
    async fn queued_lookups_share_a_scan_without_caching_it() {
        let busy = SCAN.lock().await;
        let mut a = std::pin::pin!(socket_table());
        let mut b = std::pin::pin!(socket_table());
        assert!(futures::poll!(&mut a).is_pending());
        assert!(futures::poll!(&mut b).is_pending());
        drop(busy);
        let (a, b) = tokio::join!(a, b);
        let a = a.unwrap();
        assert!(Arc::ptr_eq(&a, &b.unwrap()));
        assert!(!Arc::ptr_eq(&a, &socket_table().await.unwrap()));
    }

    #[tokio::test]
    async fn tcp_uses_the_active_client_endpoint() {
        let src = "127.0.0.1:3000";
        let mut sockets = vec![
            row(src, UDP, Unknown, 1),
            row(src, TCP, Listen, 2),
            row(src, TCP, TimeWait, 3),
            row("127.0.0.2:3000", TCP, Established, 4),
            row("127.0.0.1:3001", TCP, Established, 5),
            row("0.0.0.0:3000", TCP, Established, 6),
        ];
        assert_eq!(pid(src, TCP, &sockets).await, None);
        sockets.push(row("[::ffff:127.0.0.1]:3000", TCP, Established, 7));
        assert_eq!(pid(src, TCP, &sockets).await, Some(7));
        sockets.push(row(src, TCP, Established, 8));
        assert_eq!(pid(src, TCP, &sockets).await, None);
    }

    #[tokio::test]
    async fn tcp_half_closed_clients_keep_their_owner() {
        let src = "127.0.0.1:3000";
        for state in [FinWait1, FinWait2] {
            assert_eq!(pid(src, TCP, &[row(src, TCP, state, 7)]).await, Some(7));
            let shared = [row(src, TCP, state, 7), row(src, TCP, Established, 8)];
            assert_eq!(pid(src, TCP, &shared).await, None);
        }
    }

    #[tokio::test]
    async fn udp_requires_a_unique_owner_across_exact_and_wildcard_binds() {
        let src = "[::ffff:127.0.0.1]:3000";
        let v6 = [row("[::]:3000", UDP, Unknown, 1)];
        assert_eq!(pid("[::1]:3000", UDP, &v6).await, Some(1));
        assert_eq!(pid(src, UDP, &v6).await, None);

        let any = |id| row("0.0.0.0:3000", UDP, Unknown, id);
        let exact = |id| row("127.0.0.1:3000", UDP, Unknown, id);
        assert_eq!(pid("192.0.2.42:3000", UDP, &[any(1)]).await, None);
        assert_eq!(pid(src, UDP, &[any(1)]).await, Some(1));
        assert_eq!(pid(src, UDP, &[exact(1)]).await, Some(1));
        assert_eq!(pid(src, UDP, &[any(1), exact(1)]).await, Some(1));
        assert_eq!(pid(src, UDP, &[any(1), exact(2)]).await, None);
        assert_eq!(pid(src, UDP, &[exact(2), any(1)]).await, None);
        assert_eq!(pid(src, UDP, &[any(1), any(2), exact(2)]).await, None);
        assert_eq!(pid(src, UDP, &[exact(1), exact(2), any(2)]).await, None);
    }
}
