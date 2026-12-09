use super::*;
use crate::{
    app::{
        dns::MockClashResolver,
        net::{DefaultRoutes, OutboundBinding, temporary_ipv6_default_route},
    },
    config::internal::proxy::OutboundHysteria2,
    proxy::hysteria2::Handler,
};
use std::{
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn serve_echo(endpoint: Endpoint, password: String) {
    while let Some(incoming) = endpoint.accept().await {
        let password = password.clone();
        tokio::spawn(async move {
            let conn = incoming.await.unwrap();
            let (_, _guard) = authenticate(&conn, &build_user_map(&[], &password))
                .await
                .unwrap();
            while let Ok((tx, rx)) = conn.accept_bi().await {
                tokio::spawn(async move {
                    let mut request = FramedRead::new(rx, Hy2TcpReqCodec);
                    request.next().await.unwrap().unwrap();
                    let mut reply = FramedWrite::new(tx, Hy2TcpRespEncoder);
                    reply.send(Hy2TcpResp::ok()).await.unwrap();
                    tokio::io::copy(
                        &mut request.into_inner(),
                        &mut reply.into_inner(),
                    )
                    .await
                    .unwrap();
                });
            }
        });
    }
}

#[tokio::test]
#[ignore = "changes the default route; run in an IPv4-routed Windows guest with a \
            local IPv6 address"]
async fn hysteria2_replaces_connection_and_keeps_established_stream()
-> anyhow::Result<()> {
    crate::setup_default_crypto_provider();
    let mut rx = DefaultRoutes::watch(Default::default())?;
    let initial = rx.borrow().clone();
    let iface = initial.ipv4.as_ref().unwrap();
    assert!(initial.ipv6.is_none());
    let address = IpAddr::V6(iface.addr_v6.unwrap());
    let timeout = Duration::from_secs(15);
    let added = temporary_ipv6_default_route(iface.index);
    drop(tokio::time::timeout(timeout, rx.wait_for(|r| r.ipv6.is_some())).await??);

    let endpoint =
        Endpoint::server(build_quic_server_config(None, None)?, "[::]:0".parse()?)?;
    let port = endpoint.local_addr()?.port();
    let password = uuid::Uuid::new_v4().to_string();
    let config: OutboundHysteria2 = serde_json::from_value(serde_json::json!({
        "name": "test", "server": "peer.test", "port": port, "password": password, "skip-cert-verify": true
    }))?;
    let handler = Handler::try_from(config)?;
    tokio::spawn(serve_echo(endpoint, password));
    let mut resolver = MockClashResolver::new();
    let mut sequence = mockall::Sequence::new();
    // After the route disappears, the replacement can still reach the server on
    // loopback.
    for ip in [address, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
        resolver
            .expect_resolve()
            .once()
            .in_sequence(&mut sequence)
            .returning(move |_, _| Ok(Some(ip)));
    }
    let resolver: crate::app::dns::ThreadSafeDNSResolver = Arc::new(resolver);
    let sess = Session {
        iface: Some(OutboundBinding::FollowDefaultRoute(rx.clone())),
        destination: "echo.test:80".parse()?,
        ..Default::default()
    };
    let connect = || handler.new_authed_connection(&sess, resolver.clone());
    tokio::time::timeout(timeout, async {
        let first = connect().await?;
        assert!(Arc::ptr_eq(&first, &connect().await?));
        let stream = first.connect_tcp(&sess).await?;
        let old = Arc::downgrade(&first);
        drop(first);
        drop(added);
        drop(rx.wait_for(|r| r.ipv6.is_none()).await?);
        let replacement = connect().await?;
        assert!(!Arc::ptr_eq(&old.upgrade().unwrap(), &replacement));
        assert!(Arc::ptr_eq(&replacement, &connect().await?));
        for mut stream in [replacement.connect_tcp(&sess).await?, stream] {
            stream.write_all(b"echo").await?;
            let mut buf = [0; 4];
            stream.read_exact(&mut buf).await?;
            assert_eq!(&buf, b"echo");
        }
        assert!(old.upgrade().is_none());
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}
