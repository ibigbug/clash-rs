use crate::{app::dns::ThreadSafeDNSResolver, proxy::dns_hijack::exchange};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub(super) async fn serve_tcp(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    resolver: &ThreadSafeDNSResolver,
) -> io::Result<()> {
    loop {
        let query =
            tokio::time::timeout(watfaq_dns::DEFAULT_DNS_SERVER_TIMEOUT, async {
                let len = stream.read_u16().await?;
                let mut query = vec![0; usize::from(len)];
                stream.read_exact(&mut query).await?;
                Ok::<_, io::Error>(query)
            })
            .await??;
        let response = exchange(resolver, &query).await?;
        stream
            .write_u16(u16::try_from(response.len()).map_err(io::Error::other)?)
            .await?;
        stream.write_all(&response).await?;
        stream.flush().await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::dns::MockClashResolver;
    use std::sync::Arc;

    #[tokio::test]
    async fn incomplete_frame_times_out() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_u16(12).await.unwrap();
        let resolver: ThreadSafeDNSResolver = Arc::new(MockClashResolver::new());
        let result = tokio::time::timeout(
            watfaq_dns::DEFAULT_DNS_SERVER_TIMEOUT
                + std::time::Duration::from_secs(2),
            serve_tcp(server, &resolver),
        )
        .await;
        assert_eq!(result.unwrap().unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
