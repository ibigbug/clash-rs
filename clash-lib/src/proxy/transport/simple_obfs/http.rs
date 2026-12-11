use async_trait::async_trait;
use base64::Engine;
use bytes::{BufMut, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::proxy::{AnyStream, transport::Transport};

const MAX_RESPONSE_HEADER: usize = 64 * 1024;

pub struct Client {
    host: String,
    port: u16,
}

impl Client {
    pub fn new(host: String, port: u16) -> Self {
        Self { host, port }
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        Ok(HTTPObfs::new(stream, self.host.clone(), self.port).into())
    }
}

pub struct HTTPObfs {
    inner: AnyStream,
    host: String,
    port: u16,

    first_request: bool,
    first_response: bool,
    // write-side: in-flight HTTP-wrapped buffer and how many source bytes it
    // represents (> 0 while a first-request chunk is being drained)
    write_buf: Vec<u8>,
    write_pos: usize,
    write_committed: usize,
    // read-side: accumulates response bytes until \r\n\r\n is located
    read_buf: BytesMut,
}

/// Drain `this.write_buf[this.write_pos..]` into the inner stream, advancing
/// `this.write_pos` with each partial write.  Returns `Poll::Ready(Ok(()))`
/// once all bytes have been sent.
fn drain_write_buf(
    this: &mut HTTPObfs,
    cx: &mut Context<'_>,
) -> Poll<io::Result<()>> {
    while this.write_pos < this.write_buf.len() {
        let n = ready!(
            Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_buf[this.write_pos..])
        )?;
        if n == 0 {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
        }
        this.write_pos += n;
    }
    Poll::Ready(Ok(()))
}

impl AsyncWrite for HTTPObfs {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let this = self.get_mut();

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // If a previous first-request chunk is still being drained, finish it
        // before accepting new data.  The caller will supply the same `buf`
        // again (AsyncWrite contract), so returning `Ok(write_committed)` is
        // correct: it tells the caller those source bytes were consumed.
        if this.write_committed > 0 {
            ready!(drain_write_buf(this, cx))?;
            let committed = this.write_committed;
            this.write_committed = 0;
            return Poll::Ready(Ok(committed));
        }

        if this.first_request {
            // Build the HTTP upgrade request: headers + payload in one buffer.
            let rand_bytes = rand::random::<[u8; 16]>();
            let mut buffer = Vec::new();
            buffer.put_slice(b"GET / HTTP/1.1\r\n");
            buffer.put_slice(
                format!(
                    "Host: {}\r\n",
                    if this.port != 80 {
                        format!("{}:{}", this.host, this.port)
                    } else {
                        this.host.clone()
                    }
                )
                .as_bytes(),
            );
            buffer.put_slice(
                format!(
                    "User-Agent: curl/7.{}.{}\r\n",
                    rand::random_range(0..54),
                    rand::random_range(0..2),
                )
                .as_bytes(),
            );
            buffer.put_slice(b"Upgrade: websocket\r\n");
            buffer.put_slice(b"Connection: Upgrade\r\n");
            buffer.put_slice(
                format!(
                    "Sec-WebSocket-Key: {}\r\n",
                    base64::engine::general_purpose::STANDARD.encode(rand_bytes)
                )
                .as_bytes(),
            );
            buffer
                .put_slice(format!("Content-Length: {}\r\n", buf.len()).as_bytes());
            buffer.put_slice(b"\r\n");
            buffer.put_slice(buf);

            let n = buf.len(); // source bytes consumed (payload only)
            this.first_request = false;
            this.write_buf = buffer;
            this.write_pos = 0;
            this.write_committed = n;

            // Attempt to drain synchronously; if Pending, write_buf/write_pos
            // and write_committed survive in the struct for the next poll.
            ready!(drain_write_buf(this, cx))?;
            this.write_committed = 0;
            Poll::Ready(Ok(n))
        } else {
            // Subsequent writes: forward directly, no buffering needed.
            Pin::new(&mut this.inner).poll_write(cx, buf)
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        // Drain any in-flight first-request write before flushing.
        ready!(drain_write_buf(this, cx))?;
        this.write_committed = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let this = self.get_mut();
        // Drain any in-flight first-request write before shutting down.
        ready!(drain_write_buf(this, cx))?;
        this.write_committed = 0;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for HTTPObfs {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();

        // Accumulate the response until the header terminator, then drop it.
        while this.first_response {
            let mut tmp = [0u8; 4096];
            let mut tmp_buf = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut tmp_buf))?;
            let filled = tmp_buf.filled();
            if filled.is_empty() {
                // peer closed before sending the header
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            // rescan only the tail that can complete a new match
            let from = this.read_buf.len().saturating_sub(3);
            this.read_buf.put_slice(filled);
            if let Some(idx) = this.read_buf[from..]
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
            {
                this.first_response = false;
                let _ = this.read_buf.split_to(from + idx + 4);
            } else if this.read_buf.len() > MAX_RESPONSE_HEADER {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "obfs http response header too large",
                )));
            }
        }

        // Body bytes that came with the header; with none, read on rather
        // than returning an empty (EOF-looking) read.
        if !this.read_buf.is_empty() {
            let n = buf.remaining().min(this.read_buf.len());
            buf.put_slice(&this.read_buf.split_to(n));
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl HTTPObfs {
    pub fn new(inner: AnyStream, host: String, port: u16) -> Self {
        Self {
            inner,
            host,
            port,

            first_request: true,
            first_response: true,
            write_buf: Vec::new(),
            write_pos: 0,
            write_committed: 0,
            read_buf: BytesMut::new(),
        }
    }
}

impl From<HTTPObfs> for AnyStream {
    fn from(obfs: HTTPObfs) -> Self {
        Box::new(obfs)
    }
}

impl crate::proxy::ProxyStream for HTTPObfs {}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    async fn header_without_body_is_not_eof() {
        let (a, mut b) = tokio::io::duplex(4096);
        let mut obfs = HTTPObfs::new(Box::new(a), "example.com".into(), 80);
        b.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            b.write_all(b"body").await.unwrap();
            b
        });
        let mut mem = [0u8; 16];
        let n = obfs.read(&mut mem).await.unwrap();
        assert_eq!(&mem[..n], b"body");
        drop(writer.await.unwrap());
        assert_eq!(obfs.read(&mut mem).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn header_split_across_reads() {
        let (a, mut b) = tokio::io::duplex(4096);
        let mut obfs = HTTPObfs::new(Box::new(a), "example.com".into(), 80);
        let writer = tokio::spawn(async move {
            for part in [&b"HTTP/1.1 101 OK\r\n\r"[..], b"\nda", b"ta"] {
                b.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
        });
        let mut out = Vec::new();
        let mut mem = [0u8; 16];
        writer.await.unwrap();
        loop {
            let n = obfs.read(&mut mem).await.unwrap();
            if n == 0 {
                break;
            }
            out.extend_from_slice(&mem[..n]);
        }
        assert_eq!(out, b"data");
    }
}
