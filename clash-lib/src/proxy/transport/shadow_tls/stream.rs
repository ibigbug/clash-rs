use bytes::{BufMut, BytesMut};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{prelude::*, utils::*};
use crate::common::io::chunked::{ChunkDecoder, ChunkEncoder, ChunkedStream, Frame};

/// Largest TLS record body (TLSPlaintext limit).
const MAX_RECORD_BODY: usize = 1 << 14;

#[derive(Clone, Debug)]
pub struct Certs {
    pub(crate) server_random: [u8; TLS_RANDOM_SIZE],
    pub(crate) hmac: Hmac,
    pub(crate) key: Vec<u8>,
}

fn record_body_len(header: &[u8]) -> usize {
    u16::from_be_bytes([header[3], header[4]]) as usize
}

/// Handshake phase: hands rustls one record per read, picking up the server
/// random and unwrapping records the shadow-tls server signed.
pub struct HandshakeCodec {
    password: String,
    certs: Option<Certs>,
    authorized: bool,
    tls13: bool,
}

impl ChunkDecoder for HandshakeCodec {
    fn header_len(&self) -> usize {
        TLS_HEADER_SIZE
    }

    fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
        Ok(record_body_len(header))
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        let all = 0..frame.len();
        let (header, body) = frame.split_at_mut(TLS_HEADER_SIZE);
        match header[0] {
            HANDSHAKE
                if body.len() > SERVER_RANDOM_OFFSET + TLS_RANDOM_SIZE
                    && body[0] == SERVER_HELLO =>
            {
                let mut server_random = [0; TLS_RANDOM_SIZE];
                server_random.copy_from_slice(
                    &body[SERVER_RANDOM_OFFSET
                        ..SERVER_RANDOM_OFFSET + TLS_RANDOM_SIZE],
                );
                let hmac = Hmac::new(&self.password, (&server_random, &[]));
                let key = kdf(&self.password, &server_random);
                self.certs = Some(Certs {
                    server_random,
                    hmac,
                    key,
                });
                self.tls13 = support_tls13(body);
            }
            APPLICATION_DATA => {
                self.authorized = false;
                if body.len() > HMAC_SIZE
                    && let Some(Certs { hmac, key, .. }) = self.certs.as_mut()
                {
                    hmac.update(&body[HMAC_SIZE..]);
                    if hmac.finalize() == body[0..HMAC_SIZE] {
                        xor_slice(&mut body[HMAC_SIZE..], key);
                        let len = (body.len() - HMAC_SIZE) as u16;
                        header[3..5].copy_from_slice(&len.to_be_bytes());
                        // move the header up over the HMAC
                        frame.copy_within(0..TLS_HEADER_SIZE, HMAC_SIZE);
                        self.authorized = true;
                        return Ok(Frame::Data(HMAC_SIZE..all.end));
                    }
                    tracing::debug!("shadowtls verification failed");
                }
            }
            _ => {}
        }
        Ok(Frame::Data(all))
    }

    fn frame_per_read(&self) -> bool {
        // rustls must not buffer records past the handshake
        true
    }
}

/// Raw stream seen by rustls during the shadow-tls handshake; writes pass
/// through untouched.
pub struct ProxyTlsStream<S>(ChunkedStream<S, HandshakeCodec>);

impl<S> ProxyTlsStream<S> {
    pub fn new(raw: S, password: &str) -> Self {
        Self(ChunkedStream::new(
            raw,
            HandshakeCodec {
                password: password.to_string(),
                certs: None,
                authorized: false,
                tls13: false,
            },
        ))
    }

    #[inline(always)]
    pub fn authorized(&self) -> bool {
        self.0.codec().authorized
    }

    #[inline(always)]
    pub fn state(&self) -> &Option<Certs> {
        &self.0.codec().certs
    }

    #[allow(dead_code)]
    pub fn tls13(&self) -> bool {
        self.0.codec().tls13
    }

    /// Stop unwrapping records; the stream becomes a plain wrapper.
    pub fn set_fake_request(&mut self) {
        self.0.set_passthrough();
    }

    /// The raw stream and bytes read from it past the last record.
    pub fn into_parts(self) -> (S, BytesMut) {
        self.0.into_parts()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for ProxyTlsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ProxyTlsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.0.get_mut()).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.0.get_mut()).poll_shutdown(cx)
    }
}

/// Data phase: every record carries a 4-byte HMAC chained over the stream.
#[derive(Debug)]
pub struct VerifiedCodec {
    client_cert: Hmac,
    server_cert: Hmac,
    nop_cert: Option<Hmac>,
}

pub type VerifiedStream<S> = ChunkedStream<S, VerifiedCodec>;

pub(crate) fn verified_stream<S>(
    raw: S,
    leftover: BytesMut,
    client_cert: Hmac,
    server_cert: Hmac,
    nop_cert: Option<Hmac>,
) -> VerifiedStream<S> {
    ChunkedStream::with_read_buf(
        raw,
        VerifiedCodec {
            client_cert,
            server_cert,
            nop_cert,
        },
        leftover,
    )
}

impl ChunkDecoder for VerifiedCodec {
    fn header_len(&self) -> usize {
        TLS_HEADER_SIZE
    }

    fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
        Ok(record_body_len(header))
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        let (header, data) = frame.split_at_mut(TLS_HEADER_SIZE);
        if header[0] != APPLICATION_DATA {
            // handshake, alert, ccs: unexpected after verification, skip
            return Ok(Frame::Data(0..0));
        }
        // leftover records of the handshake server
        if let Some(nop_cert) = self.nop_cert.as_mut() {
            if verify_appdata(header, data, nop_cert, false) {
                return Ok(Frame::Data(0..0));
            }
            self.nop_cert = None;
        }
        if verify_appdata(header, data, &mut self.server_cert, true) {
            Ok(Frame::Data(TLS_HMAC_HEADER_SIZE..frame.len()))
        } else {
            tracing::error!("shadowtls appdata verify failed");
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "appdata verify failed",
            ))
        }
    }
}

impl ChunkEncoder for VerifiedCodec {
    fn max_payload(&self) -> usize {
        MAX_RECORD_BODY - HMAC_SIZE
    }

    fn encode(&mut self, payload: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        self.client_cert.update(payload);
        let hmac = self.client_cert.finalize();
        self.client_cert.update(&hmac);

        dst.reserve(TLS_HMAC_HEADER_SIZE + payload.len());
        dst.put_slice(&[APPLICATION_DATA, TLS_MAJOR, TLS_MINOR.0]);
        dst.put_u16((payload.len() + HMAC_SIZE) as u16);
        dst.put_slice(&hmac);
        dst.put_slice(payload);
        Ok(())
    }
}

fn verify_appdata(
    header: &[u8],
    data: &mut [u8],
    hmac: &mut Hmac,
    sep: bool,
) -> bool {
    if header[1] != TLS_MAJOR || header[2] != TLS_MINOR.0 {
        return false;
    }
    // The record length comes from the peer; a record too short to carry
    // the HMAC can't be ours.
    if data.len() < HMAC_SIZE {
        return false;
    }
    hmac.update(&data[HMAC_SIZE..]);
    let hmac_real = hmac.finalize();
    if sep {
        hmac.update(&hmac_real);
    }
    data[0..HMAC_SIZE] == hmac_real
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_appdata_rejects_short_record() {
        // An APPLICATION_DATA record shorter than the HMAC used to panic on
        // the slice index.
        let header = [APPLICATION_DATA, TLS_MAJOR, TLS_MINOR.0, 0, 0];
        let mut hmac = Hmac::new("password", (&[], &[]));
        for len in 0..HMAC_SIZE {
            let mut data = vec![0u8; len];
            assert!(!verify_appdata(&header, &mut data, &mut hmac, false));
        }
    }

    fn cert() -> Hmac {
        Hmac::new("password", (&[9u8; TLS_RANDOM_SIZE], b"C"))
    }

    #[tokio::test]
    async fn large_writes_split_into_tls_records() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let data: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
        let (a, b) = tokio::io::duplex(1 << 20);
        let mut w = verified_stream(a, BytesMut::new(), cert(), cert(), None);
        w.write_all(&data).await.unwrap();
        w.shutdown().await.unwrap();

        let (mut raw, _) = w.into_parts();
        drop(raw.shutdown().await);
        let mut wire = Vec::new();
        let mut b = b;
        b.read_to_end(&mut wire).await.unwrap();
        let mut off = 0;
        while off < wire.len() {
            let len = u16::from_be_bytes([wire[off + 3], wire[off + 4]]) as usize;
            assert_eq!(wire[off], APPLICATION_DATA);
            assert!(len <= MAX_RECORD_BODY);
            off += TLS_HEADER_SIZE + len;
        }
        assert_eq!(off, wire.len());

        // the peer verifies with the same chained HMAC
        use std::io::Cursor;
        let mut r = verified_stream(
            Cursor::new(wire),
            BytesMut::new(),
            cert(),
            cert(),
            None,
        );
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn handshake_codec_unwraps_signed_record() {
        let server_random = [5u8; TLS_RANDOM_SIZE];
        let mut codec = HandshakeCodec {
            password: "password".into(),
            certs: Some(Certs {
                server_random,
                hmac: Hmac::new("password", (&server_random, &[])),
                key: kdf("password", &server_random),
            }),
            authorized: false,
            tls13: false,
        };
        let plain = b"encrypted handshake";
        let mut body = plain.to_vec();
        xor_slice(&mut body, &kdf("password", &server_random));
        let mut hmac = Hmac::new("password", (&server_random, &[]));
        hmac.update(&body);
        let mut frame = vec![APPLICATION_DATA, TLS_MAJOR, TLS_MINOR.0];
        frame.extend_from_slice(&((body.len() + HMAC_SIZE) as u16).to_be_bytes());
        frame.extend_from_slice(&hmac.finalize());
        frame.extend_from_slice(&body);

        let Frame::Data(r) = codec.decode(&mut frame).unwrap() else {
            panic!("expected data");
        };
        assert!(codec.authorized);
        let out = &frame[r];
        assert_eq!(out[0], APPLICATION_DATA);
        assert_eq!(u16::from_be_bytes([out[3], out[4]]) as usize, plain.len());
        assert_eq!(&out[TLS_HEADER_SIZE..], plain);
    }

    /// A ServerHello record, then one record signed by the shadow-tls server.
    fn handshake_wire(server_random: [u8; TLS_RANDOM_SIZE]) -> Vec<u8> {
        let mut hello = vec![SERVER_HELLO, 0, 0, 0, 3, 3];
        hello.extend_from_slice(&server_random);
        hello.extend_from_slice(&[0u8; 8]);
        let mut wire = vec![HANDSHAKE, TLS_MAJOR, TLS_MINOR.0];
        wire.extend_from_slice(&(hello.len() as u16).to_be_bytes());
        wire.extend_from_slice(&hello);

        let mut body = b"finished".to_vec();
        xor_slice(&mut body, &kdf("password", &server_random));
        let mut hmac = Hmac::new("password", (&server_random, &[]));
        hmac.update(&body);
        wire.extend_from_slice(&[APPLICATION_DATA, TLS_MAJOR, TLS_MINOR.0]);
        wire.extend_from_slice(&((body.len() + HMAC_SIZE) as u16).to_be_bytes());
        wire.extend_from_slice(&hmac.finalize());
        wire.extend_from_slice(&body);
        wire
    }

    #[tokio::test]
    async fn bytes_read_past_handshake_reach_verified_stream() {
        use crate::common::io::chunked::tests::{Scripted, Step};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server_random = [5u8; TLS_RANDOM_SIZE];
        let mut wire = handshake_wire(server_random);
        // data records the server sent right after the handshake
        let mut enc = verified_stream(
            Scripted::new(vec![]),
            BytesMut::new(),
            cert(),
            cert(),
            None,
        );
        enc.write_all(b"first").await.unwrap();
        enc.write_all(b"second").await.unwrap();
        enc.flush().await.unwrap();
        wire.extend_from_slice(&enc.get_mut().written);

        let mut hs =
            ProxyTlsStream::new(Scripted::new(vec![Step::Data(wire)]), "password");
        let mut mem = [0u8; 1024];
        let n = hs.read(&mut mem).await.unwrap();
        assert_eq!(mem[0], HANDSHAKE);
        assert!(hs.state().is_some());
        let n2 = hs.read(&mut mem[n..]).await.unwrap();
        assert!(hs.authorized());
        assert_eq!(&mem[n + TLS_HEADER_SIZE..n + n2], b"finished");

        let (raw, leftover) = hs.into_parts();
        let mut data = verified_stream(raw, leftover, cert(), cert(), None);
        let mut out = Vec::new();
        data.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"firstsecond");
    }

    #[tokio::test]
    async fn fake_request_returns_buffered_bytes_raw() {
        use crate::common::io::chunked::tests::{Scripted, Step};
        use tokio::io::AsyncReadExt;

        let server_random = [5u8; TLS_RANDOM_SIZE];
        let wire = handshake_wire(server_random);
        let hello_len =
            TLS_HEADER_SIZE + u16::from_be_bytes([wire[3], wire[4]]) as usize;
        let mut hs = ProxyTlsStream::new(
            Scripted::new(vec![Step::Data(wire.clone())]),
            "password",
        );
        let mut mem = [0u8; 1024];
        assert_eq!(hs.read(&mut mem).await.unwrap(), hello_len);
        hs.set_fake_request();
        let mut out = Vec::new();
        hs.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, &wire[hello_len..]);
    }
}
