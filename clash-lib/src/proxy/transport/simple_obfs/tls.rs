// a rust implementation of https://github.com/shadowsocks/simple-obfs

use async_trait::async_trait;
use byteorder::{BigEndian, ByteOrder};
use bytes::{BufMut, BytesMut};
use chrono::Utc;
use std::io;

use crate::{
    common::io::chunked::{ChunkDecoder, ChunkEncoder, ChunkedStream, Frame},
    proxy::{AnyStream, transport::Transport},
};

const CHUNK_SIZE: usize = 1 << 14; // 16 KiB
/// Payload carried in the ClientHello's session ticket. simple-obfs's server
/// buffers the whole ClientHello in 16 KiB before parsing it, so a full
/// `CHUNK_SIZE` ticket plus the hello itself doesn't fit and the data gets
/// mangled. Match its reference client (`obfs-local`), which sends 2 KiB.
const FIRST_CHUNK_SIZE: usize = 2048;

pub struct Client {
    server: String,
}

impl Client {
    pub fn new(server: String) -> Self {
        Self { server }
    }
}

#[async_trait]
impl Transport for Client {
    async fn proxy_stream(&self, stream: AnyStream) -> std::io::Result<AnyStream> {
        Ok(Box::new(new_tls_obfs(stream, self.server.clone())))
    }
}

// Read framing: the first server response starts with a 105-byte preamble
// (ServerHello 96 B + ChangeCipherSpec 6 B + record type/version 3 B), every
// later record with 3 bytes of type/version; each is followed by a 2-byte
// length and that many payload bytes.
const FIRST_SKIP: usize = 105;
const RECORD_SKIP: usize = 3;

pub struct TlsObfsCodec {
    server: String,
    first_request: bool,
    first_response: bool,
}

pub type TLSObfs = ChunkedStream<AnyStream, TlsObfsCodec>;

impl ChunkDecoder for TlsObfsCodec {
    fn header_len(&self) -> usize {
        let skip = if self.first_response {
            FIRST_SKIP
        } else {
            RECORD_SKIP
        };
        skip + 2
    }

    fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
        Ok(BigEndian::read_u16(&header[header.len() - 2..]) as usize)
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        let start = self.header_len();
        self.first_response = false;
        Ok(Frame::Data(start..frame.len()))
    }

    // the server must answer with the ServerHello preamble first
    fn eof_ok(&self) -> bool {
        !self.first_response
    }
}

impl ChunkEncoder for TlsObfsCodec {
    fn max_payload(&self) -> usize {
        if self.first_request {
            FIRST_CHUNK_SIZE
        } else {
            CHUNK_SIZE
        }
    }

    fn encode(&mut self, payload: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        if self.first_request {
            self.first_request = false;
            put_client_hello(dst, payload, &self.server);
        } else {
            dst.reserve(5 + payload.len());
            dst.put_slice(&[0x17, 0x03, 0x03]);
            dst.put_u16(payload.len() as u16);
            dst.put_slice(payload);
        }
        Ok(())
    }
}

fn put_client_hello(buf: &mut BytesMut, data: &[u8], server: &str) {
    let random_bytes = rand::random::<[u8; 28]>();
    let session_id = rand::random::<[u8; 32]>();

    // handshake, TLS 1.0 version, length
    buf.put_u8(22);
    buf.put_slice(&[0x03, 0x01]);
    let length: u16 = (212 + data.len() + server.len()) as u16;
    buf.put_u8((length >> 8) as u8);
    buf.put_u8((length & 0xff) as u8);

    // clientHello, length, TLS 1.2 version
    buf.put_u8(1);
    buf.put_u8(0);
    buf.put_u16((208 + data.len() + server.len()) as u16);
    buf.put_slice(&[0x03, 0x03]);

    // random with timestamp, sid len, sid
    buf.put_u32(Utc::now().timestamp() as u32);
    buf.put_slice(&random_bytes);
    buf.put_u8(32);
    buf.put_slice(&session_id);

    // cipher suites
    buf.put_slice(&[0x00, 0x38]);
    buf.put_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa,
        0xc0, 0x2b, 0xc0, 0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b,
        0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67, 0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39,
        0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00, 0x9c, 0x00, 0x3d,
        0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);

    // compression
    buf.put_slice(&[0x01, 0x00]);

    // extension length
    buf.put_u16((79 + data.len() + server.len()) as u16);

    // session ticket
    buf.put_slice(&[0x00, 0x23]);
    buf.put_u16(data.len() as u16);
    buf.put_slice(data);

    // server name
    buf.put_slice(&[0x00, 0x00]);
    buf.put_u16((server.len() + 5) as u16);
    buf.put_u16((server.len() + 3) as u16);
    buf.put_u8(0);
    buf.put_u16(server.len() as u16);
    buf.put_slice(server.as_bytes());

    // ec_point
    buf.put_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);

    // groups
    buf.put_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19,
        0x00, 0x18,
    ]);

    // signature
    buf.put_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03,
        0x05, 0x01, 0x05, 0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03,
        0x03, 0x01, 0x03, 0x02, 0x03, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);

    // encrypt then mac
    buf.put_slice(&[0x00, 0x16, 0x00, 0x00]);

    // extended master secret
    buf.put_slice(&[0x00, 0x17, 0x00, 0x00]);
}

fn new_tls_obfs(inner: AnyStream, server: String) -> TLSObfs {
    ChunkedStream::new(
        inner,
        TlsObfsCodec {
            server,
            first_request: true,
            first_response: true,
        },
    )
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::common::io::chunked::tests::Scripted;

    fn record(skip: usize, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0x17u8; skip];
        v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    fn codec() -> TlsObfsCodec {
        TlsObfsCodec {
            server: "example.com".into(),
            first_request: true,
            first_response: true,
        }
    }

    #[tokio::test]
    async fn reads_records_split_anywhere() {
        let mut wire = record(FIRST_SKIP, b"first");
        wire.extend(record(RECORD_SKIP, b""));
        wire.extend(record(RECORD_SKIP, b"second"));
        for piece in [1usize, 2, 3, 50, 107, 1000] {
            let mut s = ChunkedStream::new(Scripted::pieces(&wire, piece), codec());
            let mut out = Vec::new();
            // EOF right after a record is a clean EOF
            s.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"firstsecond", "piece {piece}");
        }
        let mut s = ChunkedStream::new(
            Scripted::pieces(&wire[..wire.len() - 1], 1000),
            codec(),
        );
        let mut out = Vec::new();
        let err = s.read_to_end(&mut out).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn eof_before_preamble_is_error() {
        let mut s = ChunkedStream::new(Scripted::new(vec![]), codec());
        let err = s.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn writes_hello_then_records() {
        let data = vec![1u8; FIRST_CHUNK_SIZE + CHUNK_SIZE + 10];
        let mut s = ChunkedStream::new(Scripted::new(vec![]), codec());
        s.write_all(&data).await.unwrap();
        s.flush().await.unwrap();
        let wire = &s.get_mut().written;
        assert_eq!(wire[0], 22);
        let hello_len = 5 + u16::from_be_bytes([wire[3], wire[4]]) as usize;
        let mut off = hello_len;
        let mut sizes = Vec::new();
        while off < wire.len() {
            assert_eq!(&wire[off..off + 3], &[0x17, 0x03, 0x03]);
            let len = u16::from_be_bytes([wire[off + 3], wire[off + 4]]) as usize;
            sizes.push(len);
            off += 5 + len;
        }
        assert_eq!(sizes, vec![CHUNK_SIZE, 10]);
    }
}
