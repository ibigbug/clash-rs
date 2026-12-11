use std::{io, time::SystemTime};

use bytes::{BufMut, BytesMut};
use md5::Md5;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{
    common::{
        crypto::{self, AeadAlgorithm},
        errors::map_io_error,
        io::chunked::{ChunkDecoder, ChunkEncoder, ChunkedStream, Frame},
        utils,
    },
    proxy::vmess::vmess_impl::MAX_CHUNK_SIZE,
    session::SocksAddr,
};

use super::{
    CHUNK_SIZE, COMMAND_TCP, COMMAND_UDP, OPTION_CHUNK_STREAM, SECURITY_AES_128_GCM,
    SECURITY_CHACHA20_POLY1305, SECURITY_NONE, Security, VERSION,
    cipher::AeadCipher,
    header,
    kdf::{
        self, KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
        KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
        KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
    },
    user::ID,
};

pub type VmessStream<S> = ChunkedStream<S, VmessCodec>;

/// Encrypted response-header length: u16 plus the GCM tag.
const AEAD_RESP_LEN_SIZE: usize = 18;
const GCM_TAG_SIZE: usize = 16;

enum ReadPhase {
    /// Legacy (non-AEAD) 4-byte response header.
    LegacyHeader,
    /// AEAD response header: encrypted length, then encrypted header.
    AeadHeader,
    Body,
}

/// VMess body framing: `[len: u16][AEAD(payload)]`, preceded on the read
/// side by the response header.
pub struct VmessCodec {
    read_cipher: Option<AeadCipher>,
    write_cipher: Option<AeadCipher>,
    phase: ReadPhase,
    resp_body_key: Vec<u8>,
    resp_body_iv: Vec<u8>,
    resp_v: u8,
    is_udp: bool,
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl VmessCodec {
    fn check_resp_header(&self, h: &[u8]) -> io::Result<()> {
        if h.len() < 4 {
            return Err(invalid("invalid response - header too short"));
        }
        if h[0] != self.resp_v {
            return Err(invalid("invalid response - version mismatch"));
        }
        if h[2] != 0 {
            return Err(invalid("invalid response - dynamic port not supported"));
        }
        Ok(())
    }

    fn overhead(&self, c: &Option<AeadCipher>) -> usize {
        c.as_ref().map_or(0, |c| c.overhead_len())
    }
}

impl ChunkDecoder for VmessCodec {
    fn header_len(&self) -> usize {
        match self.phase {
            ReadPhase::LegacyHeader => 4,
            ReadPhase::AeadHeader => AEAD_RESP_LEN_SIZE,
            ReadPhase::Body => 2,
        }
    }

    fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
        match self.phase {
            ReadPhase::LegacyHeader => Ok(0),
            ReadPhase::AeadHeader => {
                let key = &kdf::vmess_kdf_1_one_shot(
                    &self.resp_body_key,
                    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
                )[..16];
                let iv = &kdf::vmess_kdf_1_one_shot(
                    &self.resp_body_iv,
                    KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
                )[..12];
                let len = crypto::aes_gcm_decrypt(key, iv, header, None)
                    .map_err(map_io_error)?;
                if len.len() < 2 {
                    return Err(invalid("invalid response header length"));
                }
                Ok(u16::from_be_bytes([len[0], len[1]]) as usize + GCM_TAG_SIZE)
            }
            ReadPhase::Body => {
                let len = u16::from_be_bytes([header[0], header[1]]) as usize;
                if len > MAX_CHUNK_SIZE {
                    return Err(invalid("invalid response - chunk size too large"));
                }
                // The length is plaintext and unauthenticated; a chunk must at
                // least hold the AEAD tag.
                if len < self.overhead(&self.read_cipher) {
                    return Err(invalid(
                        "invalid response - chunk size smaller than tag",
                    ));
                }
                Ok(len)
            }
        }
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        match self.phase {
            ReadPhase::LegacyHeader => {
                crypto::aes_cfb_decrypt(
                    &self.resp_body_key,
                    &self.resp_body_iv,
                    frame,
                )
                .map_err(map_io_error)?;
                self.check_resp_header(frame)?;
                self.phase = ReadPhase::Body;
                Ok(Frame::Data(0..0))
            }
            ReadPhase::AeadHeader => {
                let key = &kdf::vmess_kdf_1_one_shot(
                    &self.resp_body_key,
                    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
                )[..16];
                let iv = &kdf::vmess_kdf_1_one_shot(
                    &self.resp_body_iv,
                    KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
                )[..12];
                let h = crypto::aes_gcm_decrypt(
                    key,
                    iv,
                    &frame[AEAD_RESP_LEN_SIZE..],
                    None,
                )
                .map_err(map_io_error)?;
                self.check_resp_header(&h)?;
                self.phase = ReadPhase::Body;
                Ok(Frame::Data(0..0))
            }
            ReadPhase::Body => {
                let overhead = self.overhead(&self.read_cipher);
                if let Some(cipher) = self.read_cipher.as_mut() {
                    cipher.decrypt_inplace(&mut frame[2..])?;
                }
                let end = frame.len() - overhead;
                if end == 2 {
                    // empty chunk: end of stream
                    return Ok(Frame::Eof);
                }
                Ok(Frame::Data(2..end))
            }
        }
    }

    fn frame_per_read(&self) -> bool {
        // a UDP chunk is one datagram
        self.is_udp
    }

    fn read_reserve(&self) -> usize {
        // room for several chunks per inner read
        64 * 1024
    }

    fn eof_ok(&self) -> bool {
        // the response header is mandatory
        matches!(self.phase, ReadPhase::Body)
    }
}

impl ChunkEncoder for VmessCodec {
    fn max_payload(&self) -> usize {
        // For TCP, keep the whole chunk, length prefix included, within
        // CHUNK_SIZE so one chunk fills one TLS record; a UDP chunk is one
        // datagram and keeps the full CHUNK_SIZE payload.
        let framing = if self.is_udp { 0 } else { 2 };
        CHUNK_SIZE - framing - self.overhead(&self.write_cipher)
    }

    fn encode(&mut self, payload: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        let overhead = self.overhead(&self.write_cipher);
        dst.reserve(2 + payload.len() + overhead);
        dst.put_u16((payload.len() + overhead) as u16);
        let start = dst.len();
        dst.put_slice(payload);
        if let Some(cipher) = self.write_cipher.as_mut() {
            // room for the tag, written by encrypt_inplace
            dst.put_bytes(0, overhead);
            cipher.encrypt_inplace(&mut dst[start..])?;
        }
        Ok(())
    }
}

pub(crate) async fn connect<S>(
    mut stream: S,
    id: &ID,
    dst: &SocksAddr,
    security: &Security,
    is_aead: bool,
    is_udp: bool,
) -> io::Result<VmessStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // the header carries the domain length in one byte
    if let SocksAddr::Domain(domain, _) = dst
        && domain.len() > u8::MAX as usize
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "vmess: domain name longer than 255 bytes",
        ));
    }

    let mut rand_bytes = [0u8; 33];
    utils::rand_fill(&mut rand_bytes[..]);
    let req_body_iv = &rand_bytes[0..16];
    let req_body_key = &rand_bytes[16..32];
    let resp_v = rand_bytes[32];

    let (resp_body_key, resp_body_iv) = if is_aead {
        (
            utils::sha256(req_body_key)[0..16].to_vec(),
            utils::sha256(req_body_iv)[0..16].to_vec(),
        )
    } else {
        (utils::md5(req_body_key), utils::md5(req_body_iv))
    };

    let (read_cipher, write_cipher) = match *security {
        SECURITY_NONE => (None, None),
        SECURITY_AES_128_GCM => (
            Some(AeadCipher::new(
                AeadAlgorithm::Aes128Gcm,
                &resp_body_key,
                &resp_body_iv,
            )?),
            Some(AeadCipher::new(
                AeadAlgorithm::Aes128Gcm,
                req_body_key,
                req_body_iv,
            )?),
        ),
        SECURITY_CHACHA20_POLY1305 => {
            let chacha_key = |k: &[u8]| {
                let mut key = [0u8; 32];
                key[..16].copy_from_slice(&utils::md5(k));
                let tmp = utils::md5(&key[..16]);
                key[16..].copy_from_slice(&tmp);
                key
            };
            (
                Some(AeadCipher::new(
                    AeadAlgorithm::ChaCha20Poly1305,
                    &chacha_key(&resp_body_key),
                    &resp_body_iv,
                )?),
                Some(AeadCipher::new(
                    AeadAlgorithm::ChaCha20Poly1305,
                    &chacha_key(req_body_key),
                    req_body_iv,
                )?),
            )
        }
        _ => {
            return Err(io::Error::other("unsupported security"));
        }
    };

    send_handshake_request(
        &mut stream,
        id,
        dst,
        req_body_key,
        req_body_iv,
        resp_v,
        *security,
        is_aead,
        is_udp,
    )
    .await?;

    let codec = VmessCodec {
        read_cipher,
        write_cipher,
        phase: if is_aead {
            ReadPhase::AeadHeader
        } else {
            ReadPhase::LegacyHeader
        },
        resp_body_key,
        resp_body_iv,
        resp_v,
        is_udp,
    };
    Ok(ChunkedStream::new(stream, codec))
}

#[allow(clippy::too_many_arguments)]
async fn send_handshake_request<S: AsyncWrite + Unpin>(
    stream: &mut S,
    id: &ID,
    dst: &SocksAddr,
    req_body_key: &[u8],
    req_body_iv: &[u8],
    resp_v: u8,
    security: u8,
    is_aead: bool,
    is_udp: bool,
) -> io::Result<()> {
    use hmac::{Hmac, Mac};
    type HmacMd5 = Hmac<Md5>;

    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("check your system clock")
        .as_secs();

    let mut mbuf = BytesMut::new();

    if !is_aead {
        use hmac::KeyInit;
        let mut mac = HmacMd5::new_from_slice(id.uuid.as_bytes())
            .expect("key len expected to be 16");
        mac.update(now.to_be_bytes().as_slice());
        mbuf.put_slice(&mac.finalize().into_bytes());
    }

    let mut buf = BytesMut::new();
    buf.put_u8(VERSION);
    buf.put_slice(req_body_iv);
    buf.put_slice(req_body_key);
    buf.put_u8(resp_v);
    buf.put_u8(OPTION_CHUNK_STREAM);

    let p = utils::rand_range(0..16);
    buf.put_u8((p << 4) as u8 | security);

    buf.put_u8(0);

    if is_udp {
        buf.put_u8(COMMAND_UDP);
    } else {
        buf.put_u8(COMMAND_TCP);
    }

    dst.write_to_buf_vmess(&mut buf);

    if p > 0 {
        let mut padding = vec![0u8; p as usize];
        utils::rand_fill(&mut padding[..]);
        buf.put_slice(&padding);
    }

    let sum = const_fnv1a_hash::fnv1a_hash_32(&buf, None);
    buf.put_slice(&sum.to_be_bytes());

    if !is_aead {
        let mut data = buf.to_vec();
        crypto::aes_cfb_encrypt(
            &id.cmd_key[..],
            &hash_timestamp(now)[..],
            &mut data,
        )
        .map_err(map_io_error)?;

        mbuf.put_slice(data.as_slice());
        let out = mbuf.freeze();
        stream.write_all(&out).await?;
    } else {
        let out =
            header::seal_vmess_aead_header(id.cmd_key, buf.freeze().to_vec(), now)
                .map_err(map_io_error)?;
        stream.write_all(&out).await?;
    }

    stream.flush().await?;

    Ok(())
}

fn hash_timestamp(timestamp: u64) -> [u8; 16] {
    use md5::Digest;
    let mut hasher = md5::Md5::new();
    // TODO Why four times?
    hasher.update(timestamp.to_be_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.update(timestamp.to_be_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };

    use futures::task::noop_waker;
    use tokio::io::{AsyncReadExt, ReadBuf};

    use super::*;
    use crate::common::{
        crypto::RustCryptoAead,
        io::chunked::tests::{Scripted, Step},
    };

    const IV: [u8; 16] = [7u8; 16];
    const AES_KEY: [u8; 16] = [1u8; 16];
    const CHACHA_KEY: [u8; 32] = [2u8; 32];

    #[derive(Clone, Copy)]
    enum Sec {
        None,
        Aes,
        ChaCha,
    }

    fn cipher(sec: Sec) -> Option<AeadCipher> {
        match sec {
            Sec::None => None,
            Sec::Aes => Some(
                AeadCipher::new(AeadAlgorithm::Aes128Gcm, &AES_KEY, &IV).unwrap(),
            ),
            Sec::ChaCha => Some(
                AeadCipher::new(AeadAlgorithm::ChaCha20Poly1305, &CHACHA_KEY, &IV)
                    .unwrap(),
            ),
        }
    }

    fn body_stream(
        inner: Scripted,
        read: Option<AeadCipher>,
        write: Option<AeadCipher>,
    ) -> VmessStream<Scripted> {
        udp_stream(inner, read, write, false)
    }

    fn udp_stream(
        inner: Scripted,
        read: Option<AeadCipher>,
        write: Option<AeadCipher>,
        is_udp: bool,
    ) -> VmessStream<Scripted> {
        let codec = VmessCodec {
            read_cipher: read,
            write_cipher: write,
            phase: ReadPhase::Body,
            resp_body_key: vec![],
            resp_body_iv: vec![],
            resp_v: 0,
            is_udp,
        };
        ChunkedStream::new(inner, codec)
    }

    /// Encode chunks with the RustCrypto reference implementation, so
    /// reading them back also checks wire compatibility of the backend.
    fn encode(sec: Sec, chunks: &[&[u8]]) -> Vec<u8> {
        let reference = match sec {
            Sec::None => None,
            Sec::Aes => Some(
                RustCryptoAead::new(AeadAlgorithm::Aes128Gcm, &AES_KEY).unwrap(),
            ),
            Sec::ChaCha => Some(
                RustCryptoAead::new(AeadAlgorithm::ChaCha20Poly1305, &CHACHA_KEY)
                    .unwrap(),
            ),
        };
        let mut out = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            let mut body = c.to_vec();
            if let Some(r) = &reference {
                let mut nonce = [0u8; 12];
                nonce[..2].copy_from_slice(&(i as u16).to_be_bytes());
                nonce[2..].copy_from_slice(&IV[2..12]);
                body.resize(c.len() + 16, 0);
                r.seal_in_place(&nonce, &[], &mut body).unwrap();
            }
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
            out.extend_from_slice(&body);
        }
        out
    }

    fn payloads() -> Vec<Vec<u8>> {
        [1usize, 100, 16368, 5, 9000, 16368, 3]
            .iter()
            .enumerate()
            .map(|(i, n)| (0..*n).map(|j| (j * 13 + i) as u8).collect())
            .collect()
    }

    fn concat(p: &[Vec<u8>]) -> Vec<u8> {
        p.iter().flatten().copied().collect()
    }

    fn poll_once(
        s: &mut VmessStream<Scripted>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        Pin::new(s).poll_read(&mut cx, buf)
    }

    #[tokio::test]
    async fn udp_chunks_are_read_one_at_a_time() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            let wire = encode(sec, &[b"abc", b"def"]);
            let mut s = udp_stream(
                Scripted::new(vec![Step::Data(wire)]),
                cipher(sec),
                None,
                true,
            );

            let mut mem = [0u8; 64];
            for want in [b"abc", b"def"] {
                let mut buf = ReadBuf::new(&mut mem);
                assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
                assert_eq!(buf.filled(), want);
            }
        }
    }

    #[tokio::test]
    async fn udp_write_keeps_a_full_size_packet_in_one_chunk() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            let tag = match sec {
                Sec::None => 0,
                _ => 16,
            };
            // The largest payload of one chunk: CHUNK_SIZE including the tag.
            let packet: Vec<u8> = (0..CHUNK_SIZE - tag).map(|i| i as u8).collect();
            let mut w = udp_stream(Scripted::new(vec![]), None, cipher(sec), true);
            assert_eq!(w.write(&packet).await.unwrap(), packet.len());
            assert_eq!(w.get_mut().written, encode(sec, &[&packet]));
        }
    }

    #[tokio::test]
    async fn coalesced_chunks_in_one_read() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            let p = payloads();
            let refs: Vec<&[u8]> = p.iter().map(|v| v.as_slice()).collect();
            let wire = encode(sec, &refs);
            let mut s = body_stream(
                Scripted::new(vec![Step::Data(wire)]),
                cipher(sec),
                None,
            );

            // a single poll_read returns every chunk that fits
            let mut storage = vec![0u8; 128 * 1024];
            let mut buf = ReadBuf::new(&mut storage);
            assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
            assert_eq!(buf.filled(), concat(&p).as_slice());

            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        }
    }

    #[tokio::test]
    async fn chunks_split_across_reads() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            for piece in [1usize, 2, 7, 1000, 16385] {
                let p = payloads();
                let refs: Vec<&[u8]> = p.iter().map(|v| v.as_slice()).collect();
                let wire = encode(sec, &refs);
                let steps = wire
                    .chunks(piece)
                    .flat_map(|c| [Step::Data(c.to_vec()), Step::Pending])
                    .collect();
                let mut s = body_stream(Scripted::new(steps), cipher(sec), None);
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, concat(&p), "piece size {piece}");
            }
        }
    }

    #[tokio::test]
    async fn small_caller_buffer() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            let p = payloads();
            let refs: Vec<&[u8]> = p.iter().map(|v| v.as_slice()).collect();
            let wire = encode(sec, &refs);
            let mut s = body_stream(
                Scripted::new(vec![Step::Data(wire)]),
                cipher(sec),
                None,
            );
            let mut out = Vec::new();
            let mut small = [0u8; 10];
            loop {
                let n = s.read(&mut small).await.unwrap();
                if n == 0 {
                    break;
                }
                assert!(n <= small.len());
                out.extend_from_slice(&small[..n]);
            }
            assert_eq!(out, concat(&p));
        }
    }

    #[tokio::test]
    async fn eof_mid_chunk_is_error() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            for cut in [1usize, 2, 10] {
                let mut wire = encode(sec, &[b"first", b"second chunk"]);
                wire.truncate(wire.len() - cut);
                let mut s = body_stream(
                    Scripted::new(vec![Step::Data(wire)]),
                    cipher(sec),
                    None,
                );
                let mut storage = [0u8; 64];
                let n = s.read(&mut storage).await.unwrap();
                assert_eq!(&storage[..n], b"first");
                let err = s.read(&mut storage).await.unwrap_err();
                assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
            }
        }
        // a lone partial length prefix is also mid-chunk
        let mut s = body_stream(
            Scripted::new(vec![Step::Data(vec![0])]),
            cipher(Sec::Aes),
            None,
        );
        let err = s.read(&mut [0u8; 8]).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn clean_eof_and_end_marker() {
        // EOF at a chunk boundary
        let wire = encode(Sec::Aes, &[b"abc"]);
        let mut s = body_stream(
            Scripted::new(vec![Step::Data(wire)]),
            cipher(Sec::Aes),
            None,
        );
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abc");

        // empty chunk ends the stream even if more bytes follow
        let wire = encode(Sec::ChaCha, &[b"abc", b"", b"ignored"]);
        let mut s = body_stream(
            Scripted::new(vec![Step::Data(wire)]),
            cipher(Sec::ChaCha),
            None,
        );
        let mut out = Vec::new();
        s.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"abc");
    }

    #[test]
    fn returns_produced_data_when_inner_pending() {
        let wire = encode(Sec::Aes, &[b"hello", b"world"]);
        let (a, b) = wire.split_at(wire.len() - 4);
        let mut s = body_stream(
            Scripted::new(vec![
                Step::Data(a.to_vec()),
                Step::Pending,
                Step::Data(b.to_vec()),
            ]),
            cipher(Sec::Aes),
            None,
        );
        let mut storage = [0u8; 64];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"hello");

        let mut buf = ReadBuf::new(&mut storage);
        assert!(matches!(poll_once(&mut s, &mut buf), Poll::Ready(Ok(()))));
        assert_eq!(buf.filled(), b"world");
    }

    #[tokio::test]
    async fn rejects_bad_chunks_after_delivering_good_ones() {
        let mut wire = encode(Sec::Aes, &[b"good", b"tampered"]);
        let last = wire.len() - 1;
        wire[last] ^= 0x80;
        let mut s = body_stream(
            Scripted::new(vec![Step::Data(wire)]),
            cipher(Sec::Aes),
            None,
        );
        let mut storage = [0u8; 64];
        let n = s.read(&mut storage).await.unwrap();
        assert_eq!(&storage[..n], b"good");
        let err = s.read(&mut storage).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // length smaller than the tag
        let mut s = body_stream(
            Scripted::new(vec![Step::Data(vec![0, 15])]),
            cipher(Sec::Aes),
            None,
        );
        let err = s.read(&mut storage).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        // length larger than allowed
        let len = (MAX_CHUNK_SIZE as u16 + 1).to_be_bytes();
        let mut s = body_stream(
            Scripted::new(vec![Step::Data(len.to_vec())]),
            cipher(Sec::Aes),
            None,
        );
        let err = s.read(&mut storage).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[tokio::test]
    async fn write_then_read_round_trip() {
        for sec in [Sec::None, Sec::Aes, Sec::ChaCha] {
            let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7) as u8).collect();
            let mut w = body_stream(Scripted::new(vec![]), None, cipher(sec));
            w.write_all(&data).await.unwrap();
            let wire = std::mem::take(&mut w.get_mut().written);

            // the written chunks match the reference encoder
            let refs: Vec<&[u8]> = data
                .chunks(
                    CHUNK_SIZE
                        - 2
                        - match sec {
                            Sec::None => 0,
                            _ => 16,
                        },
                )
                .collect();
            assert_eq!(wire, encode(sec, &refs));

            let mut r = body_stream(
                Scripted::new(vec![Step::Data(wire)]),
                cipher(sec),
                None,
            );
            let mut out = Vec::new();
            r.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, data);
        }
    }

    #[tokio::test]
    async fn rejects_domain_longer_than_255_bytes() {
        let id = super::super::user::new_id(&uuid::Uuid::nil());
        for (len, ok) in [(255usize, true), (256, false)] {
            let dst = SocksAddr::Domain("a".repeat(len), 443);
            for aead in [true, false] {
                let mut inner = Scripted::new(vec![]);
                let res = connect(
                    &mut inner,
                    &id,
                    &dst,
                    &SECURITY_AES_128_GCM,
                    aead,
                    false,
                )
                .await;
                if ok {
                    res.unwrap();
                    assert!(!inner.written.is_empty());
                } else {
                    let err = res.err().unwrap();
                    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
                    assert!(inner.written.is_empty());
                }
            }
        }
    }

    const RESP_KEY: [u8; 16] = [3u8; 16];
    const RESP_IV: [u8; 16] = [4u8; 16];

    fn resp_header(aead: bool, resp_v: u8) -> Vec<u8> {
        let plain = [resp_v, 0, 0, 0];
        if !aead {
            let mut h = plain.to_vec();
            crypto::aes_cfb_encrypt(&RESP_KEY, &RESP_IV, &mut h).unwrap();
            return h;
        }
        let k = |salt| kdf::vmess_kdf_1_one_shot(&RESP_KEY, salt);
        let iv = |salt| kdf::vmess_kdf_1_one_shot(&RESP_IV, salt);
        let mut out = crypto::aes_gcm_encrypt(
            &k(KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY)[..16],
            &iv(KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV)[..12],
            &(plain.len() as u16).to_be_bytes(),
            None,
        )
        .unwrap();
        out.extend(
            crypto::aes_gcm_encrypt(
                &k(KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY)[..16],
                &iv(KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV)[..12],
                &plain,
                None,
            )
            .unwrap(),
        );
        out
    }

    fn header_stream(inner: Scripted, aead: bool) -> VmessStream<Scripted> {
        let codec = VmessCodec {
            read_cipher: cipher(Sec::Aes),
            write_cipher: None,
            phase: if aead {
                ReadPhase::AeadHeader
            } else {
                ReadPhase::LegacyHeader
            },
            resp_body_key: RESP_KEY.to_vec(),
            resp_body_iv: RESP_IV.to_vec(),
            resp_v: 42,
            is_udp: false,
        };
        ChunkedStream::new(inner, codec)
    }

    #[tokio::test]
    async fn response_header_then_body_split_anywhere() {
        for aead in [true, false] {
            let mut wire = resp_header(aead, 42);
            wire.extend(encode(Sec::Aes, &[b"hello", b"world"]));
            for cut in 1..wire.len() {
                let inner = Scripted::new(vec![
                    Step::Data(wire[..cut].to_vec()),
                    Step::Pending,
                    Step::Data(wire[cut..].to_vec()),
                ]);
                let mut s = header_stream(inner, aead);
                let mut out = Vec::new();
                s.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, b"helloworld", "aead {aead} cut {cut}");
            }
        }
    }

    #[tokio::test]
    async fn eof_before_response_header_is_error() {
        for aead in [true, false] {
            let mut s = header_stream(Scripted::new(vec![]), aead);
            let err = s.read(&mut [0u8; 8]).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn response_header_mismatch_is_rejected() {
        for aead in [true, false] {
            let wire = resp_header(aead, 7);
            let mut s = header_stream(Scripted::new(vec![Step::Data(wire)]), aead);
            let err = s.read(&mut [0u8; 8]).await.unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        }
    }
}
