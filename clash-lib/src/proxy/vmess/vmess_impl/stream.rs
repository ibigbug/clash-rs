use std::{fmt::Debug, pin::Pin, task::Poll, time::SystemTime};

use bytes::{Buf, BufMut, BytesMut};
use futures::ready;

use md5::Md5;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

use crate::{
    common::{
        crypto::{self, AeadAlgorithm},
        errors::map_io_error,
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

pub struct VmessStream<S> {
    stream: S,
    aead_read_cipher: Option<AeadCipher>,
    aead_write_cipher: Option<AeadCipher>,
    dst: SocksAddr,
    id: ID,
    req_body_iv: Vec<u8>,
    req_body_key: Vec<u8>,
    resp_body_iv: Vec<u8>,
    resp_body_key: Vec<u8>,
    resp_v: u8,
    security: u8,
    is_aead: bool,
    is_udp: bool,

    read_state: ReadState,
    read_pos: usize,
    /// Header phase: exact-read buffer. Body phase: raw bytes read
    /// opportunistically from `stream`; while `plain_remaining > 0` its
    /// front holds decrypted plaintext followed by `tag_skip` tag bytes.
    read_buf: BytesMut,
    plain_remaining: usize,
    tag_skip: usize,
    /// The inner stream returned EOF.
    inner_eof: bool,
    /// The peer sent the empty end-of-stream chunk.
    body_eof: bool,
    /// Error deferred because data had already been returned to the caller.
    read_err: Option<std::io::Error>,

    write_state: WriteState,
    write_buf: BytesMut,
}

impl<S> Debug for VmessStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessStream")
            .field("dst", &self.dst)
            .field("is_aead", &self.is_aead)
            .field("is_udp", &self.is_udp)
            .finish()
    }
}

enum ReadState {
    AeadWaitingHeaderSize,
    AeadWaitingHeader(usize),
    Body,
}

/// How much spare room to make in `read_buf` before each read of the
/// inner stream in the body phase, so one read can pick up many chunks.
const READ_BUF_RESERVE: usize = 64 * 1024;

enum WriteState {
    BuildingData,
    FlushingData(usize, (usize, usize)),
}

use crate::common::io::{ReadExactBase, ReadExt};

impl<S: AsyncRead + Unpin> ReadExactBase for VmessStream<S> {
    type I = S;

    fn decompose(&mut self) -> (&mut Self::I, &mut BytesMut, &mut usize) {
        (&mut self.stream, &mut self.read_buf, &mut self.read_pos)
    }
}

impl<S> VmessStream<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    pub(crate) async fn new(
        stream: S,
        id: &ID,
        dst: &SocksAddr,
        security: &Security,
        is_aead: bool,
        is_udp: bool,
    ) -> std::io::Result<VmessStream<S>> {
        let mut rand_bytes = [0u8; 33];
        utils::rand_fill(&mut rand_bytes[..]);
        let req_body_iv = rand_bytes[0..16].to_vec();
        let req_body_key = rand_bytes[16..32].to_vec();
        let resp_v = rand_bytes[32];

        let (resp_body_key, resp_body_iv) = if is_aead {
            (
                utils::sha256(req_body_key.as_slice())[0..16].to_vec(),
                utils::sha256(req_body_iv.as_slice())[0..16].to_vec(),
            )
        } else {
            (
                utils::md5(req_body_key.as_slice()),
                utils::md5(req_body_iv.as_slice()),
            )
        };

        let (aead_read_cipher, aead_write_cipher) = match *security {
            SECURITY_NONE => (None, None),
            SECURITY_AES_128_GCM => (
                Some(AeadCipher::new(
                    AeadAlgorithm::Aes128Gcm,
                    &resp_body_key,
                    &resp_body_iv,
                )?),
                Some(AeadCipher::new(
                    AeadAlgorithm::Aes128Gcm,
                    &req_body_key,
                    &req_body_iv,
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
                        &chacha_key(&req_body_key),
                        &req_body_iv,
                    )?),
                )
            }
            _ => {
                return Err(std::io::Error::other("unsupported security"));
            }
        };

        let mut stream = Self {
            stream,
            aead_read_cipher,
            aead_write_cipher,
            dst: dst.to_owned(),
            id: id.to_owned(),
            req_body_iv,
            req_body_key,
            resp_body_iv,
            resp_body_key,
            resp_v,
            security: *security,
            is_aead,
            is_udp,

            read_state: ReadState::AeadWaitingHeaderSize,
            read_pos: 0,
            read_buf: BytesMut::new(),
            plain_remaining: 0,
            tag_skip: 0,
            inner_eof: false,
            body_eof: false,
            read_err: None,

            write_state: WriteState::BuildingData,
            write_buf: BytesMut::new(),
        };

        stream.send_handshake_request().await?;

        Ok(stream)
    }
}

impl<S> VmessStream<S>
where
    S: AsyncWrite + Unpin,
{
    async fn send_handshake_request(&mut self) -> std::io::Result<()> {
        use hmac::{Hmac, Mac};
        type HmacMd5 = Hmac<Md5>;
        let &mut Self {
            ref mut stream,
            ref req_body_key,
            ref req_body_iv,
            ref resp_v,
            ref security,
            ref dst,
            ref is_aead,
            ref is_udp,
            ref id,
            ..
        } = self;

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
        buf.put_u8(*resp_v);
        buf.put_u8(OPTION_CHUNK_STREAM);

        let p = utils::rand_range(0..16);
        buf.put_u8((p << 4) as u8 | security);

        buf.put_u8(0);

        if *is_udp {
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
            let out = header::seal_vmess_aead_header(
                id.cmd_key,
                buf.freeze().to_vec(),
                now,
            )
            .map_err(map_io_error)?;
            stream.write_all(&out).await?;
        }

        stream.flush().await?;

        Ok(())
    }
}

impl<S> AsyncRead for VmessStream<S>
where
    S: AsyncRead + Unpin + Send,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            match self.read_state {
                ReadState::AeadWaitingHeaderSize => {
                    let this = &mut *self;
                    let resp_body_key = this.resp_body_key.clone();
                    let resp_body_iv = this.resp_body_iv.clone();
                    let resp_v = this.resp_v;

                    if !this.is_aead {
                        ready!(this.poll_read_exact(cx, 4))?;
                        let mut buf = this.read_buf.split().freeze().to_vec();
                        crypto::aes_cfb_decrypt(
                            &resp_body_key,
                            &resp_body_iv,
                            &mut buf,
                        )
                        .map_err(map_io_error)?;
                        if buf[0] != resp_v {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid response - non aead invalid resp_v",
                            )));
                        }

                        if buf[2] != 0 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid response - dynamic port not supported",
                            )));
                        }

                        this.read_state = ReadState::Body;
                    } else {
                        ready!(this.poll_read_exact(cx, 18))?;

                        let aead_response_header_length_encryption_key =
                            &kdf::vmess_kdf_1_one_shot(
                                &resp_body_key,
                                KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_KEY,
                            )[..16];
                        let aead_response_header_length_encryption_iv =
                            &kdf::vmess_kdf_1_one_shot(
                                &resp_body_iv,
                                KDF_SALT_CONST_AEAD_RESP_HEADER_LEN_IV,
                            )[..12];

                        let decrypted_response_header_len = crypto::aes_gcm_decrypt(
                            aead_response_header_length_encryption_key,
                            aead_response_header_length_encryption_iv,
                            this.read_buf.split().as_ref(),
                            None,
                        )
                        .map_err(map_io_error)?;

                        if decrypted_response_header_len.len() < 2 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "invalid response header length",
                            ))
                            .into();
                        }

                        this.read_state = ReadState::AeadWaitingHeader(
                            u16::from_be_bytes(
                                decrypted_response_header_len[..2]
                                    .try_into()
                                    .unwrap(),
                            ) as usize,
                        );
                    }
                }

                ReadState::AeadWaitingHeader(header_size) => {
                    let this = &mut *self;
                    ready!(this.poll_read_exact(cx, header_size + 16))?;

                    let resp_body_key = this.resp_body_key.clone();
                    let resp_body_iv = this.resp_body_iv.clone();

                    let aead_response_header_payload_encryption_key =
                        &kdf::vmess_kdf_1_one_shot(
                            &resp_body_key,
                            KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_KEY,
                        )[..16];
                    let aead_response_header_payload_encryption_iv =
                        &kdf::vmess_kdf_1_one_shot(
                            &resp_body_iv,
                            KDF_SALT_CONST_AEAD_RESP_HEADER_PAYLOAD_IV,
                        )[..12];

                    let buf = crypto::aes_gcm_decrypt(
                        aead_response_header_payload_encryption_key,
                        aead_response_header_payload_encryption_iv,
                        this.read_buf.split().as_ref(),
                        None,
                    )
                    .map_err(map_io_error)?;

                    if buf.len() < 4 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid response - header too short",
                        )));
                    }

                    if buf[0] != this.resp_v {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid response - version mismatch",
                        )));
                    }

                    if buf[2] != 0 {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "invalid response - dynamic port not supported",
                        )));
                    }

                    this.read_state = ReadState::Body;
                }

                ReadState::Body => {
                    return self.poll_read_body(cx, buf);
                }
            }
        }
    }
}

impl<S> VmessStream<S>
where
    S: AsyncRead + Unpin,
{
    /// Body phase: read whatever the inner stream has into `read_buf`,
    /// then decrypt and hand over as many complete chunks as fit into
    /// `buf`. A partially delivered chunk stays (decrypted) in `read_buf`
    /// for the next call.
    fn poll_read_body(
        &mut self,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if let Some(e) = self.read_err.take() {
            return Poll::Ready(Err(e));
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let start = buf.filled().len();

        loop {
            // 1. Hand over decrypted plaintext left from an earlier chunk.
            if self.plain_remaining > 0 {
                let n = std::cmp::min(buf.remaining(), self.plain_remaining);
                buf.put_slice(&self.read_buf[..n]);
                self.read_buf.advance(n);
                self.plain_remaining -= n;
                if self.plain_remaining > 0 {
                    // caller buffer is full
                    return Poll::Ready(Ok(()));
                }
                self.read_buf.advance(self.tag_skip);
                // A UDP chunk is one datagram: never merge two into one read.
                if self.is_udp || buf.remaining() == 0 {
                    return Poll::Ready(Ok(()));
                }
            }

            if self.body_eof {
                return Poll::Ready(Ok(()));
            }

            // 2. Decrypt the next chunk if it is complete.
            if let Some(res) = self.try_decrypt_chunk() {
                match res {
                    Ok(true) => continue,
                    Ok(false) => {
                        // empty chunk: end of stream
                        self.body_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    Err(e) => return self.fail_read(buf, start, e),
                }
            }

            // 3. Need more bytes from the inner stream.
            let produced = buf.filled().len() > start;
            if self.inner_eof {
                if produced || self.read_buf.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "vmess: eof in the middle of a chunk",
                )));
            }

            self.read_buf.reserve(READ_BUF_RESERVE);
            match tokio_util::io::poll_read_buf(
                Pin::new(&mut self.stream),
                cx,
                &mut self.read_buf,
            ) {
                Poll::Pending => {
                    return if produced {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Ok(0)) => self.inner_eof = true,
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return self.fail_read(buf, start, e),
            }
        }
    }

    /// If `read_buf` starts with a complete chunk, strip its length prefix
    /// and decrypt it in place. Returns `None` if more bytes are needed,
    /// `Some(Ok(true))` if a non-empty chunk is ready in `read_buf`, and
    /// `Some(Ok(false))` for the empty end-of-stream chunk.
    fn try_decrypt_chunk(&mut self) -> Option<std::io::Result<bool>> {
        if self.read_buf.len() < 2 {
            return None;
        }
        let len = u16::from_be_bytes([self.read_buf[0], self.read_buf[1]]) as usize;

        if len > MAX_CHUNK_SIZE {
            return Some(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid response - chunk size too large",
            )));
        }

        // With chunk-stream only (no length masking) the length is
        // plaintext and unauthenticated, so a server or on-path attacker
        // can send anything. A chunk must at least hold the AEAD tag.
        let overhead = self
            .aead_read_cipher
            .as_ref()
            .map_or(0, |c| c.overhead_len());
        if len < overhead {
            return Some(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid response - chunk size smaller than tag",
            )));
        }

        if self.read_buf.len() < 2 + len {
            return None;
        }

        self.read_buf.advance(2);
        if let Some(cipher) = self.aead_read_cipher.as_mut()
            && let Err(e) = cipher.decrypt_inplace(&mut self.read_buf[..len])
        {
            return Some(Err(e));
        }

        let plain_len = len - overhead;
        if plain_len == 0 {
            self.read_buf.advance(len);
            return Some(Ok(false));
        }
        self.plain_remaining = plain_len;
        self.tag_skip = overhead;
        Some(Ok(true))
    }

    /// Report `e`, or defer it to the next call if this call already
    /// produced data.
    fn fail_read(
        &mut self,
        buf: &tokio::io::ReadBuf<'_>,
        start: usize,
        e: std::io::Error,
    ) -> Poll<std::io::Result<()>> {
        if buf.filled().len() > start {
            self.read_err = Some(e);
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(e))
        }
    }
}

impl<S> AsyncWrite for VmessStream<S>
where
    S: AsyncWrite + Unpin + Send,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        loop {
            match self.write_state {
                WriteState::BuildingData => {
                    let this = &mut *self;
                    debug_assert!(this.write_buf.is_empty());
                    let overhead_len = this
                        .aead_write_cipher
                        .as_ref()
                        .map_or(0, |c| c.overhead_len());

                    // For TCP, keep the whole chunk, length prefix included,
                    // within CHUNK_SIZE (16 KiB): over TLS, one chunk is then
                    // one full record, rather than a full record plus a
                    // 2-byte one that costs its own seal and record overhead.
                    // A UDP chunk is one datagram, so it keeps the full
                    // CHUNK_SIZE payload rather than splitting a packet.
                    let size_bytes = 2;
                    let framing = if this.is_udp { 0 } else { size_bytes };
                    let max_payload_size = CHUNK_SIZE - framing - overhead_len;
                    let consume_len = std::cmp::min(buf.len(), max_payload_size);
                    let payload_len = consume_len + overhead_len;

                    this.write_buf.reserve(size_bytes + payload_len);
                    this.write_buf.put_u16(payload_len as u16);
                    this.write_buf.put_slice(&buf[..consume_len]);
                    if let Some(ref mut cipher) = this.aead_write_cipher {
                        // room for the tag, written by encrypt_inplace
                        this.write_buf.put_bytes(0, overhead_len);
                        cipher.encrypt_inplace(&mut this.write_buf[size_bytes..])?;
                    }

                    // ready to write data
                    self.write_state = WriteState::FlushingData(
                        consume_len,
                        (self.write_buf.len(), 0),
                    );
                }

                // consumed is the consumed plaintext length we're going to
                // return to caller. total is total length of
                // the ciphertext data chunk we're going to write to remote.
                // written is the number of ciphertext bytes were written.
                WriteState::FlushingData(consumed, (total, written)) => {
                    let this = &mut *self;

                    // There would be trouble if the caller change the buf upon
                    // pending, but I believe that's not a
                    // usual use case.
                    let nw = ready!(tokio_util::io::poll_write_buf(
                        Pin::new(&mut this.stream),
                        cx,
                        &mut this.write_buf
                    ))?;
                    if nw == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "failed to write whole data",
                        ))
                        .into();
                    }

                    if written + nw >= total {
                        // data chunk written, go to next chunk
                        this.write_state = WriteState::BuildingData;
                        return Poll::Ready(Ok(consumed));
                    }

                    this.write_state =
                        WriteState::FlushingData(consumed, (total, written + nw));
                }
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let Self { stream, .. } = self.get_mut();
        Pin::new(stream).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let Self { stream, .. } = self.get_mut();
        Pin::new(stream).poll_shutdown(cx)
    }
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

impl<S> crate::proxy::ProxyStream for VmessStream<S> where
    S: AsyncRead + AsyncWrite + Unpin + Send
{
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, task::Context};

    use futures::task::noop_waker;
    use tokio::io::{AsyncReadExt, ReadBuf};

    use super::*;
    use crate::common::crypto::RustCryptoAead;

    const IV: [u8; 16] = [7u8; 16];
    const AES_KEY: [u8; 16] = [1u8; 16];
    const CHACHA_KEY: [u8; 32] = [2u8; 32];

    enum Step {
        Data(Vec<u8>),
        Pending,
    }

    /// Inner stream that replays a script of reads (EOF once exhausted) and
    /// records writes.
    struct Scripted {
        steps: VecDeque<Step>,
        written: Vec<u8>,
    }

    impl Scripted {
        fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: steps.into(),
                written: Vec::new(),
            }
        }
    }

    impl AsyncRead for Scripted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            match self.steps.pop_front() {
                None => Poll::Ready(Ok(())),
                Some(Step::Pending) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Some(Step::Data(mut d)) => {
                    let n = std::cmp::min(d.len(), buf.remaining());
                    buf.put_slice(&d[..n]);
                    if n < d.len() {
                        self.steps.push_front(Step::Data(d.split_off(n)));
                    }
                    Poll::Ready(Ok(()))
                }
            }
        }
    }

    impl AsyncWrite for Scripted {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            self.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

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
        VmessStream {
            stream: inner,
            aead_read_cipher: read,
            aead_write_cipher: write,
            dst: SocksAddr::any_ipv4(),
            id: super::super::user::new_id(&uuid::Uuid::nil()),
            req_body_iv: vec![],
            req_body_key: vec![],
            resp_body_iv: vec![],
            resp_body_key: vec![],
            resp_v: 0,
            security: SECURITY_NONE,
            is_aead: true,
            is_udp: false,
            read_state: ReadState::Body,
            read_pos: 0,
            read_buf: BytesMut::new(),
            plain_remaining: 0,
            tag_skip: 0,
            inner_eof: false,
            body_eof: false,
            read_err: None,
            write_state: WriteState::BuildingData,
            write_buf: BytesMut::new(),
        }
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
            let mut s = body_stream(
                Scripted::new(vec![Step::Data(wire)]),
                cipher(sec),
                None,
            );
            s.is_udp = true;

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
            let mut w = body_stream(Scripted::new(vec![]), None, cipher(sec));
            w.is_udp = true;
            assert_eq!(w.write(&packet).await.unwrap(), packet.len());
            assert_eq!(w.stream.written, encode(sec, &[&packet]));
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
            let wire = std::mem::take(&mut w.stream.written);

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
}
