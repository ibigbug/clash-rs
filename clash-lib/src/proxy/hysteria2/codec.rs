use crate::session::SocksAddr;
use anyhow::anyhow;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use quinn_proto::{VarInt, coding::Codec};
use rand::distr::Distribution;
use std::{io::ErrorKind, str::FromStr};
use tokio_util::codec::{Decoder, Encoder};

pub struct Hy2TcpCodec;

/// ### format
///
/// ```text
/// [uint8] Status (0x00 = OK, 0x01 = Error)
/// [varint] Message length
/// [bytes] Message string
/// [varint] Padding length
/// [bytes] Random padding
/// ```
#[derive(Debug)]
pub struct Hy2TcpResp {
    pub status: u8,
    pub msg: String,
}

impl Hy2TcpResp {
    /// A success response (status `0x00`, empty message).
    pub fn ok() -> Self {
        Self {
            status: 0x00,
            msg: String::new(),
        }
    }
}

/// Server-side codec for reading TCP relay requests from the client.
///
/// ### Client → Server format
///
/// ```text
/// [varint] Request ID (must be 0x401)
/// [varint] Address length
/// [bytes]  Address string "host:port"
/// [varint] Padding length
/// [bytes]  Random padding (skipped)
/// ```
pub struct Hy2TcpReqCodec;

/// Upper bound on the client-supplied address length. A `host:port` string is
/// at most a 253-byte DNS name plus a port, so 512 is generous.
const MAX_ADDR_LEN: usize = 512;
/// Upper bound on the client-supplied padding length. Hysteria2 padding is a
/// few hundred bytes; cap well above that but far below a DoS-worthy size.
const MAX_PADDING_LEN: usize = 64 * 1024;
/// Upper bound on the server-supplied response message length.
const MAX_MSG_LEN: usize = 64 * 1024;

/// Parsed TCP relay request from the client.
pub struct Hy2TcpReq {
    pub addr: SocksAddr,
}

impl Decoder for Hy2TcpReqCodec {
    type Error = std::io::Error;
    type Item = Hy2TcpReq;

    fn decode(
        &mut self,
        src: &mut BytesMut,
    ) -> Result<Option<Self::Item>, Self::Error> {
        let mut tmp: &[u8] = src;
        if tmp.is_empty() {
            return Ok(None);
        }
        // A `VarInt::decode` error here means the buffer does not yet hold the
        // full varint (quinn's only decode error is `UnexpectedEnd`). Since the
        // request may arrive split across QUIC reads — especially given the up
        // to 512 bytes of trailing padding — treat that as "need more bytes"
        // (`Ok(None)`) rather than a fatal protocol error that drops the
        // stream. Request ID
        let Ok(req_id) = VarInt::decode(&mut tmp) else {
            return Ok(None);
        };
        const EXPECTED_REQ_ID: u64 = 0x401;
        if req_id.into_inner() != EXPECTED_REQ_ID {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                format!(
                    "unexpected hysteria2 TCP request ID: {:#x}",
                    req_id.into_inner()
                ),
            ));
        }
        // Address length + bytes
        let Ok(addr_len) = VarInt::decode(&mut tmp) else {
            return Ok(None);
        };
        let addr_len = usize::try_from(addr_len.into_inner()).unwrap_or(usize::MAX);
        // Bound the peer-controlled length so a bogus varint can't make us
        // buffer unboundedly (memory DoS). A `host:port` string fits easily.
        if addr_len > MAX_ADDR_LEN {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "hysteria2 TCP request: address length too large",
            ));
        }
        if tmp.remaining() < addr_len {
            return Ok(None);
        }
        let addr_bytes = &tmp[..addr_len];
        tmp.advance(addr_len);
        // Padding length + bytes
        let Ok(padding_len) = VarInt::decode(&mut tmp) else {
            return Ok(None);
        };
        let padding_len =
            usize::try_from(padding_len.into_inner()).unwrap_or(usize::MAX);
        if padding_len > MAX_PADDING_LEN {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "hysteria2 TCP request: padding length too large",
            ));
        }
        if tmp.remaining() < padding_len {
            return Ok(None);
        }
        tmp.advance(padding_len);

        let consumed = src.len() - tmp.len();
        let addr = to_socksaddr(addr_bytes)?;
        src.advance(consumed);
        Ok(Some(Hy2TcpReq { addr }))
    }

    fn decode_eof(
        &mut self,
        src: &mut BytesMut,
    ) -> Result<Option<Self::Item>, Self::Error> {
        decode_eof_strict(self, src)
    }
}

/// Like the default `decode_eof`, but reports a truncated frame as
/// `UnexpectedEof`.
fn decode_eof_strict<D: Decoder<Error = std::io::Error>>(
    codec: &mut D,
    src: &mut BytesMut,
) -> Result<Option<D::Item>, std::io::Error> {
    match codec.decode(src)? {
        None if !src.is_empty() => Err(std::io::Error::new(
            ErrorKind::UnexpectedEof,
            "hysteria2: stream ended mid-frame",
        )),
        frame => Ok(frame),
    }
}

/// Encodes a server TCP response.
///
/// ### Server → Client format
///
/// ```text
/// [uint8]  Status (0x00 = OK, 0x01 = Error)
/// [varint] Message length
/// [bytes]  Message string
/// [varint] Padding length
/// [bytes]  Random padding
/// ```
pub struct Hy2TcpRespEncoder;

impl Encoder<Hy2TcpResp> for Hy2TcpRespEncoder {
    type Error = std::io::Error;

    fn encode(
        &mut self,
        item: Hy2TcpResp,
        buf: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        let pad = padding(64..=512);
        let msg_bytes = item.msg.into_bytes();
        let msg_var = VarInt::from_u32(msg_bytes.len() as u32);
        let pad_var = VarInt::from_u32(pad.len() as u32);
        buf.reserve(
            1 + var_size(msg_var) + msg_bytes.len() + var_size(pad_var) + pad.len(),
        );
        buf.put_u8(item.status);
        msg_var.encode(buf);
        buf.put_slice(&msg_bytes);
        pad_var.encode(buf);
        buf.put_slice(&pad);
        Ok(())
    }
}

impl Decoder for Hy2TcpCodec {
    type Error = std::io::Error;
    type Item = Hy2TcpResp;

    fn decode(
        &mut self,
        src: &mut BytesMut,
    ) -> Result<Option<Self::Item>, Self::Error> {
        // The response may arrive split across QUIC reads: parse from a cursor
        // and return `Ok(None)` until the whole frame is buffered.
        let mut tmp: &[u8] = src;
        if tmp.is_empty() {
            return Ok(None);
        }
        let status = tmp.get_u8();
        let Ok(msg_len) = VarInt::decode(&mut tmp) else {
            return Ok(None);
        };
        let msg_len = usize::try_from(msg_len.into_inner()).unwrap_or(usize::MAX);
        if msg_len > MAX_MSG_LEN {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "hysteria2 TCP response: message length too large",
            ));
        }
        if tmp.remaining() < msg_len {
            return Ok(None);
        }
        let msg = &tmp[..msg_len];
        tmp.advance(msg_len);

        let Ok(padding_len) = VarInt::decode(&mut tmp) else {
            return Ok(None);
        };
        let padding_len =
            usize::try_from(padding_len.into_inner()).unwrap_or(usize::MAX);
        if padding_len > MAX_PADDING_LEN {
            return Err(std::io::Error::new(
                ErrorKind::InvalidData,
                "hysteria2 TCP response: padding length too large",
            ));
        }
        if tmp.remaining() < padding_len {
            return Ok(None);
        }
        tmp.advance(padding_len);

        let consumed = src.len() - tmp.len();
        let msg = std::str::from_utf8(msg)
            .map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e))?
            .to_owned();
        src.advance(consumed);
        Ok(Some(Hy2TcpResp { status, msg }))
    }

    fn decode_eof(
        &mut self,
        src: &mut BytesMut,
    ) -> Result<Option<Self::Item>, Self::Error> {
        decode_eof_strict(self, src)
    }
}

#[inline]
pub fn padding(range: std::ops::RangeInclusive<u32>) -> Vec<u8> {
    let len = rand::random_range(range) as usize;
    rand::distr::Alphanumeric
        .sample_iter(rand::rng())
        .take(len)
        .collect()
}

impl Encoder<&'_ SocksAddr> for Hy2TcpCodec {
    type Error = std::io::Error;

    fn encode(
        &mut self,
        item: &'_ SocksAddr,
        buf: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        const REQ_ID: VarInt = VarInt::from_u32(0x401);

        let padding = padding(64..=512);
        let padding_var = VarInt::from_u32(padding.len() as u32);

        let addr = item.to_string().into_bytes();
        let addr_var = VarInt::from_u32(addr.len() as u32);

        buf.reserve(
            var_size(REQ_ID)
                + var_size(padding_var)
                + var_size(addr_var)
                + addr.len()
                + padding.len(),
        );

        REQ_ID.encode(buf);

        addr_var.encode(buf);
        buf.put_slice(&addr);

        padding_var.encode(buf);
        buf.put_slice(&padding);

        Ok(())
    }
}

/// Compute the number of bytes needed to encode this value
pub fn var_size(var: VarInt) -> usize {
    let x = var.into_inner();
    if x < 2u64.pow(6) {
        1
    } else if x < 2u64.pow(14) {
        2
    } else if x < 2u64.pow(30) {
        4
    } else if x < 2u64.pow(62) {
        8
    } else {
        unreachable!("malformed VarInt");
    }
}

/// ```text
/// [uint32] Session ID
/// [uint16] Packet ID
/// [uint8] Fragment ID
/// [uint8] Fragment count
/// [varint] Address length
/// [bytes] Address string (host:port)
/// [bytes] Payload
/// ```
#[derive(Clone)]
pub struct HysUdpPacket {
    pub session_id: u32,
    pub pkt_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: SocksAddr,
    pub data: Vec<u8>,
}

impl std::fmt::Debug for HysUdpPacket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysUdpPacket")
            .field("session_id", &format_args!("{:#010x}", self.session_id))
            .field("pkt_id", &self.pkt_id)
            .field("frag_id", &self.frag_id)
            .field("frag_count", &self.frag_count)
            .field("addr", &self.addr)
            .field("data_size", &self.data.len())
            .finish()
    }
}

impl HysUdpPacket {
    /// `decode` method, `encode` has been moved to Fragments
    pub fn decode(buf: &mut BytesMut) -> anyhow::Result<Self> {
        if buf.len() < 4 + 2 + 1 + 1 {
            return Err(anyhow!("packet too short"));
        }
        let session_id = buf.get_u32();
        let pkt_id = buf.get_u16();
        let frag_id = buf.get_u8();
        let frag_count = buf.get_u8();
        let addr_len = VarInt::decode(buf).map_err(|_| anyhow!(""))?.into_inner();
        let addr_len = usize::try_from(addr_len).unwrap_or(usize::MAX);
        // `addr_len` is attacker-controlled; guard against an oversized value
        // so `split_to` cannot panic on a malformed datagram.
        if buf.remaining() < addr_len {
            return Err(anyhow!(
                "hysteria2 udp packet: address length out of bounds"
            ));
        }
        let addr: Vec<u8> = buf.split_to(addr_len).into();
        let data = buf.split().to_vec();
        Ok(Self {
            session_id,
            pkt_id,
            frag_id,
            frag_count,
            addr: to_socksaddr(&addr)?,
            data,
        })
    }
}

fn to_socksaddr(bytes: &[u8]) -> std::io::Result<SocksAddr> {
    let addr_str = std::str::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid UTF-8 in address",
        )
    })?;

    // Split the string at ':' to get host and port
    let (host, port_str) = addr_str.rsplit_once(':').ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Address must be in host:port format",
        )
    })?;

    // Parse the port
    let port = port_str.parse::<u16>().map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "Invalid port number")
    })?;

    // Try parsing as SocketAddr first
    if let Ok(sock_addr) = std::net::SocketAddr::from_str(addr_str) {
        Ok(SocksAddr::Ip(sock_addr))
    } else {
        // If not a valid IP address, treat as domain. `try_from` enforces
        // the 255-byte domain limit that SOCKS-style addresses rely on.
        SocksAddr::try_from((host.to_string(), port))
    }
}

/// Iterator over fragments of a packet
#[derive(Debug)]
pub struct Fragments<'a, P> {
    session_id: u32,
    pkt_id: u16,
    addr: (Vec<u8>, VarInt),
    frag_total: u8,
    next_frag_id: u8,
    next_frag_start: usize,
    payload: P,
    // used for fragment, not a actual field of packet
    max_pkt_size: usize,
    fixed_size: usize,
    _marker: std::marker::PhantomData<&'a P>,
}

impl<'a, P> Fragments<'a, P>
where
    P: AsRef<[u8]> + 'a,
{
    pub fn new(
        session_id: u32,
        pkt_id: u16,
        addr: SocksAddr,
        max_pkt_size: usize,
        payload: P,
    ) -> Self {
        let addr = addr.to_string().into_bytes();
        let addr_var = VarInt::from_u32(addr.len() as u32);

        let fixed_size = 4 + 2 + 1 + 1 + addr.len() + var_size(addr_var);
        // `max_pkt_size` comes from the peer-advertised max datagram size and
        // `fixed_size` grows with the (attacker-influenced) address length.
        // Clamp to at least 1 so the `div_ceil` below can neither underflow nor
        // divide by zero when the header does not fit the advertised datagram.
        let max_data_size = max_pkt_size.saturating_sub(fixed_size).max(1);
        // TODO: report warning when frag_total > u8::MAX
        let frag_total = payload.as_ref().len().div_ceil(max_data_size) as u8;

        Self {
            session_id,
            pkt_id,
            addr: (addr, addr_var),
            frag_total,
            next_frag_id: 0,
            next_frag_start: 0,
            payload,
            max_pkt_size,
            fixed_size,
            _marker: std::marker::PhantomData,
        }
    }
}

impl<'a, P> Iterator for Fragments<'a, P>
where
    P: AsRef<[u8]> + 'a,
{
    type Item = Bytes;

    fn next(&mut self) -> Option<Self::Item> {
        if self.next_frag_id < self.frag_total {
            let max_payload_size =
                self.max_pkt_size.saturating_sub(self.fixed_size).max(1);
            let next_frag_end = (self.next_frag_start + max_payload_size)
                .min(self.payload.as_ref().len());
            let payload =
                &self.payload.as_ref()[self.next_frag_start..next_frag_end];

            let mut buf = BytesMut::new();
            buf.reserve(self.fixed_size + payload.len());

            buf.put_u32(self.session_id);
            buf.put_u16(self.pkt_id);
            buf.put_u8(self.next_frag_id);
            buf.put_u8(self.frag_total);
            self.addr.1.encode(&mut buf);
            buf.put_slice(self.addr.0.as_slice());
            buf.put_slice(payload);
            let frag = buf.freeze();

            self.next_frag_id += 1;
            self.next_frag_start = next_frag_end;

            Some(frag)
        } else {
            None
        }
    }
}

impl<P> ExactSizeIterator for Fragments<'_, P>
where
    P: AsRef<[u8]>,
{
    fn len(&self) -> usize {
        self.frag_total as usize
    }
}

#[derive(Default)]
pub struct Defragger {
    pub pkt_id: u16,
    pub frags: Vec<Option<HysUdpPacket>>,
    pub cnt: u16,
}

impl Defragger {
    pub fn feed(&mut self, pkt: HysUdpPacket) -> Option<HysUdpPacket> {
        if pkt.frag_count == 1 {
            return Some(pkt);
        }
        if pkt.frag_count <= pkt.frag_id {
            tracing::warn!(
                "invalid frag, id, count: {}, {}",
                pkt.frag_id,
                pkt.frag_count
            );
            return None;
        }
        let frag_id = pkt.frag_id as usize;

        if pkt.pkt_id != self.pkt_id || pkt.frag_count as usize != self.frags.len() {
            // new packet, overwrite the old one
            // if the new packet frags is 1, should already return
            self.pkt_id = pkt.pkt_id;
            self.frags.clear();
            self.frags.resize(pkt.frag_count as usize, None);
            self.cnt = 0;
            self.frags[frag_id] = Some(pkt);
            self.cnt += 1;
        } else if frag_id < self.frags.len() && self.frags[frag_id].is_none() {
            self.frags[frag_id] = Some(pkt);
            self.cnt += 1;
            if self.cnt as usize == self.frags.len() {
                // now we have all fragments
                let frags = std::mem::take(&mut self.frags);
                let mut iters = frags.into_iter().map(|x| x.unwrap());
                let mut pkt0 = iters.next().unwrap();
                pkt0.frag_count = 1;
                pkt0.frag_id = 0;
                for pkt in iters {
                    pkt0.data.extend_from_slice(&pkt.data);
                }
                return Some(pkt0);
            }
        }
        None
    }
}

#[test]
fn hy2_resp_parse() {
    let mut src = BytesMut::from(&[0x00, 0x03, 0x61, 0x62, 0x63, 0x00][..]);
    let msg = Hy2TcpCodec.decode(&mut src).unwrap().unwrap();
    assert!(msg.status == 0);
    assert!(msg.msg == "abc");

    let mut src = BytesMut::from(&[0x01, 0x00, 0x00][..]);
    let msg = Hy2TcpCodec.decode(&mut src).unwrap().unwrap();
    assert!(msg.status == 0x1);
    assert!(msg.msg.is_empty());
}

#[test]
fn test_decode_addr() {
    let socket_addr = std::net::SocketAddr::from(([127, 0, 0, 1], 80));
    let addr = SocksAddr::Ip(socket_addr);
    let addr_bytes = addr.to_string().into_bytes();
    let decoded_addr = to_socksaddr(&addr_bytes).unwrap();
    assert_eq!(addr, decoded_addr);

    let addr = SocksAddr::Domain("example.com".to_string(), 80);
    let addr_bytes = addr.to_string().into_bytes();
    let decoded_addr = to_socksaddr(&addr_bytes).unwrap();
    assert_eq!(addr, decoded_addr);
}

#[test]
fn udp_decode_oversized_addr_len_does_not_panic() {
    // header (session_id, pkt_id, frag_id, frag_count) + a varint addr_len of
    // 63 (single-byte varint) but no address bytes following. Must return Err,
    // not panic in `split_to`.
    let mut buf = BytesMut::new();
    buf.put_u32(1); // session_id
    buf.put_u16(1); // pkt_id
    buf.put_u8(0); // frag_id
    buf.put_u8(1); // frag_count
    buf.put_u8(63); // varint addr_len = 63, but zero address bytes follow
    let err = HysUdpPacket::decode(&mut buf);
    assert!(err.is_err(), "oversized addr_len must be a decode error");
}

#[test]
fn tcp_req_codec_waits_for_partial_frame() {
    // A truncated request (only the first byte of the 2-byte request-ID varint)
    // must yield Ok(None) so the framed reader waits for more bytes, rather
    // than erroring and dropping the stream.
    let mut req = BytesMut::new();
    const REQ_ID: VarInt = VarInt::from_u32(0x401);
    REQ_ID.encode(&mut req);
    // keep only the first byte of the (2-byte) request-id varint
    let mut partial = BytesMut::from(&req[..1]);
    let out = Hy2TcpReqCodec.decode(&mut partial).unwrap();
    assert!(out.is_none(), "partial frame should decode to None");
}

/// Encode a Hy2 TCP request frame (as the client does) for decoder tests.
#[cfg(test)]
fn encode_tcp_req(addr: &str, padding_len: usize) -> BytesMut {
    let mut buf = BytesMut::new();
    VarInt::from_u32(0x401).encode(&mut buf);
    VarInt::from_u32(addr.len() as u32).encode(&mut buf);
    buf.put_slice(addr.as_bytes());
    VarInt::from_u32(padding_len as u32).encode(&mut buf);
    buf.put_slice(&vec![0u8; padding_len]);
    buf
}

#[test]
fn tcp_req_codec_decodes_full_frame() {
    let mut buf = encode_tcp_req("example.com:443", 16);
    let req = Hy2TcpReqCodec
        .decode(&mut buf)
        .unwrap()
        .expect("a full frame should decode");
    assert_eq!(req.addr, SocksAddr::Domain("example.com".into(), 443));
    assert!(buf.is_empty(), "the whole frame should be consumed");
}

#[test]
fn tcp_req_codec_rejects_oversized_lengths() {
    // addr_len far beyond MAX_ADDR_LEN must be a hard error, not unbounded
    // buffering.
    let mut buf = BytesMut::new();
    VarInt::from_u32(0x401).encode(&mut buf);
    VarInt::from_u32(1_000_000).encode(&mut buf); // addr_len ≫ MAX_ADDR_LEN
    assert!(Hy2TcpReqCodec.decode(&mut buf).is_err());

    // padding_len far beyond MAX_PADDING_LEN must likewise be rejected.
    let mut buf = BytesMut::new();
    VarInt::from_u32(0x401).encode(&mut buf);
    VarInt::from_u32(3).encode(&mut buf);
    buf.put_slice(b"a:1");
    VarInt::from_u32(10_000_000).encode(&mut buf); // padding_len ≫ MAX_PADDING_LEN
    assert!(Hy2TcpReqCodec.decode(&mut buf).is_err());
}

#[test]
fn tcp_resp_codec_waits_for_partial_frame() {
    let mut full = BytesMut::new();
    full.put_u8(0x00);
    VarInt::from_u32(2).encode(&mut full);
    full.put_slice(b"ok");
    VarInt::from_u32(300).encode(&mut full); // 2-byte varint
    full.put_slice(&[0u8; 300]);
    full.put_slice(b"payload");

    let frame_len = full.len() - b"payload".len();
    // Every strict prefix of the frame must wait for more bytes and leave the
    // buffer untouched.
    for cut in 0..frame_len {
        let mut partial = BytesMut::from(&full[..cut]);
        assert!(
            Hy2TcpCodec.decode(&mut partial).unwrap().is_none(),
            "cut={cut}"
        );
        assert_eq!(partial.len(), cut);
    }

    let resp = Hy2TcpCodec.decode(&mut full).unwrap().unwrap();
    assert_eq!(resp.status, 0x00);
    assert_eq!(resp.msg, "ok");
    assert_eq!(&full[..], b"payload", "trailing payload must stay buffered");
}

#[test]
fn tcp_resp_codec_rejects_oversized_lengths() {
    let mut buf = BytesMut::new();
    buf.put_u8(0x00);
    VarInt::from_u32(1_000_000).encode(&mut buf);
    assert!(Hy2TcpCodec.decode(&mut buf).is_err());

    let mut buf = BytesMut::new();
    buf.put_u8(0x00);
    VarInt::from_u32(0).encode(&mut buf);
    VarInt::from_u32(10_000_000).encode(&mut buf);
    assert!(Hy2TcpCodec.decode(&mut buf).is_err());

    // 8-byte varints must not wrap to a small length on 32-bit targets.
    let mut buf = BytesMut::new();
    buf.put_u8(0x00);
    VarInt::from_u64(1 << 32).unwrap().encode(&mut buf);
    VarInt::from_u32(0).encode(&mut buf);
    assert!(Hy2TcpCodec.decode(&mut buf).is_err());

    let mut buf = BytesMut::new();
    buf.put_u8(0x00);
    VarInt::from_u32(0).encode(&mut buf);
    VarInt::from_u64(1 << 32).unwrap().encode(&mut buf);
    assert!(Hy2TcpCodec.decode(&mut buf).is_err());
}

#[test]
fn varint_lengths_saturate_instead_of_wrapping() {
    // 2^32 wraps to 0 under `as usize` on 32-bit targets.
    let mut buf = BytesMut::new();
    VarInt::from_u32(0x401).encode(&mut buf);
    VarInt::from_u64(1 << 32).unwrap().encode(&mut buf);
    assert!(Hy2TcpReqCodec.decode(&mut buf).is_err());

    let mut buf = BytesMut::new();
    VarInt::from_u32(0x401).encode(&mut buf);
    VarInt::from_u32(3).encode(&mut buf);
    buf.put_slice(b"a:1");
    VarInt::from_u64(1 << 32).unwrap().encode(&mut buf);
    assert!(Hy2TcpReqCodec.decode(&mut buf).is_err());

    let mut buf = BytesMut::new();
    buf.put_u32(1);
    buf.put_u16(1);
    buf.put_u8(0);
    buf.put_u8(1);
    VarInt::from_u64((1 << 32) + 3).unwrap().encode(&mut buf);
    buf.put_slice(b"a:1");
    assert!(HysUdpPacket::decode(&mut buf).is_err());
}

#[test]
fn tcp_resp_codec_rejects_invalid_utf8() {
    let mut buf = BytesMut::new();
    buf.put_u8(0x01);
    VarInt::from_u32(2).encode(&mut buf);
    buf.put_slice(&[0xff, 0xfe]);
    VarInt::from_u32(0).encode(&mut buf);
    let err = Hy2TcpCodec.decode(&mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidData);
}

#[test]
fn truncated_frame_at_eof_is_unexpected_eof() {
    let mut buf = BytesMut::from(&[0x00, 0x05, b'a'][..]);
    let err = Hy2TcpCodec.decode_eof(&mut buf).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    assert!(
        Hy2TcpCodec
            .decode_eof(&mut BytesMut::new())
            .unwrap()
            .is_none()
    );

    let mut req = encode_tcp_req("a:1", 8);
    req.truncate(req.len() - 1);
    let Err(err) = Hy2TcpReqCodec.decode_eof(&mut req) else {
        panic!("truncated request must error at EOF");
    };
    assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
}

#[test]
fn tcp_resp_encode_decode_roundtrip() {
    let mut buf = BytesMut::new();
    Hy2TcpRespEncoder
        .encode(Hy2TcpResp::ok(), &mut buf)
        .unwrap();
    let resp = Hy2TcpCodec.decode(&mut buf).unwrap().unwrap();
    assert_eq!(resp.status, 0x00);
    assert!(resp.msg.is_empty());
}

#[test]
fn hy2_udp_packet_rejects_overlong_domain() {
    let host = "a".repeat(300);
    assert!(to_socksaddr(format!("{host}:443").as_bytes()).is_err());
    assert_eq!(
        to_socksaddr(b"example.com:443").unwrap(),
        SocksAddr::Domain("example.com".into(), 443)
    );
}
