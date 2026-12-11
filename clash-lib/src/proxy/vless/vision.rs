use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use bytes::{BufMut, BytesMut};

use crate::{
    common::io::chunked::{ChunkDecoder, ChunkEncoder, ChunkedStream, Frame},
    proxy::{AnyStream, transport::VisionOptions},
};

/// Vision command bytes (first byte of each frame header).
///
/// Source: Xray-core `proxy/proxy.go` (`CommandPadding*` constants).
const CMD_PADDING_CONTINUE: u8 = 0x00; // more Vision frames coming
const CMD_PADDING_END: u8 = 0x01; // last Vision frame, do not splice yet
const CMD_PADDING_DIRECT: u8 = 0x02; // last Vision frame, enter splice mode

/// A frame's content length is a `u16`; larger writes are split.
const MAX_FRAME_CONTENT: usize = u16::MAX as usize;

/// Length of the user UUID that prefixes the first frame in each direction.
const UUID_LEN: usize = 16;
/// `[command: u8][content_len: u16][padding_len: u16]`
const FRAME_HEADER: usize = 5;

/// Wraps a VLESS stream with Vision framing (xtls-rprx-vision flow).
///
/// ## Wire format (Xray-core `XtlsPadding`)
///
/// ```text
/// First frame only:   [UUID: 16 bytes]
/// Every frame:        [command: u8]
///                     [content_len: u16 big-endian]
///                     [padding_len: u16 big-endian]
///                     [content: content_len bytes]   ← actual TLS record
///                     [padding: padding_len bytes]   ← random, discarded by receiver
/// ```
///
/// ## Commands
/// - `0x00` `PaddingContinue`: more Vision frames follow.
/// - `0x01` `PaddingEnd`:      last Vision frame; stay in framed mode.
/// - `0x02` `PaddingDirect`:   last Vision frame; enter XTLS-splice (raw) mode.
///
/// ## XTLS-splice mode
/// Only the server decides to splice: once it has recognised the proxied
/// traffic as TLS 1.3 it sends `CMD_PADDING_DIRECT` (0x02) and leaves the outer
/// TLS layer (Xray-core `proxy/proxy.go`, `VisionWriter.WriteMultiBuffer`).
/// The client therefore never sends `CMD_PADDING_DIRECT` and keeps its whole
/// uplink framed inside TLS; the server's uplink reader follows suit, because
/// it only goes raw after receiving that command.  On the downlink,
/// `VisionStream` signals `CMD_PADDING_DIRECT` through the optional
/// `Arc<AtomicBool>` shared with the `SplicableTlsStream` below.
pub type VisionStream = ChunkedStream<AnyStream, VisionCodec>;

pub struct VisionCodec {
    /// User UUID to prepend to the very first written frame, then `None`.
    user_uuid: Option<[u8; UUID_LEN]>,
    /// Whether the server's UUID prefix has been consumed.
    server_uuid_consumed: bool,
    /// Set on `CMD_PADDING_DIRECT` so the TLS layer below reads raw.
    read_splice_flag: Option<Arc<AtomicBool>>,
}

/// Create a `VisionStream`.
///
/// Pass `Some(VisionOptions)` when the underlying transport is Reality, to
/// enable XTLS-splice: once the server sends `CMD_PADDING_DIRECT`, the flag
/// inside `opts` signals `SplicableTlsStream` to bypass Reality TLS for
/// reads.  Pass `None` for plain TLS (no splice).
pub fn new_vision_stream(
    inner: AnyStream,
    uuid: String,
    opts: Option<VisionOptions>,
) -> io::Result<VisionStream> {
    let uuid_bytes = uuid::Uuid::parse_str(&uuid)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid UUID"))?
        .into_bytes();
    Ok(ChunkedStream::new(
        inner,
        VisionCodec {
            user_uuid: Some(uuid_bytes),
            server_uuid_consumed: false,
            read_splice_flag: opts.map(|o| o.read_flag),
        },
    ))
}

impl ChunkDecoder for VisionCodec {
    fn header_len(&self) -> usize {
        if self.server_uuid_consumed {
            FRAME_HEADER
        } else {
            UUID_LEN + FRAME_HEADER
        }
    }

    fn body_len(&mut self, header: &[u8]) -> io::Result<usize> {
        let h = &header[header.len() - FRAME_HEADER..];
        let content_len = u16::from_be_bytes([h[1], h[2]]) as usize;
        let padding_len = u16::from_be_bytes([h[3], h[4]]) as usize;
        Ok(content_len + padding_len)
    }

    fn decode(&mut self, frame: &mut [u8]) -> io::Result<Frame> {
        let hl = self.header_len();
        self.server_uuid_consumed = true;
        let h = &frame[hl - FRAME_HEADER..hl];
        let command = h[0];
        let content = hl..hl + u16::from_be_bytes([h[1], h[2]]) as usize;
        Ok(match command {
            // Vision framing done, stay in TLS.
            CMD_PADDING_END => Frame::Last(content),
            // Vision framing done, the server leaves TLS (XTLS-splice).
            CMD_PADDING_DIRECT => {
                if let Some(flag) = &self.read_splice_flag {
                    flag.store(true, Ordering::Release);
                }
                Frame::Last(content)
            }
            _ => Frame::Data(content),
        })
    }
}

impl ChunkEncoder for VisionCodec {
    fn max_payload(&self) -> usize {
        MAX_FRAME_CONTENT
    }

    /// The uplink never switches to direct copy, so every write is a
    /// `CMD_PADDING_CONTINUE` frame; the Xray server keeps unpadding for as
    /// long as the command is `0x00`.
    fn encode(&mut self, data: &[u8], dst: &mut BytesMut) -> io::Result<()> {
        // UUID and random padding (at least 1 byte) on the first frame only.
        let padding_len: u16 = match self.user_uuid.take() {
            Some(uuid) => {
                dst.put_slice(&uuid);
                (rand::random::<u8>() as u16) + 1
            }
            None => 0,
        };
        dst.reserve(FRAME_HEADER + data.len() + padding_len as usize);
        dst.put_u8(CMD_PADDING_CONTINUE);
        dst.put_u16(data.len() as u16);
        dst.put_u16(padding_len);
        dst.put_slice(data);
        for _ in 0..padding_len {
            dst.put_u8(rand::random::<u8>());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

    const TEST_UUID_STR: &str = "5415d8e0-df92-3655-afa4-b79de66413f5";
    const TEST_UUID: [u8; 16] = [
        0x54, 0x15, 0xd8, 0xe0, 0xdf, 0x92, 0x36, 0x55, 0xaf, 0xa4, 0xb7, 0x9d,
        0xe6, 0x64, 0x13, 0xf5,
    ];

    fn make_vision_pair() -> (VisionStream, tokio::io::DuplexStream) {
        let (client, server) = tokio::io::duplex(65536);
        (
            new_vision_stream(Box::new(client), TEST_UUID_STR.to_owned(), None)
                .unwrap(),
            server,
        )
    }

    fn make_vision_pair_with_splice_flags()
    -> (VisionStream, tokio::io::DuplexStream, Arc<AtomicBool>) {
        let (client, server) = tokio::io::duplex(65536);
        let read_flag = Arc::new(AtomicBool::new(false));
        let opts = VisionOptions {
            read_flag: Arc::clone(&read_flag),
        };
        (
            new_vision_stream(
                Box::new(client),
                TEST_UUID_STR.to_owned(),
                Some(opts),
            )
            .unwrap(),
            server,
            read_flag,
        )
    }

    // -----------------------------------------------------------------------
    // Write-side tests
    // -----------------------------------------------------------------------

    /// Parse a Vision frame starting at `buf[offset]`.
    /// Returns `(command, content, padding_len, next_offset)`.
    fn parse_frame(buf: &[u8], offset: usize) -> (u8, Vec<u8>, u16, usize) {
        let cmd = buf[offset];
        let clan = u16::from_be_bytes([buf[offset + 1], buf[offset + 2]]) as usize;
        let plen = u16::from_be_bytes([buf[offset + 3], buf[offset + 4]]);
        let content = buf[offset + 5..offset + 5 + clan].to_vec();
        let next = offset + 5 + clan + plen as usize;
        (cmd, content, plen, next)
    }

    #[tokio::test]
    async fn test_write_first_frame_has_uuid_and_padding() {
        let (mut vs, mut server) = make_vision_pair();

        let payload = b"hello";
        vs.write_all(payload).await.unwrap();
        vs.flush().await.unwrap();

        let mut received = vec![0u8; 65536];
        let n = server.read(&mut received).await.unwrap();
        let received = &received[..n];

        // First 16 bytes: UUID
        assert_eq!(&received[..16], &TEST_UUID);

        // Frame header at offset 16
        let (cmd, content, plen, _) = parse_frame(received, 16);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, payload);
        assert!(plen > 0, "first frame should carry padding");
    }

    #[tokio::test]
    async fn test_write_second_frame_no_uuid_no_padding() {
        let (mut vs, mut server) = make_vision_pair();

        vs.write_all(b"first").await.unwrap();
        vs.flush().await.unwrap();

        let mut buf = vec![0u8; 65536];
        let _ = server.read(&mut buf).await.unwrap(); // drain first frame

        let payload = b"second";
        vs.write_all(payload).await.unwrap();
        vs.flush().await.unwrap();

        let n = server.read(&mut buf).await.unwrap();
        let received = &buf[..n];

        // No UUID prefix on second frame.
        let (cmd, content, plen, _) = parse_frame(received, 0);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, payload);
        assert_eq!(plen, 0);
    }

    /// Only the server switches to direct copy, so ApplicationData must be
    /// framed like any other payload and later writes must stay framed too
    /// (a client-side `CMD_PADDING_DIRECT` would make the server read raw
    /// bytes while this side still encrypts).
    #[tokio::test]
    async fn test_write_app_data_stays_framed() {
        let (mut vs, mut server) = make_vision_pair();

        // A fake TLS ApplicationData record.
        let app_data = [0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4];
        let written = vs.write(&app_data).await.unwrap();
        assert_eq!(written, app_data.len());
        vs.flush().await.unwrap();

        let mut buf = vec![0u8; 65536];
        let n = server.read(&mut buf).await.unwrap();
        let received = &buf[..n];

        // UUID prefix on first frame, then a plain Continue frame.
        assert_eq!(&received[..16], &TEST_UUID);
        let (cmd, content, ..) = parse_frame(received, 16);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, app_data);

        // The next write must still be Vision-framed.
        let payload = b"more app data";
        assert_eq!(vs.write(payload).await.unwrap(), payload.len());
        vs.flush().await.unwrap();

        let n = server.read(&mut buf).await.unwrap();
        let (cmd, content, plen, next) = parse_frame(&buf[..n], 0);
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, payload);
        assert_eq!(plen, 0);
        assert_eq!(next, n, "exactly one frame on the wire");
    }

    /// Read exactly one Vision frame (no UUID prefix) off the wire.
    async fn read_frame(server: &mut tokio::io::DuplexStream) -> (u8, Vec<u8>, u16) {
        let mut head = [0u8; 5];
        server.read_exact(&mut head).await.unwrap();
        let content_len = u16::from_be_bytes([head[1], head[2]]) as usize;
        let padding_len = u16::from_be_bytes([head[3], head[4]]);
        let mut content = vec![0u8; content_len];
        server.read_exact(&mut content).await.unwrap();
        let mut padding = vec![0u8; padding_len as usize];
        server.read_exact(&mut padding).await.unwrap();
        (head[0], content, padding_len)
    }

    /// A caller may switch buffers after `Pending` (e.g. a cancelled write in
    /// `select!`).  The returned count must never exceed the current buffer,
    /// and bytes reported as written must actually reach the wire.
    #[tokio::test]
    async fn test_write_after_pending_with_different_buffer() {
        // Tiny pipe so the first frame cannot be written in one go.
        let (client, mut server) = tokio::io::duplex(8);
        let mut vs =
            new_vision_stream(Box::new(client), TEST_UUID_STR.to_owned(), None)
                .unwrap();
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // The frame is accepted even though the pipe is full.
        let first = [0xaau8; 100];
        match Pin::new(&mut vs).poll_write(&mut cx, &first) {
            Poll::Ready(Ok(n)) => assert_eq!(n, first.len()),
            other => panic!("unexpected {other:?}"),
        }

        // A different, shorter buffer must not be reported as written while
        // the earlier frame is still pending.
        assert!(Pin::new(&mut vs).poll_write(&mut cx, b"z").is_pending());

        let reader = tokio::spawn(async move {
            let mut uuid = [0u8; 16];
            server.read_exact(&mut uuid).await.unwrap();
            assert_eq!(uuid, TEST_UUID);
            let (cmd, content, _) = read_frame(&mut server).await;
            assert_eq!(cmd, CMD_PADDING_CONTINUE);
            assert_eq!(content, [0xaau8; 100]);
            let (cmd, content, plen) = read_frame(&mut server).await;
            assert_eq!(cmd, CMD_PADDING_CONTINUE);
            assert_eq!(content, b"z");
            assert_eq!(plen, 0);
        });

        assert_eq!(vs.write(b"z").await.unwrap(), 1);
        vs.flush().await.unwrap();
        reader.await.unwrap();
    }

    /// `content_len` is a `u16`: a larger write is split into several frames
    /// instead of silently truncating the length field.
    #[tokio::test]
    async fn test_write_splits_payload_larger_than_u16() {
        let (client, mut server) = tokio::io::duplex(1 << 20);
        let mut vs =
            new_vision_stream(Box::new(client), TEST_UUID_STR.to_owned(), None)
                .unwrap();

        let payload = vec![0x5au8; MAX_FRAME_CONTENT + 100];
        let written = vs.write(&payload).await.unwrap();
        assert_eq!(written, MAX_FRAME_CONTENT, "first frame is capped");
        vs.flush().await.unwrap();

        let mut uuid = [0u8; 16];
        server.read_exact(&mut uuid).await.unwrap();
        assert_eq!(&uuid, &TEST_UUID);
        let (cmd, content, _) = read_frame(&mut server).await;
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content.len(), MAX_FRAME_CONTENT);
        assert_eq!(content, payload[..MAX_FRAME_CONTENT]);

        // Remainder goes out as its own frame.
        let rest = &payload[MAX_FRAME_CONTENT..];
        assert_eq!(vs.write(rest).await.unwrap(), rest.len());
        vs.flush().await.unwrap();
        let (cmd, content, plen) = read_frame(&mut server).await;
        assert_eq!(cmd, CMD_PADDING_CONTINUE);
        assert_eq!(content, rest);
        assert_eq!(plen, 0);
    }

    // -----------------------------------------------------------------------
    // Read-side tests
    // -----------------------------------------------------------------------

    /// Build a server-side first Vision frame (with UUID prefix).
    fn server_first_frame(
        uuid: &[u8; 16],
        command: u8,
        content: &[u8],
        padding_len: u16,
    ) -> Vec<u8> {
        let mut v = uuid.to_vec();
        v.push(command);
        v.push((content.len() >> 8) as u8);
        v.push(content.len() as u8);
        v.push((padding_len >> 8) as u8);
        v.push(padding_len as u8);
        v.extend_from_slice(content);
        v.resize(v.len() + padding_len as usize, 0x00); // zero padding
        v
    }

    /// Build a subsequent Vision frame (no UUID prefix).
    fn server_frame(command: u8, content: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(5 + content.len());
        v.push(command);
        v.push((content.len() >> 8) as u8);
        v.push(content.len() as u8);
        v.push(0); // padding_len hi
        v.push(0); // padding_len lo
        v.extend_from_slice(content);
        v
    }

    #[tokio::test]
    async fn test_read_decodes_first_server_frame() {
        let (mut vs, mut server) = make_vision_pair();

        let tls_hello = b"server hello";
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_CONTINUE,
                tls_hello,
                10,
            ))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], tls_hello);
    }

    #[tokio::test]
    async fn test_read_skips_padding_in_frames() {
        let (mut vs, mut server) = make_vision_pair();

        let payload = b"cert data";
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_CONTINUE,
                payload,
                32,
            ))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], payload);
    }

    #[tokio::test]
    async fn test_read_switches_to_direct_on_cmd_direct() {
        let (mut vs, mut server) = make_vision_pair();

        let tls_finished = b"finished";
        let raw_after = b"\x17\x03\x03\x00\x05hello";

        // First frame: continue; second frame: direct (triggers splice).
        let mut msg =
            server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, tls_finished, 0);
        msg.extend(server_frame(CMD_PADDING_DIRECT, b"last-vision"));
        msg.extend_from_slice(raw_after);
        server.write_all(&msg).await.unwrap();
        drop(server);

        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();

        // Content from both Vision frames, then raw splice bytes.
        let mut expected = tls_finished.to_vec();
        expected.extend_from_slice(b"last-vision");
        expected.extend_from_slice(raw_after);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn test_read_switches_to_direct_on_cmd_end() {
        let (mut vs, mut server) = make_vision_pair();

        let content = b"end-frame-content";
        let raw_after = b"direct-data";

        let mut msg = server_first_frame(&TEST_UUID, CMD_PADDING_END, content, 0);
        msg.extend_from_slice(raw_after);
        server.write_all(&msg).await.unwrap();
        drop(server);

        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();

        let mut expected = content.to_vec();
        expected.extend_from_slice(raw_after);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn test_read_cmd_end_does_not_trigger_splice_flag() {
        let (mut vs, mut server, read_flag) = make_vision_pair_with_splice_flags();

        let content = b"end-frame-content";
        server
            .write_all(&server_first_frame(&TEST_UUID, CMD_PADDING_END, content, 0))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], content);
        assert!(
            !read_flag.load(Ordering::Acquire),
            "CMD_PADDING_END must not enable XTLS splice"
        );
    }

    #[tokio::test]
    async fn test_read_cmd_direct_triggers_splice_flag() {
        let (mut vs, mut server, read_flag) = make_vision_pair_with_splice_flags();

        let content = b"direct-frame-content";
        server
            .write_all(&server_first_frame(
                &TEST_UUID,
                CMD_PADDING_DIRECT,
                content,
                0,
            ))
            .await
            .unwrap();

        let mut out = vec![0u8; 64];
        let n = vs.read(&mut out).await.unwrap();
        assert_eq!(&out[..n], content);
        assert!(
            read_flag.load(Ordering::Acquire),
            "CMD_PADDING_DIRECT must enable XTLS splice"
        );
    }

    #[tokio::test]
    async fn test_read_multiple_continue_frames() {
        let (mut vs, mut server) = make_vision_pair();

        let part1 = b"chunk1";
        let part2 = b"chunk2";

        let mut msg = server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, part1, 0);
        msg.extend(server_frame(CMD_PADDING_DIRECT, part2));
        server.write_all(&msg).await.unwrap();
        drop(server);

        let mut out = Vec::new();
        vs.read_to_end(&mut out).await.unwrap();

        let mut expected = part1.to_vec();
        expected.extend_from_slice(part2);
        assert_eq!(out, expected);
    }

    #[tokio::test]
    async fn test_read_frames_split_anywhere() {
        use crate::common::io::chunked::tests::{Scripted, Step};

        let mut wire =
            server_first_frame(&TEST_UUID, CMD_PADDING_CONTINUE, b"one", 3);
        wire.extend(server_frame(CMD_PADDING_CONTINUE, b"two"));
        wire.extend(server_frame(CMD_PADDING_DIRECT, b"three"));
        wire.extend_from_slice(b"raw");
        for cut in 1..wire.len() {
            let inner = Scripted::new(vec![
                Step::Data(wire[..cut].to_vec()),
                Step::Pending,
                Step::Data(wire[cut..].to_vec()),
            ]);
            let mut vs =
                new_vision_stream(Box::new(inner), TEST_UUID_STR.to_owned(), None)
                    .unwrap();
            let mut out = Vec::new();
            vs.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"onetwothreeraw", "cut {cut}");
        }
    }
}
