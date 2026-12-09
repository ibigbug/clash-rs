//! Moves 1-RTT packet protection off quinn's connection driver.
//!
//! quinn builds, encrypts and header-protects every packet inside the
//! connection driver, a single task per connection. With UDP sends moved to
//! [`super::offload::OffloadSocket`], AES-GCM sealing is the largest share of
//! that task at multi-Gbit rates.
//!
//! The wrappers here hand quinn 1-RTT keys whose `encrypt` only records what
//! to do, plus a copy of the packet's header. quinn then passes the transmit
//! to `OffloadSocket::try_send`, which claims the records for the packets in
//! it; the sender thread applies packet and header protection to its own copy
//! right before `sendmsg`. quinn never reads a packet back after protecting
//! it (`PartialEncode::finish` is its last touch), so deferring is invisible
//! to it. Initial, Handshake and 0-RTT packets are protected inline as usual.
//!
//! Records are matched by content, not by address: quinn can move its send
//! buffer (`Vec::reserve`) after finishing the first datagram of a transmit.
//! A 1-RTT packet has a short header, so it is always the last packet of its
//! datagram and ends at the datagram's end; its header is still plaintext
//! (header protection is deferred too) and holds the destination connection
//! ID and packet number, which identify it.

use std::{
    any::Any,
    sync::{Arc, Mutex},
};

use bytes::BytesMut;
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError,
    crypto::{
        self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys,
        PacketKey,
    },
    transport_parameters::TransportParameters,
};

/// Longest short header: flags, a 20-byte connection ID, a 4-byte number.
const MAX_SHORT_HEADER: usize = 25;

/// Bound on unclaimed jobs; far above what one poll of quinn produces.
const MAX_PENDING: usize = 4096;

/// One packet whose protection was deferred.
pub struct Job {
    /// Address of the packet when it was encrypted, used only to pair it
    /// with the header protection call that immediately follows.
    ptr: usize,
    pn: u64,
    header_len: usize,
    pub len: usize,
    /// The packet's unprotected header, which identifies it in a transmit.
    prefix: [u8; MAX_SHORT_HEADER],
    packet_key: Arc<dyn PacketKey>,
    header: Option<(usize, Arc<dyn HeaderKey>)>,
}

impl Job {
    fn prefix(&self) -> &[u8] {
        &self.prefix[..self.header_len.min(MAX_SHORT_HEADER)]
    }

    /// Whether `datagram` ends with this job's packet.
    fn ends(&self, datagram: &[u8]) -> bool {
        datagram.len() >= self.len
            && datagram[datagram.len() - self.len..].starts_with(self.prefix())
    }

    /// Apply packet then header protection, exactly as quinn would have.
    pub fn apply(&self, packet: &mut [u8]) {
        self.packet_key.encrypt(self.pn, packet, self.header_len);
        if let Some((pn_offset, header_key)) = &self.header {
            header_key.encrypt(*pn_offset, packet);
        }
    }
}

/// Packets of one connection whose protection is pending.
#[derive(Default)]
pub struct Deferral {
    jobs: Mutex<Vec<Job>>,
}

impl Deferral {
    /// Claim the jobs for the packets in `contents`, quinn's buffer for the
    /// transmit about to be sent, as (offset in `contents`, job). Jobs for
    /// other transmits stay queued.
    ///
    /// Returns `None` if a datagram that starts with a short header has no
    /// job: every 1-RTT packet of this connection is deferred, so that
    /// packet would go out unprotected. (The endpoint's stateless resets
    /// also look like that; dropping one is harmless.)
    pub fn take(
        &self,
        contents: &[u8],
        segment_size: Option<usize>,
    ) -> Option<Vec<(usize, Job)>> {
        let mut jobs = self.jobs.lock().unwrap();
        let segment = segment_size.unwrap_or(contents.len()).max(1);
        let mut claimed = Vec::new();
        for (index, datagram) in contents.chunks(segment).enumerate() {
            let start = index * segment;
            match jobs.iter().position(|job| job.ends(datagram)) {
                Some(i) => {
                    let job = jobs.swap_remove(i);
                    claimed.push((start + datagram.len() - job.len, job));
                }
                None if is_short_header(datagram) => return None,
                None => {}
            }
        }
        // Keep the remaining jobs in order for their own transmits.
        jobs.sort_unstable_by_key(|job| job.pn);
        Some(claimed)
    }
}

fn is_short_header(datagram: &[u8]) -> bool {
    // The form and fixed bits are not covered by header protection.
    datagram.first().is_some_and(|b| b & 0xc0 == 0x40)
}

struct DeferredPacketKey {
    inner: Arc<dyn PacketKey>,
    deferral: Arc<Deferral>,
}

impl PacketKey for DeferredPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        if header_len > MAX_SHORT_HEADER || header_len > buf.len() {
            // Not a short header; cannot be matched later, so protect now.
            return self.inner.encrypt(packet, buf, header_len);
        }
        let mut prefix = [0; MAX_SHORT_HEADER];
        prefix[..header_len].copy_from_slice(&buf[..header_len]);
        let mut jobs = self.deferral.jobs.lock().unwrap();
        if jobs.len() >= MAX_PENDING {
            // quinn finished packets it never handed to the socket; their
            // jobs would otherwise pile up forever.
            tracing::error!("dropping {} stale deferred QUIC jobs", MAX_PENDING / 2);
            jobs.drain(..MAX_PENDING / 2);
        }
        jobs.push(Job {
            ptr: buf.as_ptr() as usize,
            pn: packet,
            header_len,
            len: buf.len(),
            prefix,
            packet_key: self.inner.clone(),
            header: None,
        });
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        self.inner.decrypt(packet, header, payload)
    }

    fn tag_len(&self) -> usize {
        self.inner.tag_len()
    }

    fn confidentiality_limit(&self) -> u64 {
        self.inner.confidentiality_limit()
    }

    fn integrity_limit(&self) -> u64 {
        self.inner.integrity_limit()
    }
}

struct DeferredHeaderKey {
    inner: Arc<dyn HeaderKey>,
    deferral: Arc<Deferral>,
}

impl HeaderKey for DeferredHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.inner.decrypt(pn_offset, packet)
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        // quinn calls this right after the packet key's `encrypt` for the
        // same packet; defer only if that one was deferred.
        let mut jobs = self.deferral.jobs.lock().unwrap();
        match jobs.last_mut() {
            Some(job)
                if job.header.is_none()
                    && job.ptr == packet.as_ptr() as usize
                    && job.len == packet.len() =>
            {
                job.header = Some((pn_offset, self.inner.clone()));
            }
            _ => {
                drop(jobs);
                self.inner.encrypt(pn_offset, packet)
            }
        }
    }

    fn sample_size(&self) -> usize {
        self.inner.sample_size()
    }
}

struct DeferredSession {
    inner: Box<dyn crypto::Session>,
    deferral: Arc<Deferral>,
    key_changes: u8,
}

impl DeferredSession {
    fn wrap_packet(&self, key: Box<dyn PacketKey>) -> Box<dyn PacketKey> {
        Box::new(DeferredPacketKey {
            inner: Arc::from(key),
            deferral: self.deferral.clone(),
        })
    }
}

impl crypto::Session for DeferredSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, side: Side) -> Keys {
        self.inner.initial_keys(dst_cid, side)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        self.inner.handshake_data()
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        self.inner.peer_identity()
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        self.inner.early_crypto()
    }

    fn early_data_accepted(&self) -> Option<bool> {
        self.inner.early_data_accepted()
    }

    fn is_handshaking(&self) -> bool {
        self.inner.is_handshaking()
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        self.inner.read_handshake(buf)
    }

    fn transport_parameters(
        &self,
    ) -> Result<Option<TransportParameters>, TransportError> {
        self.inner.transport_parameters()
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let keys = self.inner.write_handshake(buf)?;
        self.key_changes += 1;
        // A client's key changes are Handshake, then 1-RTT.
        if self.key_changes < 2 {
            return Some(keys);
        }
        let Keys { header, packet } = keys;
        Some(Keys {
            header: KeyPair {
                local: Box::new(DeferredHeaderKey {
                    inner: Arc::from(header.local),
                    deferral: self.deferral.clone(),
                }),
                remote: header.remote,
            },
            packet: KeyPair {
                local: self.wrap_packet(packet.local),
                remote: packet.remote,
            },
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let keys = self.inner.next_1rtt_keys()?;
        Some(KeyPair {
            local: self.wrap_packet(keys.local),
            remote: keys.remote,
        })
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        self.inner.is_valid_retry(orig_dst_cid, header, payload)
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        self.inner.export_keying_material(output, label, context)
    }
}

/// Client crypto config whose sessions defer 1-RTT protection into
/// `deferral`, which must be the one the connection's socket drains.
pub struct DeferredClientConfig {
    pub inner: Arc<dyn crypto::ClientConfig>,
    pub deferral: Arc<Deferral>,
}

impl crypto::ClientConfig for DeferredClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let inner =
            self.inner
                .clone()
                .start_session(version, server_name, params)?;
        Ok(Box::new(DeferredSession {
            inner,
            deferral: self.deferral.clone(),
            key_changes: 0,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inverts the payload; enough to tell protected bytes from plaintext.
    struct FlipKey;

    impl PacketKey for FlipKey {
        fn encrypt(&self, _packet: u64, buf: &mut [u8], header_len: usize) {
            buf[header_len..].iter_mut().for_each(|b| *b = !*b);
        }

        fn decrypt(
            &self,
            _packet: u64,
            _header: &[u8],
            _payload: &mut BytesMut,
        ) -> Result<(), CryptoError> {
            Ok(())
        }

        fn tag_len(&self) -> usize {
            0
        }

        fn confidentiality_limit(&self) -> u64 {
            u64::MAX
        }

        fn integrity_limit(&self) -> u64 {
            u64::MAX
        }
    }

    struct FlagsKey;

    impl HeaderKey for FlagsKey {
        fn decrypt(&self, _pn_offset: usize, packet: &mut [u8]) {
            packet[0] ^= 0x1f;
        }

        fn encrypt(&self, _pn_offset: usize, packet: &mut [u8]) {
            packet[0] ^= 0x1f;
        }

        fn sample_size(&self) -> usize {
            0
        }
    }

    fn keys(deferral: &Arc<Deferral>) -> (DeferredPacketKey, DeferredHeaderKey) {
        (
            DeferredPacketKey {
                inner: Arc::new(FlipKey),
                deferral: deferral.clone(),
            },
            DeferredHeaderKey {
                inner: Arc::new(FlagsKey),
                deferral: deferral.clone(),
            },
        )
    }

    /// A short-header packet: flags, 8-byte CID, 1-byte number, payload.
    fn packet(pn: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0x40, 1, 2, 3, 4, 5, 6, 7, 8, pn];
        p.resize(len, pn ^ 0x55);
        p
    }

    /// Run quinn's two protection calls on `buf`, deferred.
    fn protect(deferral: &Arc<Deferral>, pn: u8, buf: &mut [u8]) {
        let (packet_key, header_key) = keys(deferral);
        packet_key.encrypt(pn.into(), buf, 10);
        header_key.encrypt(9, buf);
    }

    fn expected(pn: u8, len: usize) -> Vec<u8> {
        let mut p = packet(pn, len);
        FlipKey.encrypt(pn.into(), &mut p, 10);
        FlagsKey.encrypt(9, &mut p);
        p
    }

    fn apply(contents: &mut [u8], jobs: Vec<(usize, Job)>) {
        for (offset, job) in jobs {
            job.apply(&mut contents[offset..offset + job.len]);
        }
    }

    #[test]
    fn protection_is_deferred_and_applied_after_buffer_moves() {
        let deferral = Arc::new(Deferral::default());
        let mut buf = packet(7, 40);
        protect(&deferral, 7, &mut buf);
        assert_eq!(buf, packet(7, 40), "nothing applied inline");

        // quinn reallocated its buffer before handing it to the socket.
        let mut moved = buf.clone();
        drop(buf);
        let jobs = deferral.take(&moved, None).unwrap();
        assert_eq!(jobs.len(), 1);
        apply(&mut moved, jobs);
        assert_eq!(moved, expected(7, 40));
        assert!(deferral.jobs.lock().unwrap().is_empty());
    }

    #[test]
    fn other_transmits_leave_jobs_queued() {
        let deferral = Arc::new(Deferral::default());
        let mut buf = packet(1, 30);
        protect(&deferral, 1, &mut buf);

        // A long-header packet, e.g. a handshake retransmit.
        let long = [0xc0; 50];
        assert!(deferral.take(&long, None).unwrap().is_empty());
        assert_eq!(deferral.jobs.lock().unwrap().len(), 1);

        // A short-header datagram with no job is refused, not sent bare.
        let mut reset = vec![0x41; 30];
        reset[29] = 0;
        assert!(deferral.take(&reset, None).is_none());
        assert_eq!(deferral.jobs.lock().unwrap().len(), 1);

        let mut contents = buf.clone();
        let jobs = deferral.take(&contents, None).unwrap();
        apply(&mut contents, jobs);
        assert_eq!(contents, expected(1, 30));
    }

    #[test]
    fn gso_batches_map_each_segment() {
        let deferral = Arc::new(Deferral::default());
        // Two full segments and a short last one; the first is coalesced
        // behind a long-header packet.
        let segment = 64;
        let mut contents = Vec::new();
        contents.extend_from_slice(&[0xe0; 20]);
        let mut first = packet(1, segment - 20);
        protect(&deferral, 1, &mut first);
        contents.extend_from_slice(&first);
        let mut second = packet(2, segment);
        protect(&deferral, 2, &mut second);
        contents.extend_from_slice(&second);
        let mut third = packet(3, 30);
        protect(&deferral, 3, &mut third);
        contents.extend_from_slice(&third);

        let jobs = deferral.take(&contents, Some(segment)).unwrap();
        let mut offsets: Vec<_> = jobs.iter().map(|(o, _)| *o).collect();
        offsets.sort();
        assert_eq!(offsets, [20, segment, 2 * segment]);
        apply(&mut contents, jobs);
        assert_eq!(contents[..20], [0xe0; 20]);
        assert_eq!(contents[20..segment], expected(1, segment - 20));
        assert_eq!(contents[segment..2 * segment], expected(2, segment));
        assert_eq!(contents[2 * segment..], expected(3, 30));
    }
}
