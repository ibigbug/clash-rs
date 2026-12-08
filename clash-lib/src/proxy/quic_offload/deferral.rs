//! The connection-independent half of deferred 1-RTT packet protection.
//!
//! quinn builds, encrypts and header-protects every packet inside the
//! connection driver, a single task per connection. With UDP sends moved to a
//! sender thread ([`super::sender`]), AES-GCM sealing is the largest share of
//! that task at multi-Gbit rates.
//!
//! The per-quinn-version wrappers ([`super::crypto`]) hand quinn 1-RTT keys
//! whose `encrypt` only records a [`Job`] here, plus a copy of the packet's
//! header. The offload socket then claims the jobs for the packets in each
//! transmit ([`Deferral::take`]), and the sender thread applies packet and
//! header protection to its own copy right before `sendmsg`. quinn never reads
//! a packet back after protecting it (`PartialEncode::finish` is its last
//! touch), so deferring is invisible to it. Initial, Handshake and 0-RTT
//! packets are protected inline as usual.
//!
//! Jobs are matched by content, not by address: quinn can move its send
//! buffer (`Vec::reserve`) after finishing the first datagram of a transmit.
//! A 1-RTT packet has a short header, so it is always the last packet of its
//! datagram and ends at the datagram's end; its header is still plaintext
//! (header protection is deferred too) and holds the destination connection
//! ID and packet number, which identify it, even across connections sharing
//! one endpoint.

use std::sync::{Arc, Mutex};

/// Packet protection, as quinn's `PacketKey::encrypt`.
pub trait SealPacket: Send + Sync {
    fn seal(&self, pn: u64, buf: &mut [u8], header_len: usize);
}

/// Header protection, as quinn's `HeaderKey::encrypt`.
pub trait SealHeader: Send + Sync {
    fn seal(&self, pn_offset: usize, packet: &mut [u8]);
}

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
    packet_key: Arc<dyn SealPacket>,
    header: Option<(usize, Arc<dyn SealHeader>)>,
}

impl Job {
    fn prefix(&self) -> &[u8] {
        &self.prefix[..self.header_len.min(MAX_SHORT_HEADER)]
    }

    /// The destination connection ID: the header minus the flags byte and
    /// the packet number, whose length the (still unprotected) flags give.
    fn connection(&self) -> &[u8] {
        let pn_len = usize::from(self.prefix[0] & 0x03) + 1;
        &self.prefix()[1..self.header_len.saturating_sub(pn_len).max(1)]
    }

    /// Whether `datagram` ends with this job's packet.
    fn ends(&self, datagram: &[u8]) -> bool {
        datagram.len() >= self.len
            && datagram[datagram.len() - self.len..].starts_with(self.prefix())
    }

    /// Apply packet then header protection, exactly as quinn would have.
    pub fn apply(&self, packet: &mut [u8]) {
        self.packet_key.seal(self.pn, packet, self.header_len);
        if let Some((pn_offset, header_key)) = &self.header {
            header_key.seal(*pn_offset, packet);
        }
    }
}

/// Packets of one connection whose protection is pending.
/// 1-RTT protection deferred by one endpoint's connections, waiting to be
/// claimed by the transmits that carry the packets.
#[derive(Default)]
pub struct Deferral {
    jobs: Mutex<Vec<Job>>,
}

impl Deferral {
    /// Record packet protection for `buf` (header followed by payload and
    /// tag space) instead of applying it. Returns `false` when the packet
    /// cannot be deferred, and the caller must protect it now.
    pub fn defer_packet(
        &self,
        pn: u64,
        buf: &[u8],
        header_len: usize,
        key: Arc<dyn SealPacket>,
    ) -> bool {
        if header_len > MAX_SHORT_HEADER || header_len > buf.len() {
            // Not a short header; cannot be matched later.
            return false;
        }
        let mut prefix = [0; MAX_SHORT_HEADER];
        prefix[..header_len].copy_from_slice(&buf[..header_len]);
        let mut jobs = self.jobs.lock().unwrap();
        if jobs.len() >= MAX_PENDING {
            // quinn finished packets it never handed to the socket; their
            // jobs would otherwise pile up forever.
            tracing::error!("dropping {} stale deferred QUIC jobs", MAX_PENDING / 2);
            jobs.drain(..MAX_PENDING / 2);
        }
        jobs.push(Job {
            ptr: buf.as_ptr() as usize,
            pn,
            header_len,
            len: buf.len(),
            prefix,
            packet_key: key,
            header: None,
        });
        true
    }

    /// Record header protection for `packet`, which quinn requests right
    /// after packet protection of the same buffer. Returns `false` when that
    /// packet protection was not deferred, and the caller must protect the
    /// header now.
    pub fn defer_header(
        &self,
        pn_offset: usize,
        packet: &[u8],
        key: Arc<dyn SealHeader>,
    ) -> bool {
        // Search from the newest: connections sharing an endpoint encrypt
        // concurrently, so another one's job may have been queued since.
        let mut jobs = self.jobs.lock().unwrap();
        match jobs.iter_mut().rev().find(|job| {
            job.header.is_none()
                && job.ptr == packet.as_ptr() as usize
                && job.len == packet.len()
        }) {
            Some(job) => {
                job.header = Some((pn_offset, key));
                true
            }
            None => false,
        }
    }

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
            // Only the newest of several matches can be this packet: a
            // packet number 256 (or 65536, ...) lower with the same length
            // shares its header but is a stale job.
            let found = jobs
                .iter()
                .enumerate()
                .filter(|(_, job)| job.ends(datagram))
                .max_by_key(|(_, job)| job.pn)
                .map(|(i, _)| i);
            match found {
                Some(i) => {
                    let job = jobs.swap_remove(i);
                    // quinn sends a connection's packets in packet number
                    // order, so its older jobs will never be claimed.
                    jobs.retain(|old| {
                        old.pn > job.pn || old.connection() != job.connection()
                    });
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Inverts the payload; enough to tell protected bytes from plaintext.
    struct FlipKey;

    impl SealPacket for FlipKey {
        fn seal(&self, _pn: u64, buf: &mut [u8], header_len: usize) {
            buf[header_len..].iter_mut().for_each(|b| *b = !*b);
        }
    }

    struct FlagsKey;

    impl SealHeader for FlagsKey {
        fn seal(&self, _pn_offset: usize, packet: &mut [u8]) {
            packet[0] ^= 0x1f;
        }
    }

    /// A short-header packet: flags, 8-byte CID, 1-byte number, payload.
    fn packet(pn: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0x40, 1, 2, 3, 4, 5, 6, 7, 8, pn];
        p.resize(len, pn ^ 0x55);
        p
    }

    /// Run quinn's two protection calls on `buf`, deferred.
    fn protect(deferral: &Arc<Deferral>, pn: u8, buf: &mut [u8]) {
        assert!(deferral.defer_packet(pn.into(), buf, 10, Arc::new(FlipKey)));
        assert!(deferral.defer_header(9, buf, Arc::new(FlagsKey)));
    }

    fn expected(pn: u8, len: usize) -> Vec<u8> {
        let mut p = packet(pn, len);
        FlipKey.seal(pn.into(), &mut p, 10);
        FlagsKey.seal(9, &mut p);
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

    #[test]
    fn stale_jobs_never_match_a_newer_packet() {
        let deferral = Arc::new(Deferral::default());
        // quinn protected packet 1 but never sent it; packet 257 has the
        // same truncated number, header and length.
        let stale = packet(1, 30);
        assert!(deferral.defer_packet(1, &stale, 10, Arc::new(FlipKey)));
        let mut buf = packet(1, 30);
        assert!(deferral.defer_packet(257, &buf, 10, Arc::new(FlipKey)));
        assert!(deferral.defer_header(9, &buf, Arc::new(FlagsKey)));

        let jobs = deferral.take(&buf, None).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].1.pn, 257);
        assert!(jobs[0].1.header.is_some());
        apply(&mut buf, jobs);
        assert_eq!(buf, expected(1, 30));
        // The stale job is gone rather than waiting to mis-match later.
        assert!(deferral.jobs.lock().unwrap().is_empty());
    }

    #[test]
    fn header_pairs_with_its_packet_across_connections() {
        let deferral = Arc::new(Deferral::default());
        let mut ours = packet(5, 40);
        assert!(deferral.defer_packet(5, &ours, 10, Arc::new(FlipKey)));
        // Another connection on the endpoint queues a packet in between.
        let mut theirs = packet(9, 40);
        theirs[1] = 0xaa;
        assert!(deferral.defer_packet(9, &theirs, 10, Arc::new(FlipKey)));
        assert!(deferral.defer_header(9, &ours, Arc::new(FlagsKey)));
        assert!(deferral.defer_header(9, &theirs, Arc::new(FlagsKey)));

        let jobs = deferral.take(&ours, None).unwrap();
        apply(&mut ours, jobs);
        assert_eq!(ours, expected(5, 40));
        let jobs = deferral.take(&theirs, None).unwrap();
        assert_eq!(jobs.len(), 1);
        assert!(jobs[0].1.header.is_some());
    }
}
