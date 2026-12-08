//! Moves 1-RTT packet protection off quinn's connection driver.
//!
//! quinn builds, encrypts and header-protects every packet inside the
//! connection driver, a single task per connection. With UDP sends moved to
//! [`super::offload::OffloadSocket`], AES-GCM sealing is the largest share of
//! that task at multi-Gbit rates.
//!
//! The wrappers here hand quinn 1-RTT keys whose `encrypt` only records what
//! to do, tagged with the packet's address in quinn's send buffer. quinn then
//! passes that same buffer to `OffloadSocket::try_send`, which claims the
//! records whose address falls inside the transmit; the sender thread applies
//! packet and header protection to its own copy right before `sendmsg`. quinn
//! never reads a packet back after protecting it (`PartialEncode::finish` is
//! its last touch), so deferring is invisible to it. Initial, Handshake and
//! 0-RTT packets are protected inline as usual.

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

/// One packet whose protection was deferred.
pub struct Job {
    /// Address of the packet in quinn's send buffer when it was encrypted.
    ptr: usize,
    pn: u64,
    header_len: usize,
    pub len: usize,
    packet_key: Arc<dyn PacketKey>,
    header: Option<(usize, Arc<dyn HeaderKey>)>,
}

impl Job {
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
    /// Claim the jobs for the packets inside `contents`, quinn's buffer for
    /// the transmit about to be sent, as (offset in `contents`, job).
    pub fn take(&self, contents: &[u8]) -> Vec<(usize, Job)> {
        let mut jobs = self.jobs.lock().unwrap();
        if jobs.is_empty() {
            return Vec::new();
        }
        let base = contents.as_ptr() as usize;
        let len = contents.len();
        jobs.drain(..)
            .filter_map(|job| {
                let offset = job.ptr.wrapping_sub(base);
                if offset <= len && job.len <= len - offset {
                    Some((offset, job))
                } else {
                    // Every protected packet is sent in the transmit built
                    // with it, so this cannot happen; never send a packet
                    // with a stale job applied to the wrong bytes.
                    tracing::error!(
                        "deferred QUIC packet outside its transmit; dropped"
                    );
                    None
                }
            })
            .collect()
    }
}

struct DeferredPacketKey {
    inner: Arc<dyn PacketKey>,
    deferral: Arc<Deferral>,
}

impl PacketKey for DeferredPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        self.deferral.jobs.lock().unwrap().push(Job {
            ptr: buf.as_ptr() as usize,
            pn: packet,
            header_len,
            len: buf.len(),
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
