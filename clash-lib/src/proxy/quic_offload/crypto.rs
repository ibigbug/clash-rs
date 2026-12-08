//! quinn crypto wrappers that defer 1-RTT protection into a [`Deferral`].
//!
//! quinn-proto 0.11 (Hysteria2) and the 0.12 fork used by Wind (TUIC) have
//! the same crypto traits up to whether connection IDs are passed by
//! reference, but they are distinct types, so [`deferred_crypto!`] stamps the
//! wrappers out once per crate.
//!
//! [`Deferral`]: super::deferral::Deferral

/// Defines `DeferredClientConfig` (and the session and key wrappers behind
/// it) for the quinn-proto crate `$proto`, whose crypto traits take
/// connection IDs as `$cid`.
macro_rules! deferred_crypto {
    ($proto:ident, $cid:ty) => {
        use std::{any::Any, sync::Arc};

        use bytes::BytesMut;
        use $proto::{
            ConnectError, ConnectionId, Side, TransportError,
            crypto::{
                self, CryptoError, ExportKeyingMaterialError, HeaderKey, KeyPair,
                Keys, PacketKey,
            },
            transport_parameters::TransportParameters,
        };

        use $crate::proxy::quic_offload::deferral::{
            Deferral, SealHeader, SealPacket,
        };

        struct PacketSeal(Box<dyn PacketKey>);

        impl SealPacket for PacketSeal {
            fn seal(&self, pn: u64, buf: &mut [u8], header_len: usize) {
                self.0.encrypt(pn, buf, header_len)
            }
        }

        struct HeaderSeal(Box<dyn HeaderKey>);

        impl SealHeader for HeaderSeal {
            fn seal(&self, pn_offset: usize, packet: &mut [u8]) {
                self.0.encrypt(pn_offset, packet)
            }
        }

        struct DeferredPacketKey {
            inner: Arc<PacketSeal>,
            deferral: Arc<Deferral>,
        }

        impl PacketKey for DeferredPacketKey {
            fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
                if !self.deferral.defer_packet(
                    packet,
                    buf,
                    header_len,
                    self.inner.clone(),
                ) {
                    self.inner.seal(packet, buf, header_len)
                }
            }

            fn decrypt(
                &self,
                packet: u64,
                header: &[u8],
                payload: &mut BytesMut,
            ) -> Result<(), CryptoError> {
                self.inner.0.decrypt(packet, header, payload)
            }

            fn tag_len(&self) -> usize {
                self.inner.0.tag_len()
            }

            fn confidentiality_limit(&self) -> u64 {
                self.inner.0.confidentiality_limit()
            }

            fn integrity_limit(&self) -> u64 {
                self.inner.0.integrity_limit()
            }
        }

        struct DeferredHeaderKey {
            inner: Arc<HeaderSeal>,
            deferral: Arc<Deferral>,
        }

        impl HeaderKey for DeferredHeaderKey {
            fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
                self.inner.0.decrypt(pn_offset, packet)
            }

            fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
                // quinn calls this right after the packet key's `encrypt`
                // for the same packet; defer only if that one was deferred.
                if !self
                    .deferral
                    .defer_header(pn_offset, packet, self.inner.clone())
                {
                    self.inner.seal(pn_offset, packet)
                }
            }

            fn sample_size(&self) -> usize {
                self.inner.0.sample_size()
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
                    inner: Arc::new(PacketSeal(key)),
                    deferral: self.deferral.clone(),
                })
            }
        }

        impl crypto::Session for DeferredSession {
            fn initial_keys(&self, dst_cid: $cid, side: Side) -> Keys {
                self.inner.initial_keys(dst_cid, side)
            }

            fn handshake_data(&self) -> Option<Box<dyn Any>> {
                self.inner.handshake_data()
            }

            fn peer_identity(&self) -> Option<Box<dyn Any>> {
                self.inner.peer_identity()
            }

            fn early_crypto(
                &self,
            ) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
                self.inner.early_crypto()
            }

            fn early_data_accepted(&self) -> Option<bool> {
                self.inner.early_data_accepted()
            }

            fn is_handshaking(&self) -> bool {
                self.inner.is_handshaking()
            }

            fn read_handshake(
                &mut self,
                buf: &[u8],
            ) -> Result<bool, TransportError> {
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
                            inner: Arc::new(HeaderSeal(header.local)),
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
                orig_dst_cid: $cid,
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
        /// `deferral`, which must be the one the endpoint's offload socket
        /// drains.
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
                let inner = self.inner.clone().start_session(
                    version,
                    server_name,
                    params,
                )?;
                Ok(Box::new(DeferredSession {
                    inner,
                    deferral: self.deferral.clone(),
                    key_changes: 0,
                }))
            }
        }
    };
}

pub(super) use deferred_crypto;
