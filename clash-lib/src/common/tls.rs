use rustls::{
    RootCertStore,
    client::{WebPkiServerVerifier, danger::ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
};
use tracing::warn;

use std::sync::{Arc, LazyLock};

pub static GLOBAL_ROOT_STORE: LazyLock<Arc<RootCertStore>> =
    LazyLock::new(global_root_store);

fn global_root_store() -> Arc<RootCertStore> {
    let root_store = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
    Arc::new(root_store)
}

pub(crate) fn is_inline_pem(value: &str) -> bool {
    value.contains("-----BEGIN")
}

pub(crate) fn read_pem(value: &str) -> std::io::Result<String> {
    if is_inline_pem(value) {
        Ok(value.to_owned())
    } else {
        std::fs::read_to_string(value)
    }
}

/// Load a PEM certificate chain and private key from either inline PEM strings
/// or file paths. A string containing `-----BEGIN` is treated as inline PEM;
/// otherwise it is interpreted as a file path.
///
/// Returns `(cert_chain, private_key)` suitable for both rustls client auth
/// (mTLS, via `with_client_auth_cert`) and rustls server config
/// (`with_single_cert`).
pub fn load_cert_and_key(
    cert: &str,
    key: &str,
) -> std::io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let cert_pem = read_pem(cert).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("failed to read certificate '{cert}': {e}"),
        )
    })?;

    let key_pem = read_pem(key).map_err(|e| {
        std::io::Error::new(
            e.kind(),
            format!("failed to read private key '{key}': {e}"),
        )
    })?;

    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_pem.as_bytes())
            .filter_map(|r| {
                r.map_err(|e| warn!("failed to parse certificate entry: {e}"))
                    .ok()
            })
            .collect();

    if certs.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "no valid certificates found in PEM",
        ));
    }

    let private_key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("failed to parse private key: {e}"),
            )
        })?
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "no private key found in PEM",
            )
        })?;

    Ok((certs, private_key))
}

/// Resolve a server certificate chain and key for an inbound listener.
///
/// - both provided → loaded via [`load_cert_and_key`] (inline PEM or file path)
/// - both absent → an ephemeral self-signed certificate for `localhost`
/// - exactly one provided → an error
///
/// `who` names the caller (e.g. `"anytls"`, `"hysteria2"`) for error messages.
pub fn resolve_server_cert_and_key(
    certificate: Option<&str>,
    private_key: Option<&str>,
    who: &str,
) -> std::io::Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    match (certificate, private_key) {
        (Some(cert), Some(key)) => load_cert_and_key(cert, key),
        (None, None) => {
            let rcgen::CertifiedKey { cert, signing_key } =
                rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
                    .map_err(|e| {
                        std::io::Error::other(format!(
                            "failed to generate ephemeral {who} certificate: {e}"
                        ))
                    })?;
            let cert_der = CertificateDer::from(cert.der().to_vec());
            let key_der = PrivateKeyDer::try_from(signing_key.serialize_der())
                .map_err(|e| {
                    std::io::Error::other(format!(
                        "failed to serialize ephemeral {who} key: {e}"
                    ))
                })?;
            Ok((vec![cert_der], key_der))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "{who} inbound: certificate and private-key must both be set, or \
                 both omitted"
            ),
        )),
    }
}

/// Build a `rustls` [`ClientConfig`] with a custom certificate verifier and
/// optional mTLS client certificate.
///
/// When `tls_cert` and `tls_key` are both `Some`, mutual TLS (mTLS) is
/// enabled by presenting the client certificate during the TLS handshake.
/// Both must be either `None` (no client auth) or `Some` (mTLS); mixing
/// them returns an [`io::Error`].
pub fn build_tls_client_config(
    verifier: Arc<dyn ServerCertVerifier>,
    tls_cert: Option<&str>,
    tls_key: Option<&str>,
) -> std::io::Result<rustls::ClientConfig> {
    match (tls_cert, tls_key) {
        (Some(cert), Some(key)) => {
            let (certs, private_key) = load_cert_and_key(cert, key)?;
            rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_client_auth_cert(certs, private_key)
                .map_err(|e| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid mTLS client cert/key: {e}"),
                    )
                })
        }
        (None, None) => Ok(rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "tls-cert and tls-key must both be set or both omitted",
        )),
    }
}

#[derive(Debug)]
pub struct DefaultTlsVerifier {
    fingerprint: Option<String>,
    skip: bool,
    pki: Arc<WebPkiServerVerifier>,
}

impl DefaultTlsVerifier {
    pub fn new(fingerprint: Option<String>, skip: bool) -> Self {
        let fingerprint = fingerprint
            .filter(|x| !x.is_empty())
            .map(|x| x.trim().replace(':', "").to_ascii_lowercase());
        Self {
            // A pin is worthless unless the server proves it has the key.
            skip: skip && fingerprint.is_none(),
            fingerprint,
            pki: WebPkiServerVerifier::builder(GLOBAL_ROOT_STORE.clone())
                .build()
                .unwrap(),
        }
    }
}

impl ServerCertVerifier for DefaultTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if let Some(ref fingerprint) = self.fingerprint {
            let cert_hex =
                super::utils::encode_hex(&super::utils::sha256(end_entity.as_ref()));
            if &cert_hex != fingerprint {
                return Err(rustls::Error::General(format!(
                    "cert hash mismatch: found: {cert_hex}\nexcept: {fingerprint}"
                )));
            }
            // The pin identifies the server, which may be self-signed.
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }

        if self.skip {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }

        self.pki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if self.skip {
            return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
        }
        self.pki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        if self.skip {
            return Ok(rustls::client::danger::HandshakeSignatureValid::assertion());
        }
        self.pki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.pki.supported_verify_schemes()
    }
}

#[derive(Debug)]
pub struct NoHostnameTlsVerifier(Arc<WebPkiServerVerifier>);

impl NoHostnameTlsVerifier {
    pub fn new() -> Self {
        Self(
            WebPkiServerVerifier::builder(GLOBAL_ROOT_STORE.clone())
                .build()
                .unwrap(),
        )
    }
}

impl ServerCertVerifier for NoHostnameTlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        match self.0.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Err(rustls::Error::UnsupportedNameType) => {
                warn!(
                    "skipping TLS cert name verification for server name: {:?}",
                    server_name
                );
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            }
            other => other,
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pinned_certificate_needs_no_trusted_issuer() {
        crate::setup_default_crypto_provider();
        let cert = rustls::pki_types::CertificateDer::from(b"self-signed".to_vec());
        let digest = crate::common::utils::sha256(&cert);
        let colons = digest
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":");
        let verify = |fingerprint: String| {
            DefaultTlsVerifier::new(Some(fingerprint), false).verify_server_cert(
                &cert,
                &[],
                &"example.com".try_into().unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
        };
        assert!(verify(colons).is_ok());
        assert!(verify(crate::common::utils::encode_hex(&digest)).is_ok());
        assert!(verify("00".repeat(32)).is_err());
    }

    #[test]
    fn pinned_server_must_hold_the_private_key() {
        use rustls::{pki_types::PrivateKeyDer, sign::CertifiedKey};

        #[derive(Debug)]
        struct Resolver(Arc<CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Resolver {
            fn resolve(
                &self,
                _: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<CertifiedKey>> {
                Some(self.0.clone())
            }
        }

        crate::setup_default_crypto_provider();
        let new_cert = || {
            rcgen::generate_simple_self_signed(["example.com".to_owned()]).unwrap()
        };
        let (pinned, other) = (new_cert(), new_cert());
        let der = pinned.cert.der().clone();
        let pin =
            crate::common::utils::encode_hex(&crate::common::utils::sha256(&der));

        let handshake = |key: Vec<u8>, pin: &str, skip: bool| {
            let key = PrivateKeyDer::try_from(key).unwrap();
            let provider = rustls::crypto::CryptoProvider::get_default().unwrap();
            let key = provider.key_provider.load_private_key(key).unwrap();
            let server = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Resolver(Arc::new(
                    CertifiedKey::new(vec![der.clone()], key),
                ))));
            let client = rustls::ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(DefaultTlsVerifier::new(
                    Some(pin.to_owned()),
                    skip,
                )))
                .with_no_client_auth();
            let mut server =
                rustls::ServerConnection::new(Arc::new(server)).unwrap();
            let mut client = rustls::ClientConnection::new(
                Arc::new(client),
                "example.com".try_into().unwrap(),
            )
            .unwrap();
            while client.is_handshaking() {
                let mut buf = Vec::new();
                client.write_tls(&mut buf).unwrap();
                server.read_tls(&mut buf.as_slice()).unwrap();
                server.process_new_packets().unwrap();
                let mut buf = Vec::new();
                server.write_tls(&mut buf).unwrap();
                client.read_tls(&mut buf.as_slice()).unwrap();
                client.process_new_packets()?;
            }
            Ok::<_, rustls::Error>(())
        };
        let (key, other_key) = (
            pinned.signing_key.serialize_der(),
            other.signing_key.serialize_der(),
        );
        for skip in [false, true] {
            handshake(key.clone(), &pin, skip).unwrap();
            assert!(handshake(other_key.clone(), &pin, skip).is_err());
        }
        // A malformed pin never matches; an empty one is no pin.
        assert!(handshake(key.clone(), ":", true).is_err());
        assert!(handshake(key.clone(), " ", true).is_err());
        handshake(key.clone(), "", true).unwrap();
        assert!(handshake(key, "", false).is_err());
    }
}
