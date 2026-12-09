use crate::common::crypto::{AEAD_NONCE_SIZE, AeadAlgorithm, FastAead};

/// Size of the AEAD tag appended to every encrypted VMess chunk.
pub(crate) const VMESS_AEAD_OVERHEAD: usize = 16;

/// Per-direction VMess body cipher. The nonce of chunk `n` is
/// `be16(n) || iv[2..12]`.
pub(crate) struct AeadCipher {
    aead: FastAead,
    nonce_suffix: [u8; AEAD_NONCE_SIZE - 2],
    count: u16,
}

impl AeadCipher {
    /// `key` must be 16 bytes for AES-128-GCM and 32 bytes for
    /// ChaCha20-Poly1305; `iv` must be at least 12 bytes.
    pub fn new(alg: AeadAlgorithm, key: &[u8], iv: &[u8]) -> std::io::Result<Self> {
        let aead = FastAead::new(alg, key)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let nonce_suffix = iv
            .get(2..AEAD_NONCE_SIZE)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "vmess iv too short",
                )
            })?;
        Ok(Self {
            aead,
            nonce_suffix,
            count: 0,
        })
    }

    #[inline(always)]
    pub fn overhead_len(&self) -> usize {
        VMESS_AEAD_OVERHEAD
    }

    #[inline]
    fn next_nonce(&mut self) -> [u8; AEAD_NONCE_SIZE] {
        let mut nonce = [0u8; AEAD_NONCE_SIZE];
        nonce[..2].copy_from_slice(&self.count.to_be_bytes());
        nonce[2..].copy_from_slice(&self.nonce_suffix);
        self.count = self.count.wrapping_add(1);
        nonce
    }

    /// Decrypts `buf` (ciphertext || tag) in place; the plaintext is
    /// `buf[..buf.len() - overhead_len()]` on success.
    pub fn decrypt_inplace(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let nonce = self.next_nonce();
        self.aead
            .open_in_place(&nonce, &[], buf)
            .map(|_| ())
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "vmess chunk authentication failed",
                )
            })
    }

    /// Encrypts `buf[..len - overhead_len()]` in place and writes the tag
    /// into the trailing `overhead_len()` bytes.
    pub fn encrypt_inplace(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        let nonce = self.next_nonce();
        self.aead.seal_in_place(&nonce, &[], buf).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "vmess chunk encryption failed",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::crypto::RustCryptoAead;

    fn reference_nonce(count: u16, iv: &[u8]) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..2].copy_from_slice(&count.to_be_bytes());
        n[2..].copy_from_slice(&iv[2..12]);
        n
    }

    /// Chunks sealed by `AeadCipher` (aws-lc-rs / ring when enabled) must
    /// open with the RustCrypto implementation using the VMess nonce layout,
    /// and vice versa.
    fn check_wire_compat(alg: AeadAlgorithm, key: &[u8]) {
        let iv: Vec<u8> = (0u8..16).map(|i| i.wrapping_mul(7)).collect();
        let reference = RustCryptoAead::new(alg, key).unwrap();
        let mut sealer = AeadCipher::new(alg, key, &iv).unwrap();
        let mut opener = AeadCipher::new(alg, key, &iv).unwrap();

        for (count, len) in [0usize, 1, 15, 16, 17, 1000, 16368].iter().enumerate() {
            let plain: Vec<u8> = (0..*len).map(|i| (i * 31 + count) as u8).collect();
            let nonce = reference_nonce(count as u16, &iv);

            // new backend -> reference
            let mut buf = plain.clone();
            buf.resize(len + VMESS_AEAD_OVERHEAD, 0);
            sealer.encrypt_inplace(&mut buf).unwrap();
            let mut ref_buf = plain.clone();
            ref_buf.resize(len + VMESS_AEAD_OVERHEAD, 0);
            reference.seal_in_place(&nonce, &[], &mut ref_buf).unwrap();
            assert_eq!(buf, ref_buf, "ciphertext mismatch at chunk {count}");
            let n = reference.open_in_place(&nonce, &[], &mut buf).unwrap();
            assert_eq!(&buf[..n], &plain[..]);

            // reference -> new backend
            opener.decrypt_inplace(&mut ref_buf).unwrap();
            assert_eq!(&ref_buf[..*len], &plain[..]);
        }

        // tampering is detected
        let mut buf = vec![0u8; 32];
        sealer.encrypt_inplace(&mut buf).unwrap();
        buf[3] ^= 1;
        assert!(opener.decrypt_inplace(&mut buf).is_err());
        // too short for a tag
        assert!(opener.decrypt_inplace(&mut [0u8; 15]).is_err());
    }

    #[test]
    fn aes_128_gcm_wire_compat() {
        check_wire_compat(AeadAlgorithm::Aes128Gcm, b"0123456789abcdef");
    }

    #[test]
    fn chacha20_poly1305_wire_compat() {
        check_wire_compat(
            AeadAlgorithm::ChaCha20Poly1305,
            b"0123456789abcdef0123456789abcdef",
        );
    }

    #[test]
    fn aes_256_gcm_helper_wire_compat() {
        let key = [9u8; 32];
        let nonce = [3u8; 12];
        let reference = RustCryptoAead::new(AeadAlgorithm::Aes256Gcm, &key).unwrap();
        let ct = crate::common::crypto::aes_gcm_encrypt(
            &key,
            &nonce,
            b"hello vmess",
            Some(b"aad"),
        )
        .unwrap();
        let mut buf = ct.clone();
        let n = reference.open_in_place(&nonce, b"aad", &mut buf).unwrap();
        assert_eq!(&buf[..n], b"hello vmess");
        assert_eq!(
            crate::common::crypto::aes_gcm_decrypt(&key, &nonce, &ct, Some(b"aad"))
                .unwrap(),
            b"hello vmess"
        );
    }
}
