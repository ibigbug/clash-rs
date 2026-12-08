use aes::cipher::KeyIvInit;
#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
use aes_gcm::{AeadInOut as _, KeyInit};
use anyhow::anyhow;

/// GCM and Poly1305 authentication tag size in bytes
const AEAD_TAG_SIZE: usize = 16;

pub fn aes_cfb_encrypt(
    key: &[u8],
    iv: &[u8],
    data: &mut [u8],
) -> anyhow::Result<()> {
    match key.len() {
        16 => {
            cfb_mode::Encryptor::<aes::Aes128>::new_from_slices(key, iv)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(data);
            Ok(())
        }
        24 => {
            cfb_mode::Encryptor::<aes::Aes192>::new_from_slices(key, iv)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(data);
            Ok(())
        }
        32 => {
            cfb_mode::Encryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|e| anyhow!("{e}"))?
                .encrypt(data);
            Ok(())
        }
        _ => anyhow::bail!("invalid key length"),
    }
}

pub fn aes_cfb_decrypt(
    key: &[u8],
    iv: &[u8],
    data: &mut [u8],
) -> anyhow::Result<()> {
    match key.len() {
        16 => {
            cfb_mode::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(data);
            Ok(())
        }
        24 => {
            cfb_mode::Decryptor::<aes::Aes192>::new_from_slices(key, iv)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(data);
            Ok(())
        }
        32 => {
            cfb_mode::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                .map_err(|e| anyhow!("{e}"))?
                .decrypt(data);
            Ok(())
        }
        _ => anyhow::bail!("invalid key length"),
    }
}

/// Size of the nonce used by every AEAD in [`FastAead`].
pub const AEAD_NONCE_SIZE: usize = 12;

/// AEAD algorithms supported by [`FastAead`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl AeadAlgorithm {
    /// AES-GCM variant matching the key length (16 or 32 bytes).
    pub fn aes_gcm_for_key(key: &[u8]) -> anyhow::Result<Self> {
        match key.len() {
            16 => Ok(Self::Aes128Gcm),
            32 => Ok(Self::Aes256Gcm),
            n => Err(anyhow!("Illegal key size {n}")),
        }
    }
}

#[cfg(feature = "aws-lc-rs")]
use aws_lc_rs::aead as native_aead;
#[cfg(all(feature = "ring", not(feature = "aws-lc-rs")))]
use ring::aead as native_aead;

/// AEAD backed by aws-lc-rs or ring. Both ship assembly implementations
/// whose speed does not depend on the crate's opt-level, unlike the
/// RustCrypto crates which are an order of magnitude slower at opt-level
/// "z" (used for release builds).
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
pub struct NativeAead(native_aead::LessSafeKey);

#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
impl NativeAead {
    pub fn new(alg: AeadAlgorithm, key: &[u8]) -> anyhow::Result<Self> {
        let alg = match alg {
            AeadAlgorithm::Aes128Gcm => &native_aead::AES_128_GCM,
            AeadAlgorithm::Aes256Gcm => &native_aead::AES_256_GCM,
            AeadAlgorithm::ChaCha20Poly1305 => &native_aead::CHACHA20_POLY1305,
        };
        let key = native_aead::UnboundKey::new(alg, key)
            .map_err(|_| anyhow!("Illegal key size {}", key.len()))?;
        Ok(Self(native_aead::LessSafeKey::new(key)))
    }

    /// Encrypts `buf[..len - 16]` in place and writes the tag into the last
    /// 16 bytes of `buf`.
    pub fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(), aes_gcm::Error> {
        let tag_pos = buf.len().checked_sub(AEAD_TAG_SIZE).ok_or(aes_gcm::Error)?;
        let (msg, tag) = buf.split_at_mut(tag_pos);
        let t = self
            .0
            .seal_in_place_separate_tag(
                native_aead::Nonce::assume_unique_for_key(*nonce),
                native_aead::Aad::from(aad),
                msg,
            )
            .map_err(|_| aes_gcm::Error)?;
        tag.copy_from_slice(t.as_ref());
        Ok(())
    }

    /// Decrypts `buf` (ciphertext followed by the 16-byte tag) in place and
    /// returns the plaintext length; the plaintext is `buf[..len]`.
    pub fn open_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, aes_gcm::Error> {
        if buf.len() < AEAD_TAG_SIZE {
            return Err(aes_gcm::Error);
        }
        self.0
            .open_in_place(
                native_aead::Nonce::assume_unique_for_key(*nonce),
                native_aead::Aad::from(aad),
                buf,
            )
            .map(|p| p.len())
            .map_err(|_| aes_gcm::Error)
    }
}

/// Pure-Rust AEAD, used when neither aws-lc-rs nor ring is enabled (and in
/// tests, as the reference for wire compatibility).
#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
pub enum RustCryptoAead {
    Aes128Gcm(Box<aes_gcm::Aes128Gcm>),
    Aes256Gcm(Box<aes_gcm::Aes256Gcm>),
    ChaCha20Poly1305(Box<chacha20poly1305::ChaCha20Poly1305>),
}

#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
impl RustCryptoAead {
    pub fn new(alg: AeadAlgorithm, key: &[u8]) -> anyhow::Result<Self> {
        let expected = match alg {
            AeadAlgorithm::Aes128Gcm => 16,
            _ => 32,
        };
        if key.len() != expected {
            return Err(anyhow!("Illegal key size {}", key.len()));
        }
        Ok(match alg {
            AeadAlgorithm::Aes128Gcm => {
                Self::Aes128Gcm(Box::new(aes_gcm::Aes128Gcm::new_with_slice(key)))
            }
            AeadAlgorithm::Aes256Gcm => {
                Self::Aes256Gcm(Box::new(aes_gcm::Aes256Gcm::new_with_slice(key)))
            }
            AeadAlgorithm::ChaCha20Poly1305 => Self::ChaCha20Poly1305(Box::new(
                chacha20poly1305::ChaCha20Poly1305::new_with_slice(key),
            )),
        })
    }

    /// See [`NativeAead::seal_in_place`].
    pub fn seal_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<(), aes_gcm::Error> {
        if buf.len() < AEAD_TAG_SIZE {
            return Err(aes_gcm::Error);
        }
        match self {
            Self::Aes128Gcm(c) => c.encrypt_in_place_with_slice(nonce, aad, buf),
            Self::Aes256Gcm(c) => c.encrypt_in_place_with_slice(nonce, aad, buf),
            Self::ChaCha20Poly1305(c) => {
                c.encrypt_in_place_with_slice(nonce, aad, buf)
            }
        }
        Ok(())
    }

    /// See [`NativeAead::open_in_place`].
    pub fn open_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_SIZE],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, aes_gcm::Error> {
        match self {
            Self::Aes128Gcm(c) => c.decrypt_in_place_with_slice(nonce, aad, buf)?,
            Self::Aes256Gcm(c) => c.decrypt_in_place_with_slice(nonce, aad, buf)?,
            Self::ChaCha20Poly1305(c) => {
                c.decrypt_in_place_with_slice(nonce, aad, buf)?
            }
        }
        Ok(buf.len() - AEAD_TAG_SIZE)
    }
}

/// The fastest AEAD implementation available in this build.
#[cfg(any(feature = "aws-lc-rs", feature = "ring"))]
pub type FastAead = NativeAead;
/// The fastest AEAD implementation available in this build.
#[cfg(not(any(feature = "aws-lc-rs", feature = "ring")))]
pub type FastAead = RustCryptoAead;

fn nonce_array(nonce: &[u8]) -> anyhow::Result<&[u8; AEAD_NONCE_SIZE]> {
    nonce
        .try_into()
        .map_err(|_| anyhow!("invalid nonce length {}", nonce.len()))
}

pub fn aes_gcm_encrypt(
    key: &[u8],
    nonce: &[u8],
    plaintext: &[u8],
    associated_data: Option<&[u8]>,
) -> anyhow::Result<Vec<u8>> {
    let cipher = FastAead::new(AeadAlgorithm::aes_gcm_for_key(key)?, key)?;
    let mut buffer = Vec::with_capacity(plaintext.len() + AEAD_TAG_SIZE);
    buffer.extend_from_slice(plaintext);
    buffer.resize(plaintext.len() + AEAD_TAG_SIZE, 0);
    cipher.seal_in_place(
        nonce_array(nonce)?,
        associated_data.unwrap_or_default(),
        &mut buffer,
    )?;
    Ok(buffer)
}

pub fn aes_gcm_decrypt(
    key: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    associated_data: Option<&[u8]>,
) -> anyhow::Result<Vec<u8>> {
    let cipher = FastAead::new(AeadAlgorithm::aes_gcm_for_key(key)?, key)?;
    let mut buffer = ciphertext.to_vec();
    let n = cipher.open_in_place(
        nonce_array(nonce)?,
        associated_data.unwrap_or_default(),
        &mut buffer,
    )?;
    buffer.truncate(n);
    Ok(buffer)
}

#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
pub trait AeadCipherHelper {
    fn new_with_slice(key: &[u8]) -> Self;
    /// it's up to the caller to ensure that the buffer is large enough
    /// i.e. buffer.len() >= plaintext.len() + TagSize
    fn encrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    );

    fn decrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), aes_gcm::Error>;
}

#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
impl AeadCipherHelper for aes_gcm::Aes128Gcm {
    fn new_with_slice(key: &[u8]) -> Self {
        aes_gcm::Aes128Gcm::new_from_slice(key).expect("invalid key length")
    }

    fn encrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) {
        let nonce = aes_gcm::aead::Nonce::<Self>::try_from(nonce)
            .expect("invalid nonce length");
        let tag_pos = buffer.len() - AEAD_TAG_SIZE;
        let (msg, tag) = buffer.split_at_mut(tag_pos);
        let x = self
            .encrypt_inout_detached(&nonce, aad, msg.into())
            .expect("encryption failure!");
        tag.copy_from_slice(x.as_slice());
    }

    fn decrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), aes_gcm::Error> {
        let nonce = aes_gcm::aead::Nonce::<Self>::try_from(nonce)
            .expect("invalid nonce length");
        // The buffer length comes from the peer; a ciphertext shorter than
        // the tag must be rejected rather than underflow the subtraction.
        if buffer.len() < AEAD_TAG_SIZE {
            return Err(aes_gcm::Error);
        }
        let tag_pos = buffer.len() - AEAD_TAG_SIZE;
        let (msg, tag) = buffer.split_at_mut(tag_pos);
        let tag =
            aes_gcm::aead::Tag::<Self>::try_from(&*tag).expect("invalid tag length");
        self.decrypt_inout_detached(&nonce, aad, msg.into(), &tag)
    }
}

#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
impl AeadCipherHelper for aes_gcm::Aes256Gcm {
    fn new_with_slice(key: &[u8]) -> Self {
        aes_gcm::Aes256Gcm::new_from_slice(key).expect("invalid key length")
    }

    fn encrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) {
        let nonce = aes_gcm::aead::Nonce::<Self>::try_from(nonce)
            .expect("invalid nonce length");
        let tag_pos = buffer.len() - AEAD_TAG_SIZE;
        let (msg, tag) = buffer.split_at_mut(tag_pos);
        let x = self
            .encrypt_inout_detached(&nonce, aad, msg.into())
            .expect("encryption failure!");
        tag.copy_from_slice(x.as_slice());
    }

    fn decrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), aes_gcm::Error> {
        let nonce = aes_gcm::aead::Nonce::<Self>::try_from(nonce)
            .expect("invalid nonce length");
        // The buffer length comes from the peer; a ciphertext shorter than
        // the tag must be rejected rather than underflow the subtraction.
        if buffer.len() < AEAD_TAG_SIZE {
            return Err(aes_gcm::Error);
        }
        let tag_pos = buffer.len() - AEAD_TAG_SIZE;
        let (msg, tag) = buffer.split_at_mut(tag_pos);
        let tag =
            aes_gcm::aead::Tag::<Self>::try_from(&*tag).expect("invalid tag length");
        self.decrypt_inout_detached(&nonce, aad, msg.into(), &tag)
    }
}

#[cfg(any(test, not(any(feature = "aws-lc-rs", feature = "ring"))))]
impl AeadCipherHelper for chacha20poly1305::ChaCha20Poly1305 {
    fn new_with_slice(key: &[u8]) -> Self {
        use chacha20poly1305::KeyInit as _;
        chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
            .expect("invalid key length")
    }

    fn encrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) {
        use chacha20poly1305::aead::AeadInOut as _;
        let nonce = chacha20poly1305::aead::Nonce::<Self>::try_from(nonce)
            .expect("invalid nonce length");
        let tag_pos = buffer.len() - AEAD_TAG_SIZE;
        let (msg, tag) = buffer.split_at_mut(tag_pos);
        let x = self
            .encrypt_inout_detached(&nonce, aad, msg.into())
            .expect("encryption failure!");
        tag.copy_from_slice(x.as_slice());
    }

    fn decrypt_in_place_with_slice(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<(), aes_gcm::Error> {
        use chacha20poly1305::aead::AeadInOut as _;
        let nonce = chacha20poly1305::aead::Nonce::<Self>::try_from(nonce)
            .expect("invalid nonce length");
        // The buffer length comes from the peer; a ciphertext shorter than
        // the tag must be rejected rather than underflow the subtraction.
        if buffer.len() < AEAD_TAG_SIZE {
            return Err(aes_gcm::Error);
        }
        let tag_pos = buffer.len() - AEAD_TAG_SIZE;
        let (msg, tag) = buffer.split_at_mut(tag_pos);
        let tag = chacha20poly1305::aead::Tag::<Self>::try_from(&*tag)
            .expect("invalid tag length");
        self.decrypt_inout_detached(&nonce, aad, msg.into(), &tag)
            .map_err(|_| aes_gcm::Error)
    }
}
#[cfg(test)]
mod tests {

    use crate::common::{crypto::aes_gcm_decrypt, utils};

    use super::{aes_cfb_encrypt, aes_gcm_encrypt};

    #[test]
    fn test_aes_cfb_256() {
        let key = "2b7e151628aed2a6abf7158809cf4f3c";
        let iv = "000102030405060708090a0b0c0d0e0f";

        let plain = "6bc1bee22e409f96e93d7e117393172a";
        let expect = "3b3fd92eb72dad20333449f8e83cfb4a";

        let mut binding = utils::decode_hex(plain).expect("plain");
        let data = binding.as_mut();

        aes_cfb_encrypt(
            utils::decode_hex(key).expect("key").as_slice(),
            utils::decode_hex(iv).expect("iv").as_slice(),
            data,
        )
        .expect("encryption");

        assert_eq!(data, &mut utils::decode_hex(expect).expect("ciphered"));
    }

    #[test]
    fn test_aes_gcm_seal_ok() {
        let key = "1234567890123456".as_bytes();
        let nonce = "456456456456".as_bytes(); // it has to be 12 bytes
        let data = "789".as_bytes();
        let ad = "abc".as_bytes();
        let encrypted = aes_gcm_encrypt(key, nonce, data, Some(ad)).expect("sealed");

        let decrypted =
            aes_gcm_decrypt(key, nonce, &encrypted, Some(ad)).expect("opened");
        assert_eq!(decrypted, data);
    }

    #[test]
    fn test_aes_gcm_seal_fail() {
        let key = "1234567890123456".as_bytes();
        let nonce = "456456456456".as_bytes(); // it has to be 12 bytes
        let data = "789".as_bytes();
        let ad = "abc".as_bytes();
        let encrypted = aes_gcm_encrypt(key, nonce, data, Some(ad)).expect("sealed");

        let key2 = "1234567890123457".as_bytes();
        let decrypted = aes_gcm_decrypt(key2, nonce, &encrypted, Some(ad));

        assert!(decrypted.is_err());
    }

    #[test]
    fn decrypt_rejects_buffer_shorter_than_tag() {
        use super::AeadCipherHelper;
        let nonce = [0u8; 12];
        for len in 0..16 {
            let mut buf = vec![0u8; len];
            assert!(
                aes_gcm::Aes128Gcm::new_with_slice(&[0u8; 16])
                    .decrypt_in_place_with_slice(&nonce, &[], &mut buf)
                    .is_err()
            );
            assert!(
                aes_gcm::Aes256Gcm::new_with_slice(&[0u8; 32])
                    .decrypt_in_place_with_slice(&nonce, &[], &mut buf)
                    .is_err()
            );
            assert!(
                chacha20poly1305::ChaCha20Poly1305::new_with_slice(&[0u8; 32])
                    .decrypt_in_place_with_slice(&nonce, &[], &mut buf)
                    .is_err()
            );
        }
    }
}
