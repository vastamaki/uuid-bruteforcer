use aes::cipher::{block_padding::Pkcs7, BlockDecrypt, BlockDecryptMut, KeyInit, KeyIvInit};
use aes::Aes256;
use cbc::Decryptor;

use crate::kdf::{evp_bytes_to_key_stack, KdfAlgorithm};
use crate::validate;

type Aes256CbcDec = Decryptor<Aes256>;

#[derive(Clone)]
pub struct EncryptedFile {
    pub salt: [u8; 8],
    pub ciphertext: Vec<u8>,
}

impl EncryptedFile {
    pub fn from_bytes(data: &[u8]) -> Result<Self, &'static str> {
        if data.len() < 16 || &data[..8] != b"Salted__" {
            return Err("Invalid file: missing Salted__ header");
        }
        if (data.len() - 16) % 16 != 0 {
            return Err("Invalid file: ciphertext not block-aligned");
        }
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&data[8..16]);
        Ok(Self {
            salt,
            ciphertext: data[16..].to_vec(),
        })
    }
}

/// AES-256-CBC block 0 via ECB decrypt + IV XOR (no CBC wrapper alloc).
#[inline]
pub fn decrypt_block0_raw(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext_block0: &[u8; 16],
) -> [u8; 16] {
    let cipher = Aes256::new_from_slice(key).expect("valid key");
    let mut block = *ciphertext_block0;
    cipher.decrypt_block((&mut block).into());
    for i in 0..16 {
        block[i] ^= iv[i];
    }
    block
}

/// Derive key/IV and decrypt block 0 (hot path).
#[inline]
pub fn crack_block0(
    password: &[u8; 36],
    salt: &[u8; 8],
    ciphertext_block0: &[u8; 16],
    algo: KdfAlgorithm,
    key: &mut [u8; 32],
    iv: &mut [u8; 16],
) -> [u8; 16] {
    let (k, i) = evp_bytes_to_key_stack(password, salt, algo);
    *key = k;
    *iv = i;
    decrypt_block0_raw(key, iv, ciphertext_block0)
}

/// Full decrypt using pre-derived key/IV.
pub fn decrypt_full_with_key_iv<'a>(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
    decrypt_buf: &'a mut [u8],
) -> Option<&'a [u8]> {
    if ciphertext.len() > decrypt_buf.len() || ciphertext.is_empty() {
        return None;
    }
    decrypt_buf[..ciphertext.len()].copy_from_slice(ciphertext);
    let cipher = Aes256CbcDec::new_from_slices(key, iv).ok()?;
    cipher
        .decrypt_padded_mut::<Pkcs7>(&mut decrypt_buf[..ciphertext.len()])
        .ok()
}

/// Validate a "Th" hit using pre-derived key/IV and block-0 plaintext.
pub fn validate_hit(
    key: &[u8; 32],
    iv: &[u8; 16],
    enc: &EncryptedFile,
    decrypt_buf: &mut [u8],
) -> Option<Vec<u8>> {
    let plaintext = decrypt_full_with_key_iv(key, iv, &enc.ciphertext, decrypt_buf)?;
    if validate::is_valid_plaintext(plaintext) {
        Some(plaintext.to_vec())
    } else {
        None
    }
}

/// Decrypt only the first AES block (verify / legacy path).
pub fn decrypt_block0(
    password: &str,
    salt: &[u8; 8],
    ciphertext_block0: &[u8; 16],
    algo: KdfAlgorithm,
) -> [u8; 16] {
    let (key, iv) = evp_bytes_to_key_stack(password.as_bytes(), salt, algo);
    decrypt_block0_raw(&key, &iv, ciphertext_block0)
}

/// Full AES-256-CBC decrypt with PKCS7 unpadding (verify / legacy path).
pub fn decrypt_full(
    password: &str,
    salt: &[u8; 8],
    ciphertext: &[u8],
    algo: KdfAlgorithm,
) -> Option<Vec<u8>> {
    let (key, iv) = evp_bytes_to_key_stack(password.as_bytes(), salt, algo);
    let mut buf = ciphertext.to_vec();
    let cipher = Aes256CbcDec::new_from_slices(&key, &iv).ok()?;
    let decrypted = cipher.decrypt_padded_mut::<Pkcs7>(&mut buf).ok()?;
    Some(decrypted.to_vec())
}

pub fn try_password(
    password: &str,
    enc: &EncryptedFile,
    algo: KdfAlgorithm,
) -> Option<Vec<u8>> {
    if enc.ciphertext.len() < 16 {
        return None;
    }
    let mut block0 = [0u8; 16];
    block0.copy_from_slice(&enc.ciphertext[..16]);

    let (key, iv) = evp_bytes_to_key_stack(password.as_bytes(), &enc.salt, algo);
    let plain0 = decrypt_block0_raw(&key, &iv, &block0);
    if !validate::starts_with_th(&plain0) {
        return None;
    }

    let mut buf = enc.ciphertext.clone();
    let plaintext = decrypt_full_with_key_iv(&key, &iv, &enc.ciphertext, &mut buf)?;
    if validate::is_valid_plaintext(plaintext) {
        Some(plaintext.to_vec())
    } else {
        None
    }
}
