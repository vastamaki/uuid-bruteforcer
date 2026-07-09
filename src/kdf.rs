use md5::{Digest as Md5Digest, Md5};
use sha2::Sha256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfAlgorithm {
    Md5,
    Sha256,
}

/// Stack-allocated OpenSSL EVP_BytesToKey (hot path).
pub fn evp_bytes_to_key_stack(
    password: &[u8],
    salt: &[u8; 8],
    algo: KdfAlgorithm,
) -> ([u8; 32], [u8; 16]) {
    let mut key = [0u8; 32];
    let mut iv = [0u8; 16];

    match algo {
        KdfAlgorithm::Md5 => {
            let mut d1 = [0u8; 16];
            let mut d2 = [0u8; 16];
            md5_round(&[], password, salt, &mut d1);
            key[..16].copy_from_slice(&d1);
            md5_round(&d1, password, salt, &mut d2);
            key[16..].copy_from_slice(&d2);
            md5_round(&d2, password, salt, &mut d1);
            iv.copy_from_slice(&d1);
        }
        KdfAlgorithm::Sha256 => {
            let mut d1 = [0u8; 32];
            let mut d2 = [0u8; 32];
            sha256_round(&[], password, salt, &mut d1);
            key.copy_from_slice(&d1);
            sha256_round(&d1, password, salt, &mut d2);
            iv.copy_from_slice(&d2[..16]);
        }
    }

    (key, iv)
}

fn md5_round(prev: &[u8], password: &[u8], salt: &[u8; 8], out: &mut [u8]) {
    let mut hasher = Md5::new();
    hasher.update(prev);
    hasher.update(password);
    hasher.update(salt.as_slice());
    out.copy_from_slice(&hasher.finalize());
}

fn sha256_round(prev: &[u8], password: &[u8], salt: &[u8; 8], out: &mut [u8]) {
    use sha2::Digest;
    let mut hasher = Sha256::new();
    hasher.update(prev);
    hasher.update(password);
    hasher.update(salt.as_slice());
    out.copy_from_slice(&hasher.finalize());
}

/// OpenSSL-compatible EVP_BytesToKey with iteration count 1 (allocating, for tests/verify).
pub fn evp_bytes_to_key(
    password: &[u8],
    salt: &[u8],
    key_len: usize,
    iv_len: usize,
    algo: KdfAlgorithm,
) -> (Vec<u8>, Vec<u8>) {
    let mut salt_arr = [0u8; 8];
    let salt_len = salt.len().min(8);
    salt_arr[..salt_len].copy_from_slice(&salt[..salt_len]);
    let (key_stack, iv_stack) = evp_bytes_to_key_stack(password, &salt_arr, algo);
    let key = key_stack[..key_len.min(32)].to_vec();
    let iv = iv_stack[..iv_len.min(16)].to_vec();
    (key, iv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stack_matches_vec_md5() {
        let password = b"892ca870-c4bf-4d1b-9ebe-c98003454635";
        let salt = [0x73, 0x61, 0x40, 0x25, 0xa8, 0xfd, 0x01, 0x70];
        let (k1, i1) = evp_bytes_to_key_stack(password, &salt, KdfAlgorithm::Md5);
        let (k2, i2) = evp_bytes_to_key(password, &salt, 32, 16, KdfAlgorithm::Md5);
        assert_eq!(k1.to_vec(), k2);
        assert_eq!(i1.to_vec(), i2);
    }

    #[test]
    fn md5_kdf_produces_48_bytes() {
        let (key, iv) = evp_bytes_to_key(b"password", b"salt1234", 32, 16, KdfAlgorithm::Md5);
        assert_eq!(key.len(), 32);
        assert_eq!(iv.len(), 16);
    }

    #[test]
    fn sha256_kdf_produces_48_bytes() {
        let (key, iv) = evp_bytes_to_key(b"password", b"salt1234", 32, 16, KdfAlgorithm::Sha256);
        assert_eq!(key.len(), 32);
        assert_eq!(iv.len(), 16);
    }
}
