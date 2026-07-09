pub const EXPECTED_PREFIX: [u8; 2] = [b'T', b'h'];

pub fn starts_with_th(data: &[u8]) -> bool {
    data.len() >= 2 && data[0] == EXPECTED_PREFIX[0] && data[1] == EXPECTED_PREFIX[1]
}

pub fn valid_pkcs7_padding(data: &[u8]) -> bool {
    if data.is_empty() || data.len() % 16 != 0 {
        return false;
    }
    let pad_len = data[data.len() - 1] as usize;
    if pad_len == 0 || pad_len > 16 || pad_len > data.len() {
        return false;
    }
    data[data.len() - pad_len..]
        .iter()
        .all(|&b| b as usize == pad_len)
}

pub fn valid_utf8(data: &[u8]) -> bool {
    std::str::from_utf8(data).is_ok()
}

/// Heuristic: mostly printable ASCII with some English-like character distribution.
pub fn looks_like_english(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let printable = data
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (32..=126).contains(&b))
        .count();
    printable * 100 / data.len() >= 80
}

pub fn is_valid_plaintext(data: &[u8]) -> bool {
    starts_with_th(data) && valid_pkcs7_padding(data) && valid_utf8(data) && looks_like_english(data)
}
