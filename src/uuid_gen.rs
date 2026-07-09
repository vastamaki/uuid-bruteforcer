use rand::RngCore;

const HEX: &[u8; 16] = b"0123456789abcdef";

#[inline]
fn write_hex4(out: &mut [u8], val: u16) {
    out[0] = HEX[(val >> 12) as usize & 0xf];
    out[1] = HEX[(val >> 8) as usize & 0xf];
    out[2] = HEX[(val >> 4) as usize & 0xf];
    out[3] = HEX[val as usize & 0xf];
}

#[inline]
fn write_hex8(out: &mut [u8], val: u32) {
    out[0] = HEX[(val >> 28) as usize & 0xf];
    out[1] = HEX[(val >> 24) as usize & 0xf];
    out[2] = HEX[(val >> 20) as usize & 0xf];
    out[3] = HEX[(val >> 16) as usize & 0xf];
    out[4] = HEX[(val >> 12) as usize & 0xf];
    out[5] = HEX[(val >> 8) as usize & 0xf];
    out[6] = HEX[(val >> 4) as usize & 0xf];
    out[7] = HEX[val as usize & 0xf];
}

#[inline]
fn write_hex12(out: &mut [u8], bytes: &[u8; 6]) {
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX[(b >> 4) as usize];
        out[i * 2 + 1] = HEX[(b & 0xf) as usize];
    }
}

/// Format 16 UUID bytes into a 36-byte hyphenated lowercase string (no allocation).
pub fn format_uuid_into(out: &mut [u8; 36], bytes: &[u8; 16]) {
    write_hex8(&mut out[0..8], u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
    out[8] = b'-';
    write_hex4(&mut out[9..13], u16::from_be_bytes([bytes[4], bytes[5]]));
    out[13] = b'-';
    write_hex4(&mut out[14..18], u16::from_be_bytes([bytes[6], bytes[7]]));
    out[18] = b'-';
    write_hex4(&mut out[19..23], u16::from_be_bytes([bytes[8], bytes[9]]));
    out[23] = b'-';
    write_hex12(
        &mut out[24..36],
        &[bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]],
    );
}

/// Fill 16 bytes with a RFC 4122 version-4 UUID payload.
pub fn fill_v4_bytes(bytes: &mut [u8; 16]) {
    rand::thread_rng().fill_bytes(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
}

/// Format 16 UUID bytes as lowercase hyphenated string.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    let mut buf = [0u8; 36];
    format_uuid_into(&mut buf, bytes);
    // SAFETY: output is ASCII hex + hyphens
    unsafe { String::from_utf8_unchecked(buf.to_vec()) }
}

/// Generate a random RFC 4122 v4 UUID string.
pub fn random_uuid() -> String {
    let mut bytes = [0u8; 16];
    fill_v4_bytes(&mut bytes);
    format_uuid(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_matches_std() {
        let bytes = [
            0x15, 0x04, 0x15, 0x08, 0xfd, 0x38, 0x4e, 0xda, 0xbc, 0x1d, 0x7b, 0x74, 0xe4, 0x73,
            0x8c, 0xd9,
        ];
        let mut buf = [0u8; 36];
        format_uuid_into(&mut buf, &bytes);
        let s = std::str::from_utf8(&buf).unwrap();
        assert_eq!(s, "15041508-fd38-4eda-bc1d-7b74e4738cd9");
    }
}
