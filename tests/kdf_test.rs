use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use uuid_cracker::decrypt::{decrypt_full, EncryptedFile};
use uuid_cracker::kdf::{evp_bytes_to_key, KdfAlgorithm};

fn parse_openssl_p_output(output: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let mut salt = Vec::new();
    let mut key = Vec::new();
    let mut iv = Vec::new();
    for line in output.lines() {
        let line = line.trim();
        if let Some((_, hex)) = line.split_once('=') {
            let hex = hex.trim();
            if line.starts_with("salt") {
                salt = hex_to_bytes(hex);
            } else if line.starts_with("key") {
                key = hex_to_bytes(hex);
            } else if line.starts_with("iv") {
                iv = hex_to_bytes(hex);
            }
        }
    }
    (salt, key, iv)
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn evp_bytes_to_key_matches_openssl_md5() {
    let password = "892ca870-c4bf-4d1b-9ebe-c98003454635";
    let salt_hex = "73614025a8fd0170";

    let output = Command::new("openssl")
        .args([
            "enc",
            "-aes-256-cbc",
            "-md",
            "md5",
            "-pass",
            &format!("pass:{password}"),
            "-S",
            salt_hex,
            "-P",
        ])
        .output()
        .expect("openssl must be installed");

    if !output.status.success() {
        eprintln!("openssl stderr: {}", String::from_utf8_lossy(&output.stderr));
        panic!("openssl enc -P failed");
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let (salt, openssl_key, openssl_iv) = parse_openssl_p_output(&stdout);

    let (key, iv) = evp_bytes_to_key(password.as_bytes(), &salt, 32, 16, KdfAlgorithm::Md5);

    assert_eq!(key, openssl_key, "key mismatch");
    assert_eq!(iv, openssl_iv, "iv mismatch");
}

#[test]
fn roundtrip_encrypt_decrypt_with_openssl() {
    let password = "15041508-fd38-4eda-bc1d-7b74e4738cd9";
    let plaintext = "The quick brown fox jumps over the lazy dog\n";
    let tmp = std::env::temp_dir().join(format!(
        "uuid-cracker-test-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let plain_path = tmp.with_extension("txt");
    let enc_path = tmp.with_extension("enc");

    std::fs::write(&plain_path, plaintext).unwrap();

    let enc_status = Command::new("openssl")
        .args([
            "enc",
            "-aes-256-cbc",
            "-md",
            "md5",
            "-salt",
            "-in",
            plain_path.to_str().unwrap(),
            "-out",
            enc_path.to_str().unwrap(),
            "-pass",
            &format!("pass:{password}"),
        ])
        .status()
        .expect("openssl must be installed");

    assert!(enc_status.success(), "encryption failed");

    let enc_data = std::fs::read(&enc_path).unwrap();
    let enc_file = EncryptedFile::from_bytes(&enc_data).unwrap();

    let decrypted = decrypt_full(password, &enc_file.salt, &enc_file.ciphertext, KdfAlgorithm::Md5)
        .expect("decryption should succeed");

    assert_eq!(decrypted, plaintext.as_bytes());

    let _ = std::fs::remove_file(&plain_path);
    let _ = std::fs::remove_file(&enc_path);
}
