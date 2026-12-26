use qtala_core::*;

#[test]
fn roundtrip_aes() {
    let kp = keypair().unwrap();
    let ct = encrypt(&kp.public, b"hello qtala").unwrap();
    assert_eq!(decrypt(&kp.secret, &ct).unwrap(), b"hello qtala");
}
#[test]
fn roundtrip_chacha() {
    let kp = keypair_with_suite(SUITE_CHACHA).unwrap();
    let ct = encrypt(&kp.public, b"chacha path").unwrap();
    assert_eq!(decrypt(&kp.secret, &ct).unwrap(), b"chacha path");
}
#[test]
fn tamper_rejected() {
    let kp = keypair().unwrap();
    let mut ct = encrypt(&kp.public, b"secret").unwrap();
    let last = ct.len() - 1;
    ct[last] ^= 1;
    assert_eq!(decrypt(&kp.secret, &ct), Err(Error::DecryptionFailed));
}
#[test]
fn tamper_header_rejected() {
    let kp = keypair().unwrap();
    let mut ct = encrypt(&kp.public, b"secret").unwrap();
    ct[20] ^= 1; // inside pk hash / header AAD
    assert!(decrypt(&kp.secret, &ct).is_err());
}
#[test]
fn wrong_key_rejected() {
    let a = keypair().unwrap();
    let b = keypair().unwrap();
    let ct = encrypt(&a.public, b"for a only").unwrap();
    assert!(decrypt(&b.secret, &ct).is_err());
}
#[test]
fn bad_version_and_suite() {
    let kp = keypair().unwrap();
    let mut ct = encrypt(&kp.public, b"x").unwrap();
    ct[8] = 99;
    assert_eq!(decrypt(&kp.secret, &ct), Err(Error::UnsupportedVersion));
    let mut ct2 = encrypt(&kp.public, b"x").unwrap();
    ct2[9] = 0x7f;
    assert_eq!(decrypt(&kp.secret, &ct2), Err(Error::UnsupportedSuite));
}
#[test]
fn empty_and_large_message() {
    let kp = keypair().unwrap();
    let ct = encrypt(&kp.public, b"").unwrap();
    assert_eq!(decrypt(&kp.secret, &ct).unwrap(), b"");
    let big = vec![7u8; 100_000];
    let ct = encrypt(&kp.public, &big).unwrap();
    assert_eq!(decrypt(&kp.secret, &ct).unwrap(), big);
}
#[test]
fn padded_bucket_roundtrip() {
    let kp = keypair().unwrap();
    let ct = encrypt_with_options(
        &kp.public,
        b"hi",
        EncryptOptions {
            pad_to_bucket: true,
        },
    )
    .unwrap();
    // overhead 1919 (flags byte) + bucket 256
    assert_eq!(ct.len(), 1919 + 256);
    assert_eq!(decrypt(&kp.secret, &ct).unwrap(), b"hi");
}
#[test]
fn reserved_auth_suite_rejected() {
    let kp = keypair().unwrap();
    let mut ct = encrypt(&kp.public, b"x").unwrap();
    ct[9] = SUITE_AUTH_AES_GCM;
    assert!(decrypt(&kp.secret, &ct).is_err());
}
#[test]
fn truncated_and_oversized_rejected() {
    let kp = keypair().unwrap();
    let ct = encrypt(&kp.public, b"x").unwrap();
    assert!(decrypt(&kp.secret, &ct[..100]).is_err());
    let mut bad_pk = kp.public.clone();
    bad_pk[10] = 0xff;
    bad_pk[11] = 0xff; // corrupt declared mlkem len
    assert!(encrypt(&bad_pk, b"x").is_err());
}
