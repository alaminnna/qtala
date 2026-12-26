//! The `qtala` facade must expose the same context-binding and
//! fingerprint APIs as qtala-core, JS, and Python.
#[test]
fn facade_reexports_context_and_fingerprint() {
    let kp = qtala::keypair().unwrap();
    let ct = qtala::encrypt_with_context(&kp.public, b"backup-v1", b"hello").unwrap();
    let pt = qtala::decrypt_with_context(&kp.secret, b"backup-v1", &ct).unwrap();
    assert_eq!(pt, b"hello");
    // Wrong context must not decrypt.
    assert!(qtala::decrypt_with_context(&kp.secret, b"other", &ct).is_err());
    let fp: [u8; 64] = qtala::fingerprint(&kp.public);
    assert_eq!(fp, qtala::fingerprint(&kp.public));
    assert_ne!(fp, qtala::fingerprint(&kp.secret));
}
