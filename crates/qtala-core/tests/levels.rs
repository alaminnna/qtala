use qtala_core::{
    decrypt, decrypt_with_context, detect_level, encrypt, encrypt_with_context, keypair_with_level,
    keypair_with_level_and_suite, Level, Session, SUITE_AES_GCM, SUITE_CHACHA,
};

#[test]
fn all_levels_roundtrip_and_auto_detect() {
    let msg = b"difficulty level round-trip test message";
    for level in [Level::Lite, Level::Compact, Level::Balanced, Level::Max] {
        let kp = keypair_with_level(level).unwrap();
        assert_eq!(detect_level(&kp.public).unwrap(), level);
        assert_eq!(detect_level(&kp.secret).unwrap(), level);

        let ct = encrypt(&kp.public, msg).unwrap();
        assert_eq!(detect_level(&ct).unwrap(), level);

        let pt = decrypt(&kp.secret, &ct).unwrap();
        assert_eq!(pt, msg);

        // Tamper rejected
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(decrypt(&kp.secret, &bad).is_err());

        // Wrong key (same level) rejected
        let other = keypair_with_level(level).unwrap();
        assert!(decrypt(&other.secret, &ct).is_err());
    }
}

#[test]
fn chacha_and_context_across_levels() {
    for level in [Level::Lite, Level::Compact, Level::Balanced, Level::Max] {
        let kp = keypair_with_level_and_suite(level, SUITE_CHACHA).unwrap();
        let ct = encrypt_with_context(&kp.public, b"backup-v1", b"secret data").unwrap();
        assert_eq!(
            decrypt_with_context(&kp.secret, b"backup-v1", &ct).unwrap(),
            b"secret data"
        );
        assert!(decrypt_with_context(&kp.secret, b"other-ctx", &ct).is_err());

        // Cross-suite AES vs ChaCha rejected
        let aes_kp = keypair_with_level_and_suite(level, SUITE_AES_GCM).unwrap();
        assert!(decrypt(&aes_kp.secret, &ct).is_err());
    }
}

#[test]
fn sessions_work_at_every_level() {
    for level in [Level::Lite, Level::Compact, Level::Balanced, Level::Max] {
        let bob = keypair_with_level(level).unwrap();
        let (mut alice_s, hs) = Session::initiate(&bob.public).unwrap();
        let mut bob_s = Session::accept(&bob.secret, &hs).unwrap();
        let m1 = alice_s.send(b"hello over session").unwrap();
        assert_eq!(bob_s.recv(&m1).unwrap(), b"hello over session");
        let m2 = bob_s.send(b"reply over session").unwrap();
        assert_eq!(alice_s.recv(&m2).unwrap(), b"reply over session");
        // Replay rejected
        assert!(bob_s.recv(&m1).is_err());
    }
}

#[test]
fn level_metadata_and_cross_level_rejection() {
    assert!(!Level::Lite.is_quantum_safe());
    assert!(Level::Compact.is_quantum_safe());
    assert!(Level::Balanced.is_quantum_safe());
    assert!(Level::Max.is_quantum_safe());
    assert_eq!(Level::default(), Level::Max);

    let lite = keypair_with_level(Level::Lite).unwrap();
    let compact = keypair_with_level(Level::Compact).unwrap();
    let ct_lite = encrypt(&lite.public, b"hi").unwrap();
    assert!(decrypt(&compact.secret, &ct_lite).is_err());
}
