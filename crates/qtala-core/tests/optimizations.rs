//! Regression tests for v0.10.2 optimizations (Opt 1-6).

use qtala_core::{
    decrypt, decrypt_authenticated, encrypt, encrypt_with_options, fingerprint, identity_keypair,
    keypair_with_level, sign, verify, EncryptOptions, Error, IdentityHandle, IdentityPublicHandle,
    Level, LiteEphemeralPool, PublicKeyHandle, SecretKeyHandle, Session, MAX_EPHEMERAL_POOL_SIZE,
    SESSION_SUITE_AES, SESSION_SUITE_AES_SHA256, SESSION_SUITE_CHACHA, SESSION_SUITE_CHACHA_SHA256,
};

#[test]
fn opt1_pk_hash_handle_matches_fingerprint_and_roundtrips_all_levels() {
    let msg = b"handle cache round-trip payload";
    for level in [Level::Lite, Level::Compact, Level::Balanced, Level::Max] {
        let kp = keypair_with_level(level).unwrap();
        let pkh = PublicKeyHandle::from_bytes(&kp.public).unwrap();
        assert_eq!(pkh.level(), level);
        assert_eq!(pkh.pk_hash(), &fingerprint(&kp.public));
        assert_eq!(pkh.fingerprint(), fingerprint(&kp.public));

        // Standard encrypt/decrypt
        let ct = pkh.encrypt(msg).unwrap();
        assert_eq!(decrypt(&kp.secret, &ct).unwrap(), msg);

        // Context-bound
        let ct_ctx = pkh.encrypt_with_context(b"opt-ctx", msg).unwrap();
        assert!(qtala_core::decrypt_with_context(&kp.secret, b"wrong", &ct_ctx).is_err());
        assert_eq!(
            qtala_core::decrypt_with_context(&kp.secret, b"opt-ctx", &ct_ctx).unwrap(),
            msg
        );

        // Padded
        let ct_pad = pkh
            .encrypt_with_options(
                msg,
                EncryptOptions {
                    pad_to_bucket: true,
                },
            )
            .unwrap();
        assert_eq!(decrypt(&kp.secret, &ct_pad).unwrap(), msg);

        // Cross-compatibility: raw encrypt decrypts with SecretKeyHandle
        let raw_ct = encrypt(&kp.public, msg).unwrap();
        let skh = SecretKeyHandle::from_bytes(&kp.secret).unwrap();
        assert_eq!(skh.decrypt(&raw_ct).unwrap(), msg);
        assert_eq!(skh.decrypt(&ct).unwrap(), msg);
    }
}

#[test]
fn opt2_expanded_secret_handle_validates_and_enforces_min_level() {
    let balanced = keypair_with_level(Level::Balanced).unwrap();
    let mut bad_sk = balanced.secret.clone();
    bad_sk[20] ^= 0x01;
    assert!(SecretKeyHandle::from_bytes(&bad_sk).is_err());

    let skh = SecretKeyHandle::from_bytes(&balanced.secret).unwrap();
    let ct = encrypt_with_options(
        &balanced.public,
        b"min level check",
        EncryptOptions {
            pad_to_bucket: true,
        },
    )
    .unwrap();
    assert_eq!(
        skh.decrypt_with_min_level(&ct, Level::Balanced).unwrap(),
        b"min level check"
    );
    assert_eq!(
        skh.decrypt_with_min_level(&ct, Level::Max),
        Err(Error::UnsupportedSuite)
    );
}

#[test]
fn opt2_identity_handle_sign_verify_and_auth_ct() {
    let recipient = keypair_with_level(Level::Max).unwrap();
    let pkh = PublicKeyHandle::from_bytes(&recipient.public).unwrap();
    let skh = SecretKeyHandle::from_bytes(&recipient.secret).unwrap();

    let id = identity_keypair().unwrap();
    let mut bad_id_sk = id.secret.clone();
    bad_id_sk[15] ^= 0x01;
    assert!(IdentityHandle::from_secret(&bad_id_sk).is_err());

    let idh = IdentityHandle::from_secret(&id.secret).unwrap();
    let idph = IdentityPublicHandle::from_bytes(&id.public).unwrap();
    assert_eq!(idh.public_bytes(), id.public.as_slice());
    assert_eq!(idh.public_hash(), idph.public_hash());

    let sig = idh.sign(b"signed via handle").unwrap();
    idph.verify(b"signed via handle", &sig).unwrap();
    verify(&id.public, b"signed via handle", &sig).unwrap();
    assert!(idph.verify(b"tampered", &sig).is_err());

    // Cross-compat: raw sign verifies via handle
    let raw_sig = sign(&id.secret, b"raw sig").unwrap();
    idph.verify(b"raw sig", &raw_sig).unwrap();

    // Authenticated ciphertext using both handles
    let act = pkh
        .encrypt_authenticated_with_handle(&idh, b"auth via handles")
        .unwrap();
    assert_eq!(act[9], qtala_core::SUITE_AUTH_AES_GCM);
    assert_eq!(
        decrypt_authenticated(&recipient.secret, &recipient.public, &id.public, &act).unwrap(),
        b"auth via handles"
    );
    // Session init/accept via handles
    let (mut s1, hs) = pkh.session_initiate().unwrap();
    let mut s2 = skh.session_accept(&hs).unwrap();
    let m = s1.send(b"session via handles").unwrap();
    assert_eq!(s2.recv(&m).unwrap(), b"session via handles");
}

#[test]
fn opt3_session_sha256_ratchet_suites_and_replay_safety() {
    let bob = keypair_with_level(Level::Balanced).unwrap();
    let pkh = PublicKeyHandle::from_bytes(&bob.public).unwrap();
    let skh = SecretKeyHandle::from_bytes(&bob.secret).unwrap();

    // Reject unknown session suite
    assert_eq!(
        Session::initiate_with_session_suite(&bob.public, 0x19).err(),
        Some(Error::UnsupportedSuite)
    );

    for suite in [
        SESSION_SUITE_AES,
        SESSION_SUITE_CHACHA,
        SESSION_SUITE_AES_SHA256,
        SESSION_SUITE_CHACHA_SHA256,
    ] {
        let (mut a, hs) = pkh.session_initiate_with_session_suite(suite).unwrap();
        let mut b = skh.session_accept(&hs).unwrap();
        assert_eq!(a.suite(), suite);
        assert_eq!(b.suite(), suite);

        // Duplicate handshake accept fails closed
        assert!(skh.session_accept(&hs).is_err());

        // Cross the 64-message batch boundary
        let mut ct_buf = [0u8; 128];
        let mut pt_buf = [0u8; 64];
        let mut first_ct = Vec::new();
        for i in 0..80u32 {
            let msg = format!("s{suite:02x}-m{i:03}");
            let n = a.send_into(msg.as_bytes(), &mut ct_buf).unwrap();
            if i == 0 {
                first_ct = ct_buf[..n].to_vec();
            }
            let mut bad = ct_buf[..n].to_vec();
            bad[n - 1] ^= 1;
            assert!(b.recv_into(&bad, &mut pt_buf).is_err());
            let m = b.recv_into(&ct_buf[..n], &mut pt_buf).unwrap();
            assert_eq!(&pt_buf[..m], msg.as_bytes());
        }
        // Replay rejected
        assert!(b.recv(&first_ct).is_err());

        // Rekey works on every suite
        let offer = a.rekey_offer().unwrap();
        let resp = b.recv_rekey_offer(&offer).unwrap();
        a.recv_rekey_response(&resp).unwrap();
        assert_eq!(a.epoch(), 1);
        assert_eq!(b.epoch(), 1);
        let post = a.send(b"post-rekey").unwrap();
        assert_eq!(b.recv(&post).unwrap(), b"post-rekey");
    }
}

#[test]
fn opt5_lite_ephemeral_pool_single_use_cap_and_fail_closed() {
    let lite = keypair_with_level(Level::Lite).unwrap();
    let lite_pkh = PublicKeyHandle::from_bytes(&lite.public).unwrap();
    let lite_skh = SecretKeyHandle::from_bytes(&lite.secret).unwrap();

    // Reject non-Lite keys
    let balanced = keypair_with_level(Level::Balanced).unwrap();
    let bal_pkh = PublicKeyHandle::from_bytes(&balanced.public).unwrap();
    assert_eq!(
        LiteEphemeralPool::new(&bal_pkh, 8).err(),
        Some(Error::UnsupportedSuite)
    );

    // Reject 0 and over-cap
    assert_eq!(
        LiteEphemeralPool::new(&lite_pkh, 0).err(),
        Some(Error::InvalidFormat)
    );
    assert_eq!(
        LiteEphemeralPool::new(&lite_pkh, MAX_EPHEMERAL_POOL_SIZE + 1).err(),
        Some(Error::InvalidFormat)
    );

    // Valid pool: single-use, distinct ciphertexts, fail-closed on exhaustion
    let mut pool = LiteEphemeralPool::new(&lite_pkh, 3).unwrap();
    assert_eq!(pool.remaining(), 3);
    let c1 = pool.encrypt(b"same").unwrap();
    let c2 = pool.encrypt(b"same").unwrap();
    let c3 = pool.encrypt_with_context(b"ctx", b"same").unwrap();
    assert_eq!(pool.remaining(), 0);
    assert_ne!(c1, c2);
    assert_eq!(lite_skh.decrypt(&c1).unwrap(), b"same");
    assert_eq!(decrypt(&lite.secret, &c2).unwrap(), b"same");
    assert_eq!(lite_skh.decrypt_with_context(b"ctx", &c3).unwrap(), b"same");
    assert!(lite_skh.decrypt(&c3).is_err());

    // Exhausted pool fails closed
    assert_eq!(pool.encrypt(b"too many").err(), Some(Error::InvalidFormat));
}
