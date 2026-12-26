use qtala_core::*;

#[test]
fn hybrid_sign_verify_and_tamper() {
    let id = identity_keypair().unwrap();
    let sig = sign(&id.secret, b"hello qtala").unwrap();
    verify(&id.public, b"hello qtala", &sig).unwrap();
    assert!(verify(&id.public, b"hello qtalb", &sig).is_err());
    let mut bad = sig.clone();
    let n = bad.len();
    bad[n - 1] ^= 1; // Ed25519 part
    assert!(verify(&id.public, b"hello qtala", &bad).is_err());
    let mut bad2 = sig.clone();
    bad2[20] ^= 1; // ML-DSA part
    assert!(verify(&id.public, b"hello qtala", &bad2).is_err());
    let other = identity_keypair().unwrap();
    assert!(verify(&other.public, b"hello qtala", &sig).is_err());
}

#[test]
fn authenticated_roundtrip_and_impersonation_rejected() {
    let recipient = keypair().unwrap();
    let sender = identity_keypair().unwrap();
    let ct = encrypt_authenticated(&recipient.public, &sender.secret, b"auth msg").unwrap();
    assert_eq!(ct[9], SUITE_AUTH_AES_GCM);
    let pt =
        decrypt_authenticated(&recipient.secret, &recipient.public, &sender.public, &ct).unwrap();
    assert_eq!(pt, b"auth msg");
    // Wrong expected sender identity must fail before decryption.
    let impostor = identity_keypair().unwrap();
    assert!(
        decrypt_authenticated(&recipient.secret, &recipient.public, &impostor.public, &ct).is_err()
    );
    // Tampered ciphertext fails signature.
    let mut bad = ct.clone();
    let n = bad.len();
    bad[n - 5] ^= 1;
    assert!(
        decrypt_authenticated(&recipient.secret, &recipient.public, &sender.public, &bad).is_err()
    );
    // Transplant to another recipient fails (recipient hash signed).
    let other_recipient = keypair().unwrap();
    assert!(decrypt_authenticated(
        &other_recipient.secret,
        &other_recipient.public,
        &sender.public,
        &ct
    )
    .is_err());
}

#[test]
fn session_ratchet_order_replay_and_direction() {
    let bob = keypair().unwrap();
    let (mut alice_s, handshake) = Session::initiate(&bob.public).unwrap();
    let mut bob_s = Session::accept(&bob.secret, &handshake).unwrap();
    assert_eq!(alice_s.session_id(), bob_s.session_id());

    let m1 = alice_s.send(b"one").unwrap();
    let m2 = alice_s.send(b"two").unwrap();
    // Out of order rejected, state not advanced.
    assert!(bob_s.recv(&m2).is_err());
    assert_eq!(bob_s.recv(&m1).unwrap(), b"one");
    // Replay rejected.
    assert!(bob_s.recv(&m1).is_err());
    assert_eq!(bob_s.recv(&m2).unwrap(), b"two");
    // Reverse direction works, garbage does not desync.
    let r1 = bob_s.send(b"reply").unwrap();
    let mut garbage = r1.clone();
    let n = garbage.len();
    garbage[n - 1] ^= 1;
    assert!(alice_s.recv(&garbage).is_err());
    assert_eq!(alice_s.recv(&r1).unwrap(), b"reply");
    // Same plaintext twice gives different ciphertexts (ratchet+nonce).
    let a = alice_s.send(b"same").unwrap();
    let b = alice_s.send(b"same").unwrap();
    assert_ne!(a, b);
}

#[test]
fn session_wrong_recipient_cannot_accept() {
    let bob = keypair().unwrap();
    let eve = keypair().unwrap();
    let (_s, handshake) = Session::initiate(&bob.public).unwrap();
    assert!(Session::accept(&eve.secret, &handshake).is_err());
}

#[test]
fn secret_blob_tamper_rejected_and_wrap_works() {
    let kp = qtala_core::keypair().unwrap();
    assert_eq!(kp.secret[8], 2, "new secret blobs are tagged v2");
    let ct = qtala_core::encrypt(&kp.public, b"hi").unwrap();
    // Flip bytes in header, body, and tag: all rejected before decrypt.
    for pos in [9usize, 20, 100, kp.secret.len() - 1] {
        let mut bad = kp.secret.clone();
        bad[pos] ^= 1;
        assert!(qtala_core::decrypt(&bad, &ct).is_err(), "pos {pos}");
    }
    // Legacy v1 blob (strip tag, version=1) still decrypts, and
    // upgrade re-tags it; tampering the upgraded blob is rejected.
    let mut legacy = kp.secret[..kp.secret.len() - 32].to_vec();
    legacy[8] = 1;
    assert_eq!(qtala_core::decrypt(&legacy, &ct).unwrap(), b"hi");
    let upgraded = qtala_core::upgrade_secret_blob(&legacy).unwrap();
    assert_eq!(qtala_core::decrypt(&upgraded, &ct).unwrap(), b"hi");
    let mut bad = upgraded.clone();
    bad[50] ^= 1;
    assert!(qtala_core::decrypt(&bad, &ct).is_err());
    // Passphrase wrap: roundtrip, wrong passphrase, tamper.
    let wrapped =
        qtala_core::wrap_secret(&kp.secret, b"correct horse battery staple 128bit").unwrap();
    assert_eq!(
        qtala_core::unwrap_secret(&wrapped, b"correct horse battery staple 128bit").unwrap(),
        kp.secret
    );
    assert!(qtala_core::unwrap_secret(&wrapped, b"wrong passphrase").is_err());
    let mut bad = wrapped.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(qtala_core::unwrap_secret(&bad, b"correct horse battery staple 128bit").is_err());
}

#[test]
fn identity_secret_tamper_rejected() {
    let id = qtala_core::identity_keypair().unwrap();
    assert_eq!(id.secret[8], 2);
    let sig = qtala_core::sign(&id.secret, b"msg").unwrap();
    qtala_core::verify(&id.public, b"msg", &sig).unwrap();
    for pos in [10usize, 40, id.secret.len() - 1] {
        let mut bad = id.secret.clone();
        bad[pos] ^= 1;
        assert!(qtala_core::sign(&bad, b"msg").is_err(), "pos {pos}");
    }
    let mut legacy = id.secret[..id.secret.len() - 32].to_vec();
    legacy.drain(9..10); // remove v2 flags byte
    legacy[8] = 1;
    assert!(qtala_core::sign(&legacy, b"msg").is_ok());
    let upgraded = qtala_core::upgrade_identity_secret_blob(&legacy).unwrap();
    assert!(qtala_core::sign(&upgraded, b"msg").is_ok());
}

#[test]
fn session_dh_rekey_heals_and_rejects_replay() {
    let kp = qtala_core::keypair().unwrap();
    let (mut a, handshake) = qtala_core::Session::initiate(&kp.public).unwrap();
    let mut b = qtala_core::Session::accept(&kp.secret, &handshake).unwrap();
    let m1 = a.send(b"before").unwrap();
    assert_eq!(b.recv(&m1).unwrap(), b"before");
    assert_eq!(a.epoch(), 0);
    // Rekey round-trip.
    let offer = a.rekey_offer().unwrap();
    // Second concurrent offer is refused.
    assert!(a.rekey_offer().is_err());
    let response = b.recv_rekey_offer(&offer).unwrap();
    assert_eq!(b.epoch(), 1);
    // Tampered response rejected, state untouched, retry works.
    let mut bad = response.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(a.recv_rekey_response(&bad).is_err());
    assert_eq!(a.epoch(), 0);
    a.recv_rekey_response(&response).unwrap();
    assert_eq!(a.epoch(), 1);
    // Both directions work on new chains.
    let m2 = a.send(b"after").unwrap();
    assert_eq!(b.recv(&m2).unwrap(), b"after");
    let m3 = b.send(b"reply").unwrap();
    assert_eq!(a.recv(&m3).unwrap(), b"reply");
    // Pre-rekey ciphertext replay rejected.
    assert!(b.recv(&m1).is_err());
    // Second rekey also works.
    let offer2 = b.rekey_offer().unwrap();
    let response2 = a.recv_rekey_offer(&offer2).unwrap();
    b.recv_rekey_response(&response2).unwrap();
    assert_eq!(a.epoch(), 2);
    assert_eq!(b.epoch(), 2);
    let m4 = a.send(b"epoch2").unwrap();
    assert_eq!(b.recv(&m4).unwrap(), b"epoch2");
}

#[test]
fn session_batch_zero_alloc_and_forward_secrecy() {
    let kp = qtala_core::keypair_with_level(qtala_core::Level::Balanced).unwrap();
    let (mut a, hs) = qtala_core::Session::initiate(&kp.public).unwrap();
    let mut b = qtala_core::Session::accept(&kp.secret, &hs).unwrap();
    let mut ct_buf = [0u8; 128];
    let mut pt_buf = [0u8; 64];
    let mut past_cts = Vec::new();
    // Cross the 64-message batch boundary multiple times (150 messages).
    for i in 0..150u32 {
        let msg = format!("msg-{i:04}");
        let n = a.send_into(msg.as_bytes(), &mut ct_buf).unwrap();
        let ct = ct_buf[..n].to_vec();
        // Tampered ciphertext must NOT consume/desync the recv batch key.
        let mut bad = ct.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(b.recv_into(&bad, &mut pt_buf).is_err());
        // Real message still decrypts cleanly in-place.
        let m = b.recv_into(&ct, &mut pt_buf).unwrap();
        assert_eq!(&pt_buf[..m], msg.as_bytes());
        if i < 5 || i == 63 || i == 64 {
            past_cts.push(ct);
        }
    }
    // Every past message (including across batch refill boundaries) is rejected on replay.
    for old_ct in &past_cts {
        assert!(b.recv_into(old_ct, &mut pt_buf).is_err());
        assert!(b.recv(old_ct).is_err());
    }
}
