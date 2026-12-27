//! Security hardening regression & attack tests for QTala v0.11.0 (P0 + P1).

use qtala_core::{
    decrypt_chunked, encrypt_chunked, identity_keypair, keypair_with_level, unwrap_secret,
    wrap_secret, wrap_secret_with_params, AuthSession, Error, IdentityHandle, Level, RekeyPolicy,
    Session, MAX_OUT_OF_ORDER_SKIP,
};

#[test]
fn p0_auth_session_mutual_auth_fast_rekey_and_deadline_enforced() {
    let bob_kp = keypair_with_level(Level::Balanced).unwrap();
    let alice_id = identity_keypair().unwrap();
    let bob_id = identity_keypair().unwrap();
    let alice_idh = IdentityHandle::from_secret(&alice_id.secret).unwrap();
    let bob_idh = IdentityHandle::from_secret(&bob_id.secret).unwrap();

    let policy = RekeyPolicy {
        max_messages_before_reauth: 4,
        max_age_secs: 3600,
    };

    let (mut alice, init_wire) =
        AuthSession::initiate(&bob_kp.public, &alice_idh, &bob_id.public, policy).unwrap();
    assert!(!alice.is_ready());

    let (mut bob, accept_wire) = AuthSession::accept(
        &bob_kp.secret,
        &bob_idh,
        &alice_id.public,
        &init_wire,
        policy,
    )
    .unwrap();
    alice.finish_accept(&accept_wire).unwrap();
    assert!(alice.is_ready() && bob.is_ready());

    // Normal encrypted message exchange
    let c1 = alice.send(b"hello auth").unwrap();
    assert_eq!(bob.recv(&c1).unwrap(), b"hello auth");
    let c2 = bob.recv_fast_rekey_offer(&alice.fast_rekey_offer().unwrap());
    // Use proper offer/resp pair instead of discarding offer:
    drop(c2);

    // Fresh pair for clean fast rekey + full re-handshake deadline test
    let (mut a, iw) =
        AuthSession::initiate(&bob_kp.public, &alice_idh, &bob_id.public, policy).unwrap();
    let (mut b, aw) =
        AuthSession::accept(&bob_kp.secret, &bob_idh, &alice_id.public, &iw, policy).unwrap();
    a.finish_accept(&aw).unwrap();

    let offer = a.fast_rekey_offer().unwrap();
    let resp = b.recv_fast_rekey_offer(&offer).unwrap();
    a.recv_fast_rekey_response(&offer, &resp).unwrap();
    assert_eq!(a.epoch(), 1);
    assert_eq!(b.epoch(), 1);

    // Send 4 messages (meets max_messages_before_reauth = 4)
    for i in 0..4u8 {
        let m = a.send(&[i]).unwrap();
        assert_eq!(b.recv(&m).unwrap(), &[i]);
    }
    assert!(a.needs_reauth());
    assert!(b.needs_reauth());
    // 5th message MUST fail closed until full identity-authenticated re-handshake
    assert!(a.send(b"blocked").is_err());

    // Full re-handshake resets deadline and heals epoch
    let ro = a.full_rehandshake_offer(&alice_idh).unwrap();
    let rr = b.recv_full_rehandshake_offer(&bob_idh, &ro).unwrap();
    a.recv_full_rehandshake_response(&rr).unwrap();
    assert!(!a.needs_reauth() && !b.needs_reauth());
    let after = a.send(b"healed").unwrap();
    assert_eq!(b.recv(&after).unwrap(), b"healed");
}

#[test]
fn p0_active_attacker_rekey_substitution_and_wrong_identity_fail_closed() {
    let bob_kp = keypair_with_level(Level::Balanced).unwrap();
    let alice_id = identity_keypair().unwrap();
    let bob_id = identity_keypair().unwrap();
    let eve_id = identity_keypair().unwrap();
    let alice_idh = IdentityHandle::from_secret(&alice_id.secret).unwrap();
    let bob_idh = IdentityHandle::from_secret(&bob_id.secret).unwrap();
    let eve_idh = IdentityHandle::from_secret(&eve_id.secret).unwrap();
    let policy = RekeyPolicy::default();

    // Wrong expected peer identity rejected at accept
    let (_a, iw) =
        AuthSession::initiate(&bob_kp.public, &alice_idh, &bob_id.public, policy).unwrap();
    assert!(
        AuthSession::accept(&bob_kp.secret, &bob_idh, &eve_id.public, &iw, policy).is_err(),
        "wrong peer identity must fail closed"
    );

    // Legit session established
    let (mut a, iw2) =
        AuthSession::initiate(&bob_kp.public, &alice_idh, &bob_id.public, policy).unwrap();
    let (mut b, aw2) =
        AuthSession::accept(&bob_kp.secret, &bob_idh, &alice_id.public, &iw2, policy).unwrap();
    a.finish_accept(&aw2).unwrap();

    // Active MITM tampers with fast rekey confirmation MAC -> session closed permanently
    let fo = a.fast_rekey_offer().unwrap();
    let mut fr = b.recv_fast_rekey_offer(&fo).unwrap();
    let last = fr.len() - 1;
    fr[last] ^= 0x55;
    assert!(a.recv_fast_rekey_response(&fo, &fr).is_err());
    assert!(a.is_closed(), "tampered MAC must close session permanently");
    assert!(a.send(b"must fail").is_err());

    // Active attacker substitutes forged full re-handshake signed by Eve -> Bob closes session
    let (mut a2, iw3) =
        AuthSession::initiate(&bob_kp.public, &alice_idh, &bob_id.public, policy).unwrap();
    let (mut b2, aw3) =
        AuthSession::accept(&bob_kp.secret, &bob_idh, &alice_id.public, &iw3, policy).unwrap();
    a2.finish_accept(&aw3).unwrap();
    let eve_offer = a2.full_rehandshake_offer(&eve_idh).unwrap();
    assert!(b2
        .recv_full_rehandshake_offer(&bob_idh, &eve_offer)
        .is_err());
    assert!(b2.is_closed(), "forged re-handshake must close session");
}

#[test]
fn p1_argon2id_wrap_secret_and_legacy_v1_unwrap() {
    let kp = keypair_with_level(Level::Max).unwrap();
    // Use lower valid cost (8 MiB, t=1, p=1) so test finishes quickly
    let wrapped = wrap_secret_with_params(&kp.secret, b"my strong password", 8192, 1, 1).unwrap();
    assert_eq!(&wrapped[..8], b"QTALAWP2");
    assert_eq!(wrapped[8], 2);
    assert_eq!(
        unwrap_secret(&wrapped, b"my strong password").unwrap(),
        kp.secret
    );
    assert!(unwrap_secret(&wrapped, b"wrong").is_err());

    // Tampered wrapped blob rejected
    let mut bad = wrapped.clone();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(unwrap_secret(&bad, b"my strong password").is_err());

    // Invalid cost params rejected fail-closed
    assert!(wrap_secret_with_params(&kp.secret, b"pw", 1024, 1, 1).is_err());
    assert!(wrap_secret_with_params(&kp.secret, b"pw", 512_000, 1, 1).is_err());
    assert!(wrap_secret_with_params(&kp.secret, b"pw", 8192, 0, 1).is_err());

    // Default wrap_secret() emits QTALAWP2 (Argon2id 64 MiB)
    let def = wrap_secret(&kp.secret, b"default argon2id").unwrap();
    assert_eq!(&def[..8], b"QTALAWP2");
    assert_eq!(unwrap_secret(&def, b"default argon2id").unwrap(), kp.secret);
}

#[test]
fn p1_streaming_chunked_aead_roundtrip_and_attacks() {
    let kp = keypair_with_level(Level::Balanced).unwrap();
    // 3 full chunks + tail (chunk_size = 1024)
    let mut data = vec![0u8; 3500];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }

    let blob = encrypt_chunked(&kp.public, &data, 1024).unwrap();
    assert_eq!(&blob[..8], b"QTALASTR");
    assert_eq!(decrypt_chunked(&kp.secret, &blob).unwrap(), data);

    // Empty stream round-trip
    let empty_blob = encrypt_chunked(&kp.public, b"", 1024).unwrap();
    assert_eq!(decrypt_chunked(&kp.secret, &empty_blob).unwrap(), b"");

    // Attack 1: truncation (remove last 10 bytes)
    let trunc = &blob[..blob.len() - 10];
    assert!(decrypt_chunked(&kp.secret, trunc).is_err());

    // Attack 2: trailing byte after final chunk
    let mut extra = blob.clone();
    extra.push(0x00);
    assert!(decrypt_chunked(&kp.secret, &extra).is_err());

    // Attack 3: bit flip in chunk payload
    let mut tampered = blob.clone();
    let n = tampered.len();
    tampered[n - 20] ^= 0x01;
    assert!(decrypt_chunked(&kp.secret, &tampered).is_err());

    // Attack 4: swap chunk 0 and chunk 1 (reorder)
    let hdr_wrapped_len = u32::from_le_bytes(blob[18..22].try_into().unwrap()) as usize;
    let c0_start = 22 + hdr_wrapped_len;
    let c0_ct_len =
        u32::from_le_bytes(blob[c0_start + 9..c0_start + 13].try_into().unwrap()) as usize;
    let c0_end = c0_start + 13 + c0_ct_len;
    let c1_ct_len = u32::from_le_bytes(blob[c0_end + 9..c0_end + 13].try_into().unwrap()) as usize;
    let c1_end = c0_end + 13 + c1_ct_len;
    let mut reordered = Vec::with_capacity(blob.len());
    reordered.extend_from_slice(&blob[..c0_start]);
    reordered.extend_from_slice(&blob[c0_end..c1_end]);
    reordered.extend_from_slice(&blob[c0_start..c0_end]);
    reordered.extend_from_slice(&blob[c1_end..]);
    assert!(decrypt_chunked(&kp.secret, &reordered).is_err());
}

#[test]
fn p1_session_out_of_order_window_replay_and_dos_cap() {
    let kp = keypair_with_level(Level::Balanced).unwrap();
    let (mut a, hs) = Session::initiate(&kp.public).unwrap();
    let mut b = Session::accept(&kp.secret, &hs).unwrap();

    let m0 = a.send(b"zero").unwrap();
    let m1 = a.send(b"one").unwrap();
    let m2 = a.send(b"two").unwrap();
    let m3 = a.send(b"three").unwrap();

    // Tampered future message must fail without consuming window or advancing state
    let mut bad_m3 = m3.clone();
    let last = bad_m3.len() - 1;
    bad_m3[last] ^= 0xFF;
    assert!(b.recv_windowed(&bad_m3).is_err());

    // Deliver out of order: 3, 1, 2, 0
    assert_eq!(b.recv_windowed(&m3).unwrap(), b"three");
    assert_eq!(b.recv_windowed(&m1).unwrap(), b"one");
    assert_eq!(b.recv_windowed(&m2).unwrap(), b"two");
    assert_eq!(b.recv_windowed(&m0).unwrap(), b"zero");

    // Replays MUST be rejected
    assert!(b.recv_windowed(&m0).is_err());
    assert!(b.recv_windowed(&m1).is_err());
    assert!(b.recv_windowed(&m3).is_err());

    // Beyond MAX_OUT_OF_ORDER_SKIP MUST be rejected fail-closed
    for _ in 0..(MAX_OUT_OF_ORDER_SKIP + 1) {
        let _ = a.send(b"skip").unwrap();
    }
    let too_far = a.send(b"too far").unwrap();
    assert_eq!(
        b.recv_windowed(&too_far).err(),
        Some(Error::DecryptionFailed)
    );
}
