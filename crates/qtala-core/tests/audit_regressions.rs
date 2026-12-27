//! Regression tests for the v0.10.1 hostile self-audit findings.
//! Covers H1 (duplicate session accept), H2 (sign() oracle forgery),
//! H3 (leveled padding + min-level downgrade policy), and adversarial
//! combiner/parsing/session/blob checks.

use qtala_core::{
    decrypt, decrypt_authenticated, decrypt_with_min_level, encrypt, encrypt_authenticated,
    encrypt_with_min_level, encrypt_with_options, identity_keypair, keypair_with_level, sign,
    EncryptOptions, Error, Level, Session,
};

#[test]
fn h1_duplicate_session_accept_rejected_fail_closed() {
    let bob = keypair_with_level(Level::Max).unwrap();
    let (_alice, handshake) = Session::initiate(&bob.public).unwrap();
    // First accept succeeds.
    let _s1 = Session::accept(&bob.secret, &handshake).unwrap();
    // Second accept of the exact same replayed handshake MUST fail closed
    // to prevent (key, nonce) reuse across duplicate responder sessions.
    let err = Session::accept(&bob.secret, &handshake);
    assert!(
        err.is_err(),
        "duplicate Session::accept must fail closed to prevent nonce reuse"
    );
}

#[test]
fn h2_public_sign_cannot_forge_authenticated_ciphertext() {
    let bob = keypair_with_level(Level::Max).unwrap();
    let sender = identity_keypair().unwrap();

    // Legitimate authenticated ciphertext passes.
    let act = encrypt_authenticated(&bob.public, &sender.secret, b"legit").unwrap();
    assert_eq!(
        decrypt_authenticated(&bob.secret, &bob.public, &sender.public, &act).unwrap(),
        b"legit"
    );

    // Build an exact inner ciphertext + auth-ct signed payload as an oracle attacker would.
    let inner = encrypt(&bob.public, b"forged").unwrap();
    let mut signed = Vec::new();
    signed.extend_from_slice(b"QTala v1 authenticated ciphertext");
    signed.extend_from_slice(&qtala_core::fingerprint(&bob.public));
    signed.extend_from_slice(&qtala_core::fingerprint(&sender.public));
    signed.extend_from_slice(&inner);

    // Attacker tricks sender into calling PUBLIC sign() on that payload.
    let oracle_sig = sign(&sender.secret, &signed).unwrap();

    // Construct a QTALAACT envelope wrapping inner + oracle_sig.
    let outer_suite = match inner[9] {
        qtala_core::SUITE_SEALED_AES_GCM => qtala_core::SUITE_AUTH_AES_GCM,
        qtala_core::SUITE_SEALED_CHACHA => qtala_core::SUITE_AUTH_CHACHA,
        _ => qtala_core::SUITE_AUTH_AES_GCM,
    };
    let mut forged = Vec::new();
    forged.extend_from_slice(b"QTALAACT");
    forged.push(1);
    forged.push(outer_suite);
    forged.extend_from_slice(&qtala_core::fingerprint(&sender.public));
    forged.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    forged.extend_from_slice(&inner);
    forged.extend_from_slice(&(oracle_sig.len() as u32).to_le_bytes());
    forged.extend_from_slice(&oracle_sig);

    // MUST be rejected because auth-ct uses a disjoint internal signature domain.
    assert!(
        decrypt_authenticated(&bob.secret, &bob.public, &sender.public, &forged).is_err(),
        "public sign() oracle must NEVER forge an authenticated ciphertext"
    );
}

#[test]
fn h3_leveled_padding_roundtrip_all_levels() {
    let msg = b"hi";
    let opts = EncryptOptions {
        pad_to_bucket: true,
    };
    for level in [Level::Lite, Level::Compact, Level::Balanced, Level::Max] {
        let kp = keypair_with_level(level).unwrap();
        let ct = encrypt_with_options(&kp.public, msg, opts).unwrap();
        let pt = decrypt(&kp.secret, &ct).unwrap();
        assert_eq!(pt, msg, "padded round-trip failed for level {level:?}");
    }
}

#[test]
fn h3_min_level_policy_enforced_both_directions() {
    let lite = keypair_with_level(Level::Lite).unwrap();
    let compact = keypair_with_level(Level::Compact).unwrap();
    let balanced = keypair_with_level(Level::Balanced).unwrap();

    // Encrypting to Lite under Compact/Balanced/Max policy MUST fail.
    assert_eq!(
        encrypt_with_min_level(&lite.public, b"x", Level::Compact),
        Err(Error::UnsupportedSuite)
    );
    assert_eq!(
        encrypt_with_min_level(&lite.public, b"x", Level::Max),
        Err(Error::UnsupportedSuite)
    );
    assert_eq!(
        encrypt_with_min_level(&compact.public, b"x", Level::Balanced),
        Err(Error::UnsupportedSuite)
    );
    assert_eq!(
        encrypt_with_min_level(&balanced.public, b"x", Level::Max),
        Err(Error::UnsupportedSuite)
    );

    // Decrypting Lite/Compact/Balanced ciphertexts under Max policy MUST fail.
    let ct_lite = encrypt(&lite.public, b"x").unwrap();
    let ct_compact = encrypt(&compact.public, b"x").unwrap();
    let ct_balanced = encrypt(&balanced.public, b"x").unwrap();
    assert_eq!(
        decrypt_with_min_level(&lite.secret, &ct_lite, Level::Max),
        Err(Error::UnsupportedSuite)
    );
    assert_eq!(
        decrypt_with_min_level(&compact.secret, &ct_compact, Level::Balanced),
        Err(Error::UnsupportedSuite)
    );
    assert_eq!(
        decrypt_with_min_level(&balanced.secret, &ct_balanced, Level::Max),
        Err(Error::UnsupportedSuite)
    );

    // Matching level passes.
    assert_eq!(
        decrypt_with_min_level(&balanced.secret, &ct_balanced, Level::Balanced).unwrap(),
        b"x"
    );
}
