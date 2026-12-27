//! QTala: maximum-security triple-hybrid post-quantum encryption.
//! Default encrypt() is anonymous sealed-box only; authenticated
//! sender (suites 0x03/0x04), identity signatures, and forward-secret
//! sessions are separate APIs. Not yet independently audited.
pub use qtala_core::{
    clear_buffer, decrypt, decrypt_authenticated, decrypt_chunked, decrypt_stream,
    decrypt_with_context, decrypt_with_min_level, detect_level, encrypt, encrypt_authenticated,
    encrypt_authenticated_with_options, encrypt_chunked, encrypt_stream, encrypt_with_context,
    encrypt_with_min_level, encrypt_with_options, fingerprint, identity_keypair, keypair,
    keypair_with_level, keypair_with_level_and_suite, keypair_with_suite, sign, unwrap_secret,
    upgrade_identity_secret_blob, upgrade_secret_blob, verify, wrap_secret,
    wrap_secret_with_params, AuthSession, EncryptOptions, Error, IdentityHandle, IdentityKeypair,
    IdentityPublicHandle, Keypair, Level, LiteEphemeralPool, PublicKeyHandle, RekeyPolicy, Result,
    SecretKeyHandle, Session, DEFAULT_STREAM_CHUNK_SIZE, MAX_EPHEMERAL_POOL_SIZE,
    MAX_OUT_OF_ORDER_SKIP, MAX_STREAM_CHUNK_SIZE, MIN_STREAM_CHUNK_SIZE, SESSION_SUITE_AES,
    SESSION_SUITE_AES_SHA256, SESSION_SUITE_CHACHA, SESSION_SUITE_CHACHA_SHA256, SUITE_AES_GCM,
    SUITE_AUTH_AES_GCM, SUITE_AUTH_CHACHA, SUITE_BALANCED_AES, SUITE_BALANCED_CHACHA, SUITE_CHACHA,
    SUITE_COMPACT_AES, SUITE_COMPACT_CHACHA, SUITE_LITE_AES, SUITE_LITE_CHACHA,
    SUITE_SEALED_AES_GCM, SUITE_SEALED_CHACHA,
};
