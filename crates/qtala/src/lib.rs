//! QTala: maximum-security triple-hybrid post-quantum encryption.
//! Default encrypt() is anonymous sealed-box only; authenticated
//! sender (suites 0x03/0x04), identity signatures, and forward-secret
//! sessions are separate APIs. Not yet independently audited.
pub use qtala_core::{
    clear_buffer, decrypt, decrypt_authenticated, decrypt_with_context, encrypt,
    encrypt_authenticated, encrypt_authenticated_with_options, encrypt_with_context,
    encrypt_with_options, fingerprint, identity_keypair, keypair, keypair_with_suite, sign,
    unwrap_secret, upgrade_identity_secret_blob, upgrade_secret_blob, verify, wrap_secret,
    EncryptOptions, Error, IdentityKeypair, Keypair, Result, Session, SUITE_AES_GCM,
    SUITE_AUTH_AES_GCM, SUITE_AUTH_CHACHA, SUITE_CHACHA, SUITE_SEALED_AES_GCM, SUITE_SEALED_CHACHA,
};
