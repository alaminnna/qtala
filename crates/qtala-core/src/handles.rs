//! Cached immutable key handles and opt-in ephemeral pool for QTala.
//!
//! - [`PublicKeyHandle`]: hashes the recipient public key once at import
//!   and caches parsed KEM keys (including the ~1 MB Classic McEliece
//!   public key boxed once — zero 1 MB copy and zero 1 MB SHA-512 on
//!   repeated `encrypt()` calls).
//! - [`SecretKeyHandle`]: validates the v2 integrity tag once and caches
//!   expanded decapsulation keys (`DecapsulationKey*`, `StaticSecret`,
//!   `classic_mceliece_rust::SecretKey`).
//!   **Security note:** expanded secret material stays in memory for the
//!   lifetime of the handle and is zeroized on drop.
//! - [`IdentityHandle`]: validates the v2 integrity tag once and caches
//!   expanded `ML-DSA-87` + `Ed25519` signing keys plus the derived sender
//!   public key and its SHA-512 hash.
//!   **Security note:** expanded secret material stays in memory for the
//!   lifetime of the handle and is zeroized on drop.
//! - [`IdentityPublicHandle`]: caches decoded `ML-DSA-87` + `Ed25519`
//!   verifying keys for repeated `verify()` calls.
//! - [`LiteEphemeralPool`]: opt-in precomputed X25519 ephemeral pool for
//!   [`Level::Lite`] only. Never used by default. Single-use + zeroized
//!   on consume/drop + strict size cap.

use crate::advanced::{
    parse_identity_public, parse_identity_secret, sign_with_domain_expanded,
    verify_with_domain_expanded, Session, MLDSA_VK_LEN, SESSION_SUITE_AES,
    SESSION_SUITE_AES_SHA256, SESSION_SUITE_CHACHA, SESSION_SUITE_CHACHA_SHA256,
};
use crate::levels::{
    aead_decrypt, aead_encrypt, derive_level_key, Level, MLKEM1024_CT_LEN, MLKEM1024_EK_LEN,
    MLKEM768_CT_LEN, MLKEM768_EK_LEN,
};
use crate::{
    bucket_len, derive_key, os_random, parse_public, parse_secret, put_blob, unpad, EncryptOptions,
    Error, Reader, Result, FLAG_PADDED, MAX_CIPHERTEXT_LEN, MAX_MESSAGE_LEN, MAX_PUBLIC_KEY_LEN,
    MLKEM_CT_LEN, SUITE_AES_GCM, SUITE_AUTH_AES_GCM, SUITE_AUTH_CHACHA, SUITE_SEALED_AES_GCM,
    SUITE_SEALED_CHACHA, VERSION,
};
use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{SigningKey as EdSk, VerifyingKey as EdVk};
use ml_dsa::{Keypair as _, MlDsa87, SigningKey as MlSk, VerifyingKey as MlVk};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{
    DecapsulationKey1024, DecapsulationKey768, EncapsulationKey1024, EncapsulationKey768,
    MlKem1024, MlKem768,
};
use sha2::{Digest, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

/// Hard upper bound on [`LiteEphemeralPool`] capacity.
pub const MAX_EPHEMERAL_POOL_SIZE: usize = 4096;

enum PublicKeyInner {
    Lite,
    Compact {
        mlkem_ek: Box<EncapsulationKey768>,
    },
    Balanced {
        mlkem_ek: Box<EncapsulationKey1024>,
    },
    Max {
        mlkem_ek: Box<EncapsulationKey1024>,
        mc_pk: Box<classic_mceliece_rust::PublicKey<'static>>,
    },
}

/// Immutable parsed public key handle with cached `pk_hash` (SHA-512) and
/// pre-parsed KEM keys. Eliminates repeated 1 MB SHA-512 hashing and 1 MB
/// McEliece public key copies on every `encrypt()` call.
pub struct PublicKeyHandle {
    level: Level,
    suite: u8,
    use_chacha: bool,
    pk_hash: [u8; 64],
    x_pk: [u8; 32],
    inner: PublicKeyInner,
}

impl PublicKeyHandle {
    /// Parse, validate, and hash a QTala public key blob once.
    pub fn from_bytes(public: &[u8]) -> Result<Self> {
        if public.len() > MAX_PUBLIC_KEY_LEN || public.len() < 10 {
            return Err(Error::InvalidFormat);
        }
        if &public[..8] != b"QTALAPK1" {
            return Err(Error::InvalidFormat);
        }
        if public[8] != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let suite = public[9];
        let (level, use_chacha) = Level::from_suite(suite).ok_or(Error::UnsupportedSuite)?;
        let pk_hash: [u8; 64] = Sha512::digest(public).into();

        match level {
            Level::Max => {
                let pk = parse_public(public)?;
                if pk.mc_pk.len() != classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES {
                    return Err(Error::InvalidKey);
                }
                let ek_arr: &ml_kem::Key<EncapsulationKey1024> =
                    pk.mlkem_ek.try_into().map_err(|_| Error::InvalidKey)?;
                let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;
                let mut mc_pk_buf =
                    vec![0u8; classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES].into_boxed_slice();
                mc_pk_buf.copy_from_slice(pk.mc_pk);
                let mc_pk_arr: Box<[u8; classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES]> =
                    mc_pk_buf.try_into().map_err(|_| Error::InvalidKey)?;
                let mc_pk = Box::new(classic_mceliece_rust::PublicKey::from(mc_pk_arr));
                Ok(Self {
                    level,
                    suite,
                    use_chacha,
                    pk_hash,
                    x_pk: pk.x_pk,
                    inner: PublicKeyInner::Max {
                        mlkem_ek: Box::new(ek),
                        mc_pk,
                    },
                })
            }
            Level::Lite => {
                let mut r = Reader {
                    buf: public,
                    pos: 10,
                };
                let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                if r.pos != public.len() {
                    return Err(Error::InvalidFormat);
                }
                Ok(Self {
                    level,
                    suite,
                    use_chacha,
                    pk_hash,
                    x_pk,
                    inner: PublicKeyInner::Lite,
                })
            }
            Level::Compact => {
                let mut r = Reader {
                    buf: public,
                    pos: 10,
                };
                let ek_bytes = r.blob_exact(MLKEM768_EK_LEN)?;
                let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                if r.pos != public.len() {
                    return Err(Error::InvalidFormat);
                }
                let ek_arr: &ml_kem::Key<EncapsulationKey768> =
                    ek_bytes.try_into().map_err(|_| Error::InvalidKey)?;
                let ek = EncapsulationKey768::new(ek_arr).map_err(|_| Error::InvalidKey)?;
                Ok(Self {
                    level,
                    suite,
                    use_chacha,
                    pk_hash,
                    x_pk,
                    inner: PublicKeyInner::Compact {
                        mlkem_ek: Box::new(ek),
                    },
                })
            }
            Level::Balanced => {
                let mut r = Reader {
                    buf: public,
                    pos: 10,
                };
                let ek_bytes = r.blob_exact(MLKEM1024_EK_LEN)?;
                let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                if r.pos != public.len() {
                    return Err(Error::InvalidFormat);
                }
                let ek_arr: &ml_kem::Key<EncapsulationKey1024> =
                    ek_bytes.try_into().map_err(|_| Error::InvalidKey)?;
                let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;
                Ok(Self {
                    level,
                    suite,
                    use_chacha,
                    pk_hash,
                    x_pk,
                    inner: PublicKeyInner::Balanced {
                        mlkem_ek: Box::new(ek),
                    },
                })
            }
        }
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn suite(&self) -> u8 {
        self.suite
    }

    /// Cached SHA-512 fingerprint of the recipient public key blob.
    pub fn pk_hash(&self) -> &[u8; 64] {
        &self.pk_hash
    }

    pub fn fingerprint(&self) -> [u8; 64] {
        self.pk_hash
    }

    pub fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_with_options(message, EncryptOptions::default())
    }

    pub fn encrypt_with_options(&self, message: &[u8], opts: EncryptOptions) -> Result<Vec<u8>> {
        self.encrypt_ctx(message, opts, b"")
    }

    pub fn encrypt_with_context(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_ctx(message, EncryptOptions::default(), context)
    }

    pub fn encrypt_with_min_level(&self, message: &[u8], min_level: Level) -> Result<Vec<u8>> {
        if self.level.rank() < min_level.rank() {
            return Err(Error::UnsupportedSuite);
        }
        self.encrypt(message)
    }

    fn encrypt_ctx(&self, message: &[u8], opts: EncryptOptions, context: &[u8]) -> Result<Vec<u8>> {
        if message.len() > MAX_MESSAGE_LEN {
            return Err(Error::InvalidFormat);
        }
        match &self.inner {
            PublicKeyInner::Max { mlkem_ek, mc_pk } => {
                let fast_layers = || -> Result<(_, _, _, _)> {
                    let (mlkem_ct, ss1) = mlkem_ek.encapsulate();
                    let eph = EphemeralSecret::random();
                    let eph_pk = XPublic::from(&eph);
                    let ss2 = eph.diffie_hellman(&XPublic::from(self.x_pk));
                    if !ss2.was_contributory() {
                        return Err(Error::InvalidKey);
                    }
                    Ok((mlkem_ct, ss1, eph_pk, ss2))
                };
                let mc_layer = || {
                    let mut rng = rand08::rngs::OsRng;
                    classic_mceliece_rust::encapsulate_boxed(mc_pk, &mut rng)
                };
                #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
                let (fast_res, (mc_ct, ss3)) = rayon::join(fast_layers, mc_layer);
                #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
                let (fast_res, (mc_ct, ss3)) = (fast_layers(), mc_layer());
                let (mlkem_ct, ss1, eph_pk, ss2) = fast_res?;

                let header_cap =
                    8 + 1 + 1 + 1 + 64 + 4 + MLKEM_CT_LEN + 32 + 4 + mc_ct.as_array().len() + 12;
                let body_cap = if opts.pad_to_bucket {
                    bucket_len(message.len()) + 16
                } else {
                    message.len() + 16
                };
                let mut out = Vec::with_capacity(header_cap + body_cap);
                out.extend_from_slice(b"QTALACT1");
                out.push(VERSION);
                out.push(self.suite);
                out.push(if opts.pad_to_bucket { FLAG_PADDED } else { 0 });
                out.extend_from_slice(&self.pk_hash);
                put_blob(&mut out, mlkem_ct.as_ref());
                out.extend_from_slice(eph_pk.as_bytes());
                put_blob(&mut out, mc_ct.as_array());
                let mut nonce = [0u8; 12];
                os_random(&mut nonce)?;
                out.extend_from_slice(&nonce);

                let mut key = derive_key(
                    self.suite,
                    &self.pk_hash,
                    mlkem_ct.as_ref(),
                    eph_pk.as_bytes(),
                    mc_ct.as_array(),
                    context,
                    ss1.as_ref(),
                    ss2.as_bytes(),
                    ss3.as_array(),
                );
                let framed;
                let msg_slice: &[u8] = if opts.pad_to_bucket {
                    let total = bucket_len(message.len());
                    let mut f = Vec::with_capacity(total);
                    f.extend_from_slice(&(message.len() as u32).to_le_bytes());
                    f.extend_from_slice(message);
                    f.resize(total, 0);
                    framed = f;
                    &framed
                } else {
                    message
                };
                let ct_res = match self.suite {
                    SUITE_AES_GCM => {
                        let cipher =
                            Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
                        cipher
                            .encrypt(
                                (&nonce).into(),
                                AesPayload {
                                    msg: msg_slice,
                                    aad: &out,
                                },
                            )
                            .map_err(|_| Error::DecryptionFailed)
                    }
                    _ => {
                        let cipher = ChaCha20Poly1305::new_from_slice(&key)
                            .map_err(|_| Error::InvalidKey)?;
                        cipher
                            .encrypt(
                                (&nonce).into(),
                                AesPayload {
                                    msg: msg_slice,
                                    aad: &out,
                                },
                            )
                            .map_err(|_| Error::DecryptionFailed)
                    }
                };
                key.zeroize();
                let ct = ct_res?;
                out.extend_from_slice(&ct);
                Ok(out)
            }
            PublicKeyInner::Lite
            | PublicKeyInner::Compact { .. }
            | PublicKeyInner::Balanced { .. } => {
                let framed;
                let msg_slice: &[u8] = if opts.pad_to_bucket {
                    let total = bucket_len(message.len());
                    let mut f = Vec::with_capacity(total);
                    f.extend_from_slice(&(message.len() as u32).to_le_bytes());
                    f.extend_from_slice(message);
                    f.resize(total, 0);
                    framed = f;
                    &framed
                } else {
                    message
                };
                let (kem_ct, ss_kem, eph_pk, ss_x): (Vec<u8>, Vec<u8>, [u8; 32], _) =
                    match &self.inner {
                        PublicKeyInner::Lite => {
                            let eph = EphemeralSecret::random();
                            let eph_pk = XPublic::from(&eph);
                            let ss_x = eph.diffie_hellman(&XPublic::from(self.x_pk));
                            if !ss_x.was_contributory() {
                                return Err(Error::InvalidKey);
                            }
                            (Vec::new(), Vec::new(), *eph_pk.as_bytes(), ss_x)
                        }
                        PublicKeyInner::Compact { mlkem_ek } => {
                            let (ct, ss) = mlkem_ek.encapsulate();
                            let eph = EphemeralSecret::random();
                            let eph_pk = XPublic::from(&eph);
                            let ss_x = eph.diffie_hellman(&XPublic::from(self.x_pk));
                            if !ss_x.was_contributory() {
                                return Err(Error::InvalidKey);
                            }
                            (
                                ct.as_slice().to_vec(),
                                ss.as_slice().to_vec(),
                                *eph_pk.as_bytes(),
                                ss_x,
                            )
                        }
                        PublicKeyInner::Balanced { mlkem_ek } => {
                            let kem_fn = || mlkem_ek.encapsulate();
                            let x_fn = || -> Result<_> {
                                let eph = EphemeralSecret::random();
                                let eph_pk = XPublic::from(&eph);
                                let ss_x = eph.diffie_hellman(&XPublic::from(self.x_pk));
                                if !ss_x.was_contributory() {
                                    return Err(Error::InvalidKey);
                                }
                                Ok((*eph_pk.as_bytes(), ss_x))
                            };
                            #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
                            let ((ct, ss), x_res) = rayon::join(kem_fn, x_fn);
                            #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
                            let ((ct, ss), x_res) = (kem_fn(), x_fn());
                            let (eph_pk_bytes, ss_x) = x_res?;
                            (
                                ct.as_slice().to_vec(),
                                ss.as_slice().to_vec(),
                                eph_pk_bytes,
                                ss_x,
                            )
                        }
                        PublicKeyInner::Max { .. } => unreachable!(),
                    };

                let mut nonce = [0u8; 12];
                os_random(&mut nonce)?;
                let mut out = Vec::with_capacity(128 + kem_ct.len() + msg_slice.len() + 16);
                out.extend_from_slice(b"QTALACT1");
                out.push(VERSION);
                out.push(self.suite);
                out.push(if opts.pad_to_bucket { FLAG_PADDED } else { 0 });
                out.extend_from_slice(&self.pk_hash);
                if !kem_ct.is_empty() {
                    put_blob(&mut out, &kem_ct);
                }
                out.extend_from_slice(&eph_pk);
                out.extend_from_slice(&nonce);

                let mut key = derive_level_key(
                    self.suite,
                    &self.pk_hash,
                    &kem_ct,
                    &eph_pk,
                    context,
                    &ss_kem,
                    ss_x.as_bytes(),
                );
                let ct_res = aead_encrypt(self.use_chacha, &key, &nonce, &out, msg_slice);
                key.zeroize();
                let ct = ct_res?;
                out.extend_from_slice(&ct);
                Ok(out)
            }
        }
    }

    /// Authenticated encryption reusing both cached recipient `pk_hash`/KEM
    /// keys and cached sender expanded signing keys.
    pub fn encrypt_authenticated_with_handle(
        &self,
        sender: &IdentityHandle,
        message: &[u8],
    ) -> Result<Vec<u8>> {
        self.encrypt_authenticated_with_handle_options(sender, message, EncryptOptions::default())
    }

    pub fn encrypt_authenticated_with_handle_options(
        &self,
        sender: &IdentityHandle,
        message: &[u8],
        opts: EncryptOptions,
    ) -> Result<Vec<u8>> {
        let inner = self.encrypt_with_options(message, opts)?;
        let inner_suite = inner.get(9).copied().ok_or(Error::InvalidFormat)?;
        let outer_suite = match inner_suite {
            SUITE_SEALED_AES_GCM => SUITE_AUTH_AES_GCM,
            SUITE_SEALED_CHACHA => SUITE_AUTH_CHACHA,
            _ => return Err(Error::UnsupportedSuite),
        };
        let mut signed = Vec::with_capacity(33 + 64 + 64 + inner.len());
        signed.extend_from_slice(b"QTala v1 authenticated ciphertext");
        signed.extend_from_slice(&self.pk_hash);
        signed.extend_from_slice(sender.public_hash());
        signed.extend_from_slice(&inner);
        let signature = sign_with_domain_expanded(
            &sender.ml_sk,
            &sender.ed_sk,
            b"QTala v1 internal auth-ct signature context",
            &signed,
        )?;
        let mut out = Vec::with_capacity(8 + 1 + 1 + 64 + 4 + inner.len() + 4 + signature.len());
        out.extend_from_slice(b"QTALAACT");
        out.push(VERSION);
        out.push(outer_suite);
        out.extend_from_slice(sender.public_hash());
        put_blob(&mut out, &inner);
        put_blob(&mut out, &signature);
        Ok(out)
    }

    /// Initiate a forward-secret session using the cached recipient public key.
    pub fn session_initiate(&self) -> Result<(Session, Vec<u8>)> {
        self.session_initiate_with_session_suite(SESSION_SUITE_AES)
    }

    /// Initiate a session with an explicit session suite (`0x11`..=`0x14`).
    pub fn session_initiate_with_session_suite(
        &self,
        session_suite: u8,
    ) -> Result<(Session, Vec<u8>)> {
        if !matches!(
            session_suite,
            SESSION_SUITE_AES
                | SESSION_SUITE_CHACHA
                | SESSION_SUITE_AES_SHA256
                | SESSION_SUITE_CHACHA_SHA256
        ) {
            return Err(Error::UnsupportedSuite);
        }
        let mut root = [0u8; 32];
        os_random(&mut root)?;
        let mut session_id = [0u8; 16];
        os_random(&mut session_id)?;
        let mut init = Vec::with_capacity(58);
        init.extend_from_slice(b"QTALASES");
        init.push(VERSION);
        init.push(session_suite);
        init.extend_from_slice(&session_id);
        init.extend_from_slice(&root);
        let opts = if self.level == Level::Max {
            EncryptOptions {
                pad_to_bucket: true,
            }
        } else {
            EncryptOptions::default()
        };
        let handshake = self.encrypt_with_options(&init, opts)?;
        init.zeroize();
        let session = Session::from_root(&root, session_id, session_suite, true);
        root.zeroize();
        Ok((session, handshake))
    }
}

enum SecretKeyInner {
    Lite,
    Compact {
        mlkem_dk: Box<DecapsulationKey768>,
    },
    Balanced {
        mlkem_dk: Box<DecapsulationKey1024>,
    },
    Max {
        mlkem_dk: Box<DecapsulationKey1024>,
        mc_sk: Box<classic_mceliece_rust::SecretKey<'static>>,
    },
}

/// Cached secret-key handle with expanded decapsulation keys.
///
/// **SECURITY NOTE:** Expanded secret key material stays in memory for the
/// lifetime of this handle (faster repeated decryption, larger live secret
/// footprint). All secret fields are zeroized on drop (`StaticSecret`,
/// `DecapsulationKey*` with `zeroize` feature, and
/// `classic_mceliece_rust::SecretKey` which implements `ZeroizeOnDrop`).
pub struct SecretKeyHandle {
    level: Level,
    suite: u8,
    use_chacha: bool,
    x_sk: StaticSecret,
    inner: SecretKeyInner,
}

impl Drop for SecretKeyHandle {
    fn drop(&mut self) {
        if let SecretKeyInner::Max { mc_sk, .. } = &mut self.inner {
            mc_sk.zeroize();
        }
    }
}

impl SecretKeyHandle {
    /// Parse, verify the v2 integrity tag once, and expand secret key components.
    pub fn from_bytes(secret: &[u8]) -> Result<Self> {
        if secret.len() > crate::MAX_SECRET_KEY_LEN || secret.len() < 10 {
            return Err(Error::InvalidFormat);
        }
        if &secret[..8] != b"QTALASK1" {
            return Err(Error::InvalidFormat);
        }
        let suite = secret[9];
        let (level, use_chacha) = Level::from_suite(suite).ok_or(Error::UnsupportedSuite)?;
        match level {
            Level::Max => {
                let sk = parse_secret(secret)?;
                if sk.mc_sk.len() != classic_mceliece_rust::CRYPTO_SECRETKEYBYTES {
                    return Err(Error::InvalidKey);
                }
                let seed_arr: &ml_kem::Seed =
                    sk.mlkem_seed.try_into().map_err(|_| Error::InvalidKey)?;
                let dk = DecapsulationKey1024::from_seed(*seed_arr);
                let mut mc_sk_buf =
                    vec![0u8; classic_mceliece_rust::CRYPTO_SECRETKEYBYTES].into_boxed_slice();
                mc_sk_buf.copy_from_slice(sk.mc_sk);
                let mc_sk_arr: Box<[u8; classic_mceliece_rust::CRYPTO_SECRETKEYBYTES]> =
                    mc_sk_buf.try_into().map_err(|_| Error::InvalidKey)?;
                let mc_sk = Box::new(classic_mceliece_rust::SecretKey::from(mc_sk_arr));
                Ok(Self {
                    level,
                    suite: sk.suite,
                    use_chacha,
                    x_sk: StaticSecret::from(sk.x_sk),
                    inner: SecretKeyInner::Max {
                        mlkem_dk: Box::new(dk),
                        mc_sk,
                    },
                })
            }
            Level::Lite | Level::Compact | Level::Balanced => {
                if secret[8] != crate::SECRET_VERSION {
                    return Err(Error::InvalidKey);
                }
                crate::verify_secret_tag(secret)?;
                let sk_body = &secret[..secret.len() - crate::SECRET_TAG_LEN];
                let mut sr = Reader {
                    buf: sk_body,
                    pos: 10,
                };
                match level {
                    Level::Lite => {
                        let x_bytes: [u8; 32] = sr.take(32)?.try_into().unwrap();
                        if sr.pos != sk_body.len() {
                            return Err(Error::InvalidKey);
                        }
                        Ok(Self {
                            level,
                            suite,
                            use_chacha,
                            x_sk: StaticSecret::from(x_bytes),
                            inner: SecretKeyInner::Lite,
                        })
                    }
                    Level::Compact => {
                        let seed = sr.blob_exact(crate::MLKEM_SEED_LEN)?;
                        let x_bytes: [u8; 32] = sr.take(32)?.try_into().unwrap();
                        if sr.pos != sk_body.len() {
                            return Err(Error::InvalidKey);
                        }
                        let seed_arr: &ml_kem::Seed =
                            seed.try_into().map_err(|_| Error::InvalidKey)?;
                        let dk = DecapsulationKey768::from_seed(*seed_arr);
                        Ok(Self {
                            level,
                            suite,
                            use_chacha,
                            x_sk: StaticSecret::from(x_bytes),
                            inner: SecretKeyInner::Compact {
                                mlkem_dk: Box::new(dk),
                            },
                        })
                    }
                    Level::Balanced => {
                        let seed = sr.blob_exact(crate::MLKEM_SEED_LEN)?;
                        let x_bytes: [u8; 32] = sr.take(32)?.try_into().unwrap();
                        if sr.pos != sk_body.len() {
                            return Err(Error::InvalidKey);
                        }
                        let seed_arr: &ml_kem::Seed =
                            seed.try_into().map_err(|_| Error::InvalidKey)?;
                        let dk = DecapsulationKey1024::from_seed(*seed_arr);
                        Ok(Self {
                            level,
                            suite,
                            use_chacha,
                            x_sk: StaticSecret::from(x_bytes),
                            inner: SecretKeyInner::Balanced {
                                mlkem_dk: Box::new(dk),
                            },
                        })
                    }
                    Level::Max => unreachable!(),
                }
            }
        }
    }

    pub fn level(&self) -> Level {
        self.level
    }

    pub fn suite(&self) -> u8 {
        self.suite
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_ctx(ciphertext, b"")
    }

    pub fn decrypt_with_context(&self, context: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_ctx(ciphertext, context)
    }

    pub fn decrypt_with_min_level(&self, ciphertext: &[u8], min_level: Level) -> Result<Vec<u8>> {
        let ct_level = crate::detect_level(ciphertext)?;
        if ct_level.rank() < min_level.rank() {
            return Err(Error::UnsupportedSuite);
        }
        self.decrypt(ciphertext)
    }

    pub fn session_accept(&self, handshake: &[u8]) -> Result<Session> {
        let mut init = self.decrypt(handshake)?;
        Session::parse_and_accept_init(&mut init)
    }

    fn decrypt_ctx(&self, ciphertext: &[u8], context: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() > MAX_CIPHERTEXT_LEN {
            return Err(Error::InvalidFormat);
        }
        let mut r = Reader {
            buf: ciphertext,
            pos: 0,
        };
        if r.take(8)? != b"QTALACT1" {
            return Err(Error::InvalidFormat);
        }
        if r.take(1)?[0] != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let suite = r.take(1)?[0];
        if suite != self.suite {
            return Err(Error::UnsupportedSuite);
        }
        let flags = r.take(1)?[0];
        if flags & !FLAG_PADDED != 0 {
            return Err(Error::InvalidFormat);
        }
        let pk_hash = r.take(64)?;

        match &self.inner {
            SecretKeyInner::Max { mlkem_dk, mc_sk } => {
                let mlkem_ct = r.blob_exact(MLKEM_CT_LEN)?;
                let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                let mc_ct = r.blob_exact(classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES)?;
                let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
                let header_len = r.pos;
                let body = &ciphertext[header_len..];
                if body.len() < 16 {
                    return Err(Error::InvalidFormat);
                }
                if flags & FLAG_PADDED != 0 {
                    let pt_len = body.len() - 16;
                    if ![
                        256usize, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216,
                        67108864,
                    ]
                    .contains(&pt_len)
                    {
                        return Err(Error::InvalidFormat);
                    }
                }
                let aad = &ciphertext[..header_len];
                let ct_arr: &ml_kem::Ciphertext<MlKem1024> =
                    mlkem_ct.try_into().map_err(|_| Error::InvalidKey)?;
                let mc_ct_obj = classic_mceliece_rust::Ciphertext::from(
                    <[u8; classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES]>::try_from(mc_ct)
                        .map_err(|_| Error::InvalidKey)?,
                );
                let fast_decaps = || -> Result<(_, _)> {
                    let ss1 = mlkem_dk.decapsulate(ct_arr);
                    let ss2 = self.x_sk.diffie_hellman(&XPublic::from(eph_pk));
                    if !ss2.was_contributory() {
                        return Err(Error::DecryptionFailed);
                    }
                    Ok((ss1, ss2))
                };
                let mc_decaps = || classic_mceliece_rust::decapsulate_boxed(&mc_ct_obj, mc_sk);
                #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
                let (fast_res, ss3) = rayon::join(fast_decaps, mc_decaps);
                #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
                let (fast_res, ss3) = (fast_decaps(), mc_decaps());
                let (ss1, ss2) = fast_res?;
                let mut key = derive_key(
                    suite,
                    pk_hash,
                    mlkem_ct,
                    &eph_pk,
                    mc_ct,
                    context,
                    ss1.as_ref(),
                    ss2.as_bytes(),
                    ss3.as_array(),
                );
                let pt_res = match suite {
                    SUITE_AES_GCM => {
                        let cipher =
                            Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
                        cipher
                            .decrypt((&nonce).into(), AesPayload { msg: body, aad })
                            .map_err(|_| Error::DecryptionFailed)
                    }
                    _ => {
                        let cipher = ChaCha20Poly1305::new_from_slice(&key)
                            .map_err(|_| Error::InvalidKey)?;
                        cipher
                            .decrypt((&nonce).into(), AesPayload { msg: body, aad })
                            .map_err(|_| Error::DecryptionFailed)
                    }
                };
                key.zeroize();
                let mut pt = pt_res?;
                if flags & FLAG_PADDED != 0 {
                    let out = unpad(&pt).map(|m| m.to_vec());
                    pt.zeroize();
                    return out;
                }
                Ok(pt)
            }
            SecretKeyInner::Lite => {
                let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
                let header_len = r.pos;
                let body = &ciphertext[header_len..];
                if body.len() < 16 {
                    return Err(Error::InvalidFormat);
                }
                let aad = &ciphertext[..header_len];
                let ss_x = self.x_sk.diffie_hellman(&XPublic::from(eph_pk));
                if !ss_x.was_contributory() {
                    return Err(Error::DecryptionFailed);
                }
                let mut key =
                    derive_level_key(suite, pk_hash, &[], &eph_pk, context, &[], ss_x.as_bytes());
                let pt_res = aead_decrypt(self.use_chacha, &key, &nonce, aad, body);
                key.zeroize();
                let mut pt = pt_res?;
                if flags & FLAG_PADDED != 0 {
                    let out = unpad(&pt).map(|m| m.to_vec());
                    pt.zeroize();
                    return out;
                }
                Ok(pt)
            }
            SecretKeyInner::Compact { mlkem_dk } => {
                let kem_ct = r.blob_exact(MLKEM768_CT_LEN)?;
                let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
                let header_len = r.pos;
                let body = &ciphertext[header_len..];
                if body.len() < 16 {
                    return Err(Error::InvalidFormat);
                }
                let aad = &ciphertext[..header_len];
                let ct_arr: &ml_kem::Ciphertext<MlKem768> =
                    kem_ct.try_into().map_err(|_| Error::InvalidKey)?;
                let ss_kem = mlkem_dk.decapsulate(ct_arr);
                let ss_x = self.x_sk.diffie_hellman(&XPublic::from(eph_pk));
                if !ss_x.was_contributory() {
                    return Err(Error::DecryptionFailed);
                }
                let mut key = derive_level_key(
                    suite,
                    pk_hash,
                    kem_ct,
                    &eph_pk,
                    context,
                    ss_kem.as_slice(),
                    ss_x.as_bytes(),
                );
                let pt_res = aead_decrypt(self.use_chacha, &key, &nonce, aad, body);
                key.zeroize();
                let mut pt = pt_res?;
                if flags & FLAG_PADDED != 0 {
                    let out = unpad(&pt).map(|m| m.to_vec());
                    pt.zeroize();
                    return out;
                }
                Ok(pt)
            }
            SecretKeyInner::Balanced { mlkem_dk } => {
                let kem_ct = r.blob_exact(MLKEM1024_CT_LEN)?;
                let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
                let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
                let header_len = r.pos;
                let body = &ciphertext[header_len..];
                if body.len() < 16 {
                    return Err(Error::InvalidFormat);
                }
                let aad = &ciphertext[..header_len];
                let ct_arr: &ml_kem::Ciphertext<MlKem1024> =
                    kem_ct.try_into().map_err(|_| Error::InvalidKey)?;
                let kem_fn = || mlkem_dk.decapsulate(ct_arr);
                let x_fn = || -> Result<_> {
                    let ss_x = self.x_sk.diffie_hellman(&XPublic::from(eph_pk));
                    if !ss_x.was_contributory() {
                        return Err(Error::DecryptionFailed);
                    }
                    Ok(ss_x)
                };
                #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
                let (ss_kem, x_res) = rayon::join(kem_fn, x_fn);
                #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
                let (ss_kem, x_res) = (kem_fn(), x_fn());
                let ss_x = x_res?;
                let mut key = derive_level_key(
                    suite,
                    pk_hash,
                    kem_ct,
                    &eph_pk,
                    context,
                    ss_kem.as_slice(),
                    ss_x.as_bytes(),
                );
                let pt_res = aead_decrypt(self.use_chacha, &key, &nonce, aad, body);
                key.zeroize();
                let mut pt = pt_res?;
                if flags & FLAG_PADDED != 0 {
                    let out = unpad(&pt).map(|m| m.to_vec());
                    pt.zeroize();
                    return out;
                }
                Ok(pt)
            }
        }
    }
}

/// Cached identity signing handle with expanded ML-DSA-87 + Ed25519 keys.
///
/// **SECURITY NOTE:** Expanded secret signing keys stay in memory for the
/// lifetime of this handle and are zeroized on drop (`ml-dsa` with `zeroize`
/// feature, `ed25519-dalek::SigningKey`).
pub struct IdentityHandle {
    pub(crate) ml_sk: Box<MlSk<MlDsa87>>,
    pub(crate) ed_sk: EdSk,
    public_bytes: Vec<u8>,
    public_hash: [u8; 64],
}

impl IdentityHandle {
    /// Parse, verify v2 integrity tag once, and expand identity signing keys.
    pub fn from_secret(identity_secret: &[u8]) -> Result<Self> {
        let (mut ml_seed, mut ed_seed) = parse_identity_secret(identity_secret)?;
        let ml_sk = MlSk::<MlDsa87>::from_seed(&ml_seed.into());
        let ed_sk = EdSk::from_bytes(&ed_seed);
        ml_seed.zeroize();
        ed_seed.zeroize();
        let ml_vk = ml_sk.verifying_key().encode();
        let ed_vk = ed_sk.verifying_key().to_bytes();
        let mut public_bytes = Vec::with_capacity(8 + 1 + 4 + MLDSA_VK_LEN + 32);
        public_bytes.extend_from_slice(b"QTALAIDP");
        public_bytes.push(VERSION);
        put_blob(&mut public_bytes, ml_vk.as_ref());
        public_bytes.extend_from_slice(&ed_vk);
        let public_hash: [u8; 64] = Sha512::digest(&public_bytes).into();
        Ok(Self {
            ml_sk: Box::new(ml_sk),
            ed_sk,
            public_bytes,
            public_hash,
        })
    }

    pub fn public_bytes(&self) -> &[u8] {
        &self.public_bytes
    }

    pub fn public_hash(&self) -> &[u8; 64] {
        &self.public_hash
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        sign_with_domain_expanded(
            &self.ml_sk,
            &self.ed_sk,
            b"QTala v1 hybrid signature context",
            message,
        )
    }
}

/// Cached identity verifying handle with decoded ML-DSA-87 + Ed25519 keys.
pub struct IdentityPublicHandle {
    ml_vk: Box<MlVk<MlDsa87>>,
    ed_vk: EdVk,
    public_hash: [u8; 64],
}

impl IdentityPublicHandle {
    pub fn from_bytes(identity_public: &[u8]) -> Result<Self> {
        let (ml_vk_bytes, ed_vk_bytes) = parse_identity_public(identity_public)?;
        let ml_vk_arr: &ml_dsa::EncodedVerifyingKey<MlDsa87> =
            ml_vk_bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ml_vk = MlVk::<MlDsa87>::decode(ml_vk_arr);
        let ed_vk = EdVk::from_bytes(&ed_vk_bytes).map_err(|_| Error::InvalidKey)?;
        let public_hash: [u8; 64] = Sha512::digest(identity_public).into();
        Ok(Self {
            ml_vk: Box::new(ml_vk),
            ed_vk,
            public_hash,
        })
    }

    pub fn public_hash(&self) -> &[u8; 64] {
        &self.public_hash
    }

    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        verify_with_domain_expanded(
            &self.ml_vk,
            &self.ed_vk,
            b"QTala v1 hybrid signature context",
            message,
            signature,
        )
    }
}

struct PoolEntry {
    eph_pk: [u8; 32],
    ss_x: [u8; 32],
}
impl Drop for PoolEntry {
    fn drop(&mut self) {
        self.eph_pk.zeroize();
        self.ss_x.zeroize();
    }
}

/// Opt-in precomputed X25519 ephemeral pool for [`Level::Lite`] ONLY.
///
/// **WARNING (FORWARD SECRECY):** Precomputing ephemeral secrets means
/// a memory compromise of the pool **loses forward secrecy** for any
/// message encrypted with those pooled entries. Never use as a default.
/// Each entry is strictly **single-use** and zeroized immediately upon
/// consumption (and on drop). When exhausted, encryption fails closed
/// with `Err(Error::InvalidFormat)`.
pub struct LiteEphemeralPool {
    suite: u8,
    use_chacha: bool,
    pk_hash: [u8; 64],
    entries: Vec<PoolEntry>,
}

impl LiteEphemeralPool {
    /// Precompute `count` single-use ephemeral exchanges for a `Level::Lite` key.
    /// Fails closed if `recipient` is not `Level::Lite` or `count` is 0 or > `MAX_EPHEMERAL_POOL_SIZE`.
    pub fn new(recipient: &PublicKeyHandle, count: usize) -> Result<Self> {
        if recipient.level != Level::Lite {
            return Err(Error::UnsupportedSuite);
        }
        if count == 0 || count > MAX_EPHEMERAL_POOL_SIZE {
            return Err(Error::InvalidFormat);
        }
        let target = XPublic::from(recipient.x_pk);
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let eph = EphemeralSecret::random();
            let eph_pk = XPublic::from(&eph);
            let ss_x = eph.diffie_hellman(&target);
            if !ss_x.was_contributory() {
                return Err(Error::InvalidKey);
            }
            entries.push(PoolEntry {
                eph_pk: *eph_pk.as_bytes(),
                ss_x: *ss_x.as_bytes(),
            });
        }
        Ok(Self {
            suite: recipient.suite,
            use_chacha: recipient.use_chacha,
            pk_hash: recipient.pk_hash,
            entries,
        })
    }

    pub fn remaining(&self) -> usize {
        self.entries.len()
    }

    pub fn encrypt(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        self.encrypt_with_context(b"", message)
    }

    pub fn encrypt_with_context(&mut self, context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
        if message.len() > MAX_MESSAGE_LEN {
            return Err(Error::InvalidFormat);
        }
        let mut entry = self.entries.pop().ok_or(Error::InvalidFormat)?;
        let eph_pk = entry.eph_pk;
        let ss_x = entry.ss_x;
        entry.eph_pk.zeroize();
        entry.ss_x.zeroize();
        drop(entry);

        let mut nonce = [0u8; 12];
        os_random(&mut nonce)?;

        let mut out = Vec::with_capacity(128 + message.len() + 16);
        out.extend_from_slice(b"QTALACT1");
        out.push(VERSION);
        out.push(self.suite);
        out.push(0);
        out.extend_from_slice(&self.pk_hash);
        out.extend_from_slice(&eph_pk);
        out.extend_from_slice(&nonce);

        let mut key =
            derive_level_key(self.suite, &self.pk_hash, &[], &eph_pk, context, &[], &ss_x);
        let ct_res = aead_encrypt(self.use_chacha, &key, &nonce, &out, message);
        key.zeroize();
        let ct = ct_res?;
        out.extend_from_slice(&ct);
        Ok(out)
    }
}
