//! Selectable QTala difficulty levels (security vs key size/speed).
//!
//! Default is always [`Level::Max`] (Triple Seal: ML-KEM-1024 + X25519 +
//! Classic McEliece 6688128, suites `0x01`/`0x02`).
//!
//! Additional levels use distinct suite IDs so `encrypt()` and `decrypt()`
//! auto-detect the level from the header with zero ambiguity and full
//! backward compatibility with existing v1 sealed-box ciphertexts:
//!
//! - [`Level::Lite`]     (`0x21`/`0x22`): X25519 only, 32 B pubkey — **NOT quantum-safe**.
//! - [`Level::Compact`]  (`0x23`/`0x24`): ML-KEM-768 + X25519, ~1.2 KB pubkey, NIST Cat 3.
//! - [`Level::Balanced`] (`0x25`/`0x26`): ML-KEM-1024 + X25519, ~1.6 KB pubkey, NIST Cat 5.
//! - [`Level::Max`]      (`0x01`/`0x02`): ML-KEM-1024 + X25519 + Classic McEliece 6688128,
//!   ~1 MB pubkey, NIST Cat 5, 3 unrelated math families.

use crate::{
    os_random, put_blob, tag_secret_blob, verify_secret_tag, Error, Keypair, Reader, Result,
    SUITE_AES_GCM, SUITE_CHACHA,
};
use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{
    DecapsulationKey1024, DecapsulationKey768, EncapsulationKey1024, EncapsulationKey768,
    KeyExport, MlKem1024, MlKem768,
};
use sha2::{Digest, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

pub const SUITE_LITE_AES: u8 = 0x21;
pub const SUITE_LITE_CHACHA: u8 = 0x22;
pub const SUITE_COMPACT_AES: u8 = 0x23;
pub const SUITE_COMPACT_CHACHA: u8 = 0x24;
pub const SUITE_BALANCED_AES: u8 = 0x25;
pub const SUITE_BALANCED_CHACHA: u8 = 0x26;

pub(crate) const MLKEM768_EK_LEN: usize = 1184;
pub(crate) const MLKEM768_CT_LEN: usize = 1088;
pub(crate) const MLKEM1024_EK_LEN: usize = 1568;
pub(crate) const MLKEM1024_CT_LEN: usize = 1568;
const MLKEM_SEED_LEN: usize = 64;

const VERSION: u8 = 1;
const SECRET_VERSION: u8 = 2;

/// Selectable difficulty level. Always defaults to [`Level::Max`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    /// X25519 only (32 B public key). **NOT quantum-safe.** Use only for legacy/tiny-MTU links.
    Lite,
    /// ML-KEM-768 + X25519 (~1.2 KB public key). NIST Category 3 hybrid.
    Compact,
    /// ML-KEM-1024 + X25519 (~1.6 KB public key). NIST Category 5 hybrid.
    Balanced,
    /// ML-KEM-1024 + X25519 + Classic McEliece 6688128 (~1 MB public key).
    /// NIST Category 5, 3 unrelated math families. Default.
    #[default]
    Max,
}

impl Level {
    /// Parse a level name (case-insensitive): `lite`, `compact`, `balanced`, `max`.
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lite" => Ok(Level::Lite),
            "compact" => Ok(Level::Compact),
            "balanced" => Ok(Level::Balanced),
            "max" | "default" | "triple" => Ok(Level::Max),
            _ => Err(Error::UnsupportedSuite),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Level::Lite => "lite",
            Level::Compact => "compact",
            Level::Balanced => "balanced",
            Level::Max => "max",
        }
    }

    pub fn suite_for(self, use_chacha: bool) -> u8 {
        match (self, use_chacha) {
            (Level::Lite, false) => SUITE_LITE_AES,
            (Level::Lite, true) => SUITE_LITE_CHACHA,
            (Level::Compact, false) => SUITE_COMPACT_AES,
            (Level::Compact, true) => SUITE_COMPACT_CHACHA,
            (Level::Balanced, false) => SUITE_BALANCED_AES,
            (Level::Balanced, true) => SUITE_BALANCED_CHACHA,
            (Level::Max, false) => SUITE_AES_GCM,
            (Level::Max, true) => SUITE_CHACHA,
        }
    }

    pub fn from_suite(suite: u8) -> Option<(Self, bool)> {
        match suite {
            SUITE_AES_GCM => Some((Level::Max, false)),
            SUITE_CHACHA => Some((Level::Max, true)),
            SUITE_LITE_AES => Some((Level::Lite, false)),
            SUITE_LITE_CHACHA => Some((Level::Lite, true)),
            SUITE_COMPACT_AES => Some((Level::Compact, false)),
            SUITE_COMPACT_CHACHA => Some((Level::Compact, true)),
            SUITE_BALANCED_AES => Some((Level::Balanced, false)),
            SUITE_BALANCED_CHACHA => Some((Level::Balanced, true)),
            _ => None,
        }
    }

    /// True for Compact, Balanced, and Max. False for Lite (X25519 only).
    pub fn is_quantum_safe(self) -> bool {
        !matches!(self, Level::Lite)
    }

    /// Monotonic security rank for minimum-level downgrade enforcement.
    pub fn rank(self) -> u8 {
        match self {
            Level::Lite => 0,
            Level::Compact => 1,
            Level::Balanced => 2,
            Level::Max => 3,
        }
    }
}

/// Encrypt enforcing a minimum security level (fail-closed if recipient key < `min_level`).
pub fn encrypt_with_min_level(public: &[u8], message: &[u8], min_level: Level) -> Result<Vec<u8>> {
    let level = detect_level(public)?;
    if level.rank() < min_level.rank() {
        return Err(Error::UnsupportedSuite);
    }
    crate::encrypt(public, message)
}

/// Decrypt enforcing a minimum security level (fail-closed if ciphertext < `min_level`).
pub fn decrypt_with_min_level(
    secret: &[u8],
    ciphertext: &[u8],
    min_level: Level,
) -> Result<Vec<u8>> {
    let level = detect_level(ciphertext)?;
    if level.rank() < min_level.rank() {
        return Err(Error::UnsupportedSuite);
    }
    crate::decrypt(secret, ciphertext)
}

/// Generate a keypair for the chosen difficulty level (AES-256-GCM AEAD).
pub fn keypair_with_level(level: Level) -> Result<Keypair> {
    keypair_with_level_and_suite(level, SUITE_AES_GCM)
}

/// Generate a keypair for the chosen difficulty level and AEAD (`SUITE_AES_GCM` or `SUITE_CHACHA`).
pub fn keypair_with_level_and_suite(level: Level, aead_suite: u8) -> Result<Keypair> {
    let use_chacha = match aead_suite {
        SUITE_AES_GCM => false,
        SUITE_CHACHA => true,
        _ => return Err(Error::UnsupportedSuite),
    };
    if level == Level::Max {
        return crate::keypair_with_suite(aead_suite);
    }
    let suite = level.suite_for(use_chacha);
    let mut public = Vec::new();
    public.extend_from_slice(b"QTALAPK1");
    public.push(VERSION);
    public.push(suite);

    let mut secret = Vec::new();
    secret.extend_from_slice(b"QTALASK1");
    secret.push(SECRET_VERSION);
    secret.push(suite);

    let x_sk = StaticSecret::random();
    let x_pk = XPublic::from(&x_sk);

    match level {
        Level::Lite => {
            public.extend_from_slice(x_pk.as_bytes());
            secret.extend_from_slice(x_sk.as_bytes());
        }
        Level::Compact => {
            let (dk, ek) = MlKem768::generate_keypair();
            put_blob(&mut public, ek.to_bytes().as_ref());
            public.extend_from_slice(x_pk.as_bytes());
            put_blob(&mut secret, dk.to_bytes().as_ref());
            secret.extend_from_slice(x_sk.as_bytes());
        }
        Level::Balanced => {
            let (dk, ek) = MlKem1024::generate_keypair();
            put_blob(&mut public, ek.to_bytes().as_ref());
            public.extend_from_slice(x_pk.as_bytes());
            put_blob(&mut secret, dk.to_bytes().as_ref());
            secret.extend_from_slice(x_sk.as_bytes());
        }
        Level::Max => unreachable!(),
    }
    tag_secret_blob(&mut secret);
    Ok(Keypair { public, secret })
}

/// Detect the level of a QTala public key, secret key, or ciphertext header.
pub fn detect_level(blob: &[u8]) -> Result<Level> {
    if blob.len() < 10 {
        return Err(Error::InvalidFormat);
    }
    let (level, _) = Level::from_suite(blob[9]).ok_or(Error::UnsupportedSuite)?;
    Ok(level)
}

pub(crate) fn derive_level_key(
    suite: u8,
    pk_hash: &[u8],
    kem_ct: &[u8],
    eph_pk: &[u8; 32],
    context: &[u8],
    ss_kem: &[u8],
    ss_x: &[u8],
) -> [u8; 32] {
    let mut sh = Sha512::new();
    sh.update(b"QTala v1 leveled sealed-box context");
    sh.update([suite]);
    sh.update(pk_hash);
    sh.update(kem_ct);
    sh.update(eph_pk);
    if !context.is_empty() {
        sh.update(b"QTala ctx");
        sh.update((context.len() as u64).to_le_bytes());
        sh.update(context);
    }
    let salt = sh.finalize();
    let mut ikm = [0u8; 64];
    ikm[..ss_kem.len()].copy_from_slice(ss_kem);
    ikm[ss_kem.len()..ss_kem.len() + 32].copy_from_slice(ss_x);
    let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm[..ss_kem.len() + 32]);
    ikm.zeroize();
    let mut info = [0u8; 21];
    info[..20].copy_from_slice(b"QTala v1 message key");
    info[20] = suite;
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .expect("32-byte HKDF output is valid");
    key
}

pub(crate) fn aead_encrypt(
    use_chacha: bool,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>> {
    if use_chacha {
        ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::InvalidKey)?
            .encrypt(nonce.into(), Payload { msg, aad })
            .map_err(|_| Error::DecryptionFailed)
    } else {
        Aes256Gcm::new_from_slice(key)
            .map_err(|_| Error::InvalidKey)?
            .encrypt(nonce.into(), Payload { msg, aad })
            .map_err(|_| Error::DecryptionFailed)
    }
}

pub(crate) fn aead_decrypt(
    use_chacha: bool,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    if use_chacha {
        ChaCha20Poly1305::new_from_slice(key)
            .map_err(|_| Error::InvalidKey)?
            .decrypt(nonce.into(), Payload { msg: body, aad })
            .map_err(|_| Error::DecryptionFailed)
    } else {
        Aes256Gcm::new_from_slice(key)
            .map_err(|_| Error::InvalidKey)?
            .decrypt(nonce.into(), Payload { msg: body, aad })
            .map_err(|_| Error::DecryptionFailed)
    }
}

pub(crate) fn encrypt_leveled(
    public: &[u8],
    message: &[u8],
    context: &[u8],
    level: Level,
    use_chacha: bool,
    pad_to_bucket: bool,
) -> Result<Vec<u8>> {
    if public.len() > crate::MAX_PUBLIC_KEY_LEN {
        return Err(Error::InvalidFormat);
    }
    let suite = level.suite_for(use_chacha);
    let mut r = Reader {
        buf: public,
        pos: 0,
    };
    if r.take(8)? != b"QTALAPK1" {
        return Err(Error::InvalidFormat);
    }
    if r.take(1)?[0] != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if r.take(1)?[0] != suite {
        return Err(Error::UnsupportedSuite);
    }

    let (kem_ct, ss_kem_vec, x_pk, ss_x): (Vec<u8>, Vec<u8>, [u8; 32], _) = match level {
        Level::Lite => {
            let x: [u8; 32] = r.take(32)?.try_into().unwrap();
            let eph = EphemeralSecret::random();
            let eph_pk = XPublic::from(&eph);
            let ss_x = eph.diffie_hellman(&XPublic::from(x));
            if !ss_x.was_contributory() {
                return Err(Error::InvalidKey);
            }
            (Vec::new(), Vec::new(), *eph_pk.as_bytes(), ss_x)
        }
        Level::Compact => {
            let ek_bytes = r.blob_exact(MLKEM768_EK_LEN)?;
            let x: [u8; 32] = r.take(32)?.try_into().unwrap();
            let ek_arr: &ml_kem::Key<EncapsulationKey768> =
                ek_bytes.try_into().map_err(|_| Error::InvalidKey)?;
            let ek = EncapsulationKey768::new(ek_arr).map_err(|_| Error::InvalidKey)?;
            let kem_fn = || ek.encapsulate();
            let x_fn = || -> Result<_> {
                let eph = EphemeralSecret::random();
                let eph_pk = XPublic::from(&eph);
                let ss_x = eph.diffie_hellman(&XPublic::from(x));
                if !ss_x.was_contributory() {
                    return Err(Error::InvalidKey);
                }
                Ok((*eph_pk.as_bytes(), ss_x))
            };
            let ((ct, ss), x_res) = (kem_fn(), x_fn());
            let (eph_pk_bytes, ss_x) = x_res?;
            (
                ct.as_slice().to_vec(),
                ss.as_slice().to_vec(),
                eph_pk_bytes,
                ss_x,
            )
        }
        Level::Balanced => {
            let ek_bytes = r.blob_exact(MLKEM1024_EK_LEN)?;
            let x: [u8; 32] = r.take(32)?.try_into().unwrap();
            let ek_arr: &ml_kem::Key<EncapsulationKey1024> =
                ek_bytes.try_into().map_err(|_| Error::InvalidKey)?;
            let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;
            let kem_fn = || ek.encapsulate();
            let x_fn = || -> Result<_> {
                let eph = EphemeralSecret::random();
                let eph_pk = XPublic::from(&eph);
                let ss_x = eph.diffie_hellman(&XPublic::from(x));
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
        Level::Max => unreachable!(),
    };
    if r.pos != public.len() {
        return Err(Error::InvalidFormat);
    }

    let pk_hash = Sha512::digest(public);
    let mut nonce = [0u8; 12];
    os_random(&mut nonce)?;

    let mut out = Vec::with_capacity(128 + kem_ct.len() + message.len() + 16);
    out.extend_from_slice(b"QTALACT1");
    out.push(VERSION);
    out.push(suite);
    out.push(if pad_to_bucket { crate::FLAG_PADDED } else { 0 }); // flags
    out.extend_from_slice(&pk_hash);
    if !kem_ct.is_empty() {
        put_blob(&mut out, &kem_ct);
    }
    out.extend_from_slice(&x_pk);
    out.extend_from_slice(&nonce);

    let mut key = derive_level_key(
        suite,
        &pk_hash,
        &kem_ct,
        &x_pk,
        context,
        &ss_kem_vec,
        ss_x.as_bytes(),
    );
    let ct_res = aead_encrypt(use_chacha, &key, &nonce, &out, message);
    key.zeroize();
    let ct = ct_res?;
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn decrypt_leveled(
    secret: &[u8],
    ciphertext: &[u8],
    context: &[u8],
    level: Level,
    use_chacha: bool,
) -> Result<Vec<u8>> {
    if secret.len() > crate::MAX_SECRET_KEY_LEN || ciphertext.len() > crate::MAX_CIPHERTEXT_LEN {
        return Err(Error::InvalidFormat);
    }
    let suite = level.suite_for(use_chacha);
    if secret.len() < 10 || &secret[..8] != b"QTALASK1" || secret[8] != SECRET_VERSION {
        return Err(Error::InvalidKey);
    }
    verify_secret_tag(secret)?;
    let sk_body = &secret[..secret.len() - crate::SECRET_TAG_LEN];
    if sk_body[9] != suite {
        return Err(Error::UnsupportedSuite);
    }
    let mut sr = Reader {
        buf: sk_body,
        pos: 10,
    };
    let (mlkem_seed, x_sk_bytes): (&[u8], [u8; 32]) = match level {
        Level::Lite => (&[], sr.take(32)?.try_into().unwrap()),
        Level::Compact | Level::Balanced => {
            let s = sr.blob_exact(MLKEM_SEED_LEN)?;
            let x: [u8; 32] = sr.take(32)?.try_into().unwrap();
            (s, x)
        }
        Level::Max => unreachable!(),
    };
    if sr.pos != sk_body.len() {
        return Err(Error::InvalidKey);
    }

    let mut cr = Reader {
        buf: ciphertext,
        pos: 0,
    };
    if cr.take(8)? != b"QTALACT1" {
        return Err(Error::InvalidFormat);
    }
    if cr.take(1)?[0] != VERSION {
        return Err(Error::UnsupportedVersion);
    }
    if cr.take(1)?[0] != suite {
        return Err(Error::UnsupportedSuite);
    }
    let flags = cr.take(1)?[0];
    if flags & !crate::FLAG_PADDED != 0 {
        return Err(Error::InvalidFormat);
    }
    let pk_hash = cr.take(64)?;
    let (kem_ct, ss_kem_vec, eph_pk, nonce, header_len, ss_x): (
        &[u8],
        Vec<u8>,
        [u8; 32],
        [u8; 12],
        usize,
        _,
    ) = match level {
        Level::Lite => {
            let eph_pk: [u8; 32] = cr.take(32)?.try_into().unwrap();
            let nonce: [u8; 12] = cr.take(12)?.try_into().unwrap();
            let header_len = cr.pos;
            let x_sk = StaticSecret::from(x_sk_bytes);
            let ss_x = x_sk.diffie_hellman(&XPublic::from(eph_pk));
            if !ss_x.was_contributory() {
                return Err(Error::DecryptionFailed);
            }
            (&[], Vec::new(), eph_pk, nonce, header_len, ss_x)
        }
        Level::Compact => {
            let ct = cr.blob_exact(MLKEM768_CT_LEN)?;
            let eph_pk: [u8; 32] = cr.take(32)?.try_into().unwrap();
            let nonce: [u8; 12] = cr.take(12)?.try_into().unwrap();
            let header_len = cr.pos;
            let seed_arr: &ml_kem::Seed = mlkem_seed.try_into().map_err(|_| Error::InvalidKey)?;
            let dk = DecapsulationKey768::from_seed(*seed_arr);
            let ct_arr: &ml_kem::Ciphertext<MlKem768> =
                ct.try_into().map_err(|_| Error::InvalidKey)?;
            let ss = dk.decapsulate(ct_arr);
            let x_sk = StaticSecret::from(x_sk_bytes);
            let ss_x = x_sk.diffie_hellman(&XPublic::from(eph_pk));
            if !ss_x.was_contributory() {
                return Err(Error::DecryptionFailed);
            }
            (ct, ss.as_slice().to_vec(), eph_pk, nonce, header_len, ss_x)
        }
        Level::Balanced => {
            let ct = cr.blob_exact(MLKEM1024_CT_LEN)?;
            let eph_pk: [u8; 32] = cr.take(32)?.try_into().unwrap();
            let nonce: [u8; 12] = cr.take(12)?.try_into().unwrap();
            let header_len = cr.pos;
            let seed_arr: &ml_kem::Seed = mlkem_seed.try_into().map_err(|_| Error::InvalidKey)?;
            let ct_arr: &ml_kem::Ciphertext<MlKem1024> =
                ct.try_into().map_err(|_| Error::InvalidKey)?;
            let kem_fn = || {
                let dk = DecapsulationKey1024::from_seed(*seed_arr);
                dk.decapsulate(ct_arr)
            };
            let x_fn = || -> Result<_> {
                let x_sk = StaticSecret::from(x_sk_bytes);
                let ss_x = x_sk.diffie_hellman(&XPublic::from(eph_pk));
                if !ss_x.was_contributory() {
                    return Err(Error::DecryptionFailed);
                }
                Ok(ss_x)
            };
            #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
            let (ss, x_res) = rayon::join(kem_fn, x_fn);
            #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
            let (ss, x_res) = (kem_fn(), x_fn());
            let ss_x = x_res?;
            (ct, ss.as_slice().to_vec(), eph_pk, nonce, header_len, ss_x)
        }
        Level::Max => unreachable!(),
    };
    let body = &ciphertext[header_len..];
    if body.len() < 16 {
        return Err(Error::InvalidFormat);
    }
    let aad = &ciphertext[..header_len];

    let mut key = derive_level_key(
        suite,
        pk_hash,
        kem_ct,
        &eph_pk,
        context,
        &ss_kem_vec,
        ss_x.as_bytes(),
    );
    let pt_res = aead_decrypt(use_chacha, &key, &nonce, aad, body);
    key.zeroize();
    let mut pt = pt_res?;
    if flags & crate::FLAG_PADDED != 0 {
        let out = crate::unpad(&pt).map(|m| m.to_vec());
        pt.zeroize();
        return out;
    }
    Ok(pt)
}
