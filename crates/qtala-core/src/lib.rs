//! QTala core: triple-hybrid post-quantum encryption composition.
//!
//! Layers (QTala Triple Seal):
//! - ML-KEM-1024 (NIST FIPS 203, Category 5) via RustCrypto `ml-kem`
//! - X25519 via `x25519-dalek`
//! - Classic McEliece 6688128 via `classic-mceliece-rust`
//!
//! Combiner: HKDF-SHA512 with transcript binding.
//! Message layer: AES-256-GCM or ChaCha20-Poly1305. Sealed box
//! (suites 0x01/0x02) here; authenticated sender (0x03/0x04),
//! identity signatures, and sessions in `advanced`.
//!
//! No home-grown primitives. Honest claim: never "unbreakable";
//! breaking QTala must require breaking three unrelated maths
//! problems at once. Not yet independently audited.

use aes_gcm::aead::{Aead as AesAead, Payload as AesPayload};
use aes_gcm::{Aes256Gcm, KeyInit as AesKeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::KeyExport;
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024, MlKem1024};
use sha2::{Digest, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

/// Sealed-box (anonymous sender) + AES-256-GCM. Default mode.
pub const SUITE_SEALED_AES_GCM: u8 = 0x01;
/// Sealed-box (anonymous sender) + ChaCha20-Poly1305.
pub const SUITE_SEALED_CHACHA: u8 = 0x02;
/// Authenticated-sender mode + AES-256-GCM (outer wrapper; see `advanced`).
pub const SUITE_AUTH_AES_GCM: u8 = 0x03;
/// Authenticated-sender mode + ChaCha20-Poly1305 (outer wrapper).
pub const SUITE_AUTH_CHACHA: u8 = 0x04;
pub const SUITE_AES_GCM: u8 = SUITE_SEALED_AES_GCM;
pub const SUITE_CHACHA: u8 = SUITE_SEALED_CHACHA;
pub(crate) const VERSION: u8 = 1;
pub const FLAG_PADDED: u8 = 0x01;
// Exact component sizes (header-first strict parsing, size caps)
pub const MLKEM_EK_LEN: usize = 1568;
pub const MLKEM_CT_LEN: usize = 1568;
pub const MLKEM_SEED_LEN: usize = 64;
pub const MAX_PUBLIC_KEY_LEN: usize = 1_100_000;
pub const MAX_SECRET_KEY_LEN: usize = 20_000;
pub const MAX_CIPHERTEXT_LEN: usize = 64 * 1024 * 1024 + 4096;
pub const MAX_MESSAGE_LEN: usize = 64 * 1024 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    InvalidFormat,
    UnsupportedVersion,
    UnsupportedSuite,
    InvalidKey,
    DecryptionFailed,
    RandomFailed,
}
impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:?}", self)
    }
}
impl std::error::Error for Error {}
pub type Result<T> = core::result::Result<T, Error>;

pub(crate) fn os_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::RandomFailed)
}

// ---------- secret-blob integrity tag ----------
// New secret blobs are format version 2: the v1 body followed by a
// 32-byte HMAC-SHA512 tag (truncated) keyed by the secret material
// itself. This detects corruption/tampering of a stored blob before
// any decapsulation is attempted. Honest limit: anyone holding the
// whole blob can recompute the tag, so this is integrity against
// accidental or blind modification, NOT password protection. For
// authenticated protection at rest use `wrap_secret` with a
// high-entropy passphrase (or an external KMS/HSM).
pub const SECRET_TAG_LEN: usize = 32;
pub(crate) const SECRET_VERSION: u8 = 2;

pub(crate) fn hmac_sha512_trunc(
    key_prefix: &[u8],
    key_rest: &[u8],
    msg: &[u8],
) -> [u8; SECRET_TAG_LEN] {
    let mut k = [0u8; 128];
    let total_key = key_prefix.len() + key_rest.len();
    if total_key > 128 {
        let mut kh = Sha512::new();
        kh.update(key_prefix);
        kh.update(key_rest);
        k[..64].copy_from_slice(&kh.finalize());
    } else {
        k[..key_prefix.len()].copy_from_slice(key_prefix);
        k[key_prefix.len()..total_key].copy_from_slice(key_rest);
    }
    let mut ipad = [0x36u8; 128];
    let mut opad = [0x5cu8; 128];
    for i in 0..128 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    k.zeroize();
    let mut h = Sha512::new();
    h.update(ipad);
    h.update(msg);
    let inner = h.finalize();
    ipad.zeroize();
    let mut h = Sha512::new();
    h.update(opad);
    h.update(inner);
    let out = h.finalize();
    opad.zeroize();
    let mut tag = [0u8; SECRET_TAG_LEN];
    tag.copy_from_slice(&out[..SECRET_TAG_LEN]);
    tag
}

/// Append the integrity tag to a secret blob body whose version byte
/// is already SECRET_VERSION. Key material = everything after the
/// 10-byte header (magic || version || suite/flags).
pub(crate) fn tag_secret_blob(body: &mut Vec<u8>) {
    let tag = hmac_sha512_trunc(b"QTala v2 secret blob integrity", &body[10..], body);
    body.extend_from_slice(&tag);
}

/// Verify a version-2 secret blob tag in constant time.
pub(crate) fn verify_secret_tag(buf: &[u8]) -> Result<()> {
    if buf.len() <= 10 + SECRET_TAG_LEN {
        return Err(Error::InvalidKey);
    }
    let (body, tag) = buf.split_at(buf.len() - SECRET_TAG_LEN);
    let expected = hmac_sha512_trunc(b"QTala v2 secret blob integrity", &body[10..], body);
    let mut acc = 0u8;
    for i in 0..SECRET_TAG_LEN {
        acc |= expected[i] ^ tag[i];
    }
    if acc != 0 {
        return Err(Error::InvalidKey);
    }
    Ok(())
}

/// Upgrade a legacy v1 secret blob (no integrity tag) to the
/// tagged v2 format. Already-v2 blobs are verified and returned
/// unchanged. Use this to migrate stored keys; new keypairs are
/// always emitted as v2.
pub fn upgrade_secret_blob(secret: &[u8]) -> Result<Vec<u8>> {
    if secret.len() < 10 || &secret[..8] != b"QTALASK1" {
        return Err(Error::InvalidKey);
    }
    match secret[8] {
        SECRET_VERSION => {
            parse_secret(secret)?;
            Ok(secret.to_vec())
        }
        VERSION => {
            parse_secret(secret)?; // validate structure first
            let mut out = secret.to_vec();
            out[8] = SECRET_VERSION;
            tag_secret_blob(&mut out);
            Ok(out)
        }
        _ => Err(Error::UnsupportedVersion),
    }
}

/// Constant-time byte-slice equality comparison (length checked first).
#[inline]
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for i in 0..a.len() {
        acc |= a[i] ^ b[i];
    }
    acc == 0
}

/// Default Argon2id parameters for passphrase-wrapped secret blobs (`QTALAWP2`).
pub const ARGON2_DEFAULT_M_COST_KIB: u32 = 65_536; // 64 MiB
pub const ARGON2_DEFAULT_T_COST: u32 = 3;
pub const ARGON2_DEFAULT_P_COST: u32 = 4;
const ARGON2_MIN_M_COST_KIB: u32 = 8_192;
const ARGON2_MAX_M_COST_KIB: u32 = 262_144;
const ARGON2_MAX_T_COST: u32 = 16;
const ARGON2_MAX_P_COST: u32 = 16;

fn derive_argon2id_key(
    passphrase: &[u8],
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32]> {
    if !(ARGON2_MIN_M_COST_KIB..=ARGON2_MAX_M_COST_KIB).contains(&m_cost_kib)
        || !(1..=ARGON2_MAX_T_COST).contains(&t_cost)
        || !(1..=ARGON2_MAX_P_COST).contains(&p_cost)
    {
        return Err(Error::InvalidFormat);
    }
    let params = argon2::Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|_| Error::InvalidFormat)?;
    let argon2 = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|_| Error::InvalidFormat)?;
    Ok(key)
}

/// Authenticated wrapping of a secret blob under a passphrase using
/// **Argon2id** (`QTALAWP2`, 64 MiB / t=3 / p=4) + AES-256-GCM.
/// Legacy `QTALAWP1` (HKDF-SHA512) blobs remain readable via `unwrap_secret()`.
pub fn wrap_secret(secret: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    wrap_secret_with_params(
        secret,
        passphrase,
        ARGON2_DEFAULT_M_COST_KIB,
        ARGON2_DEFAULT_T_COST,
        ARGON2_DEFAULT_P_COST,
    )
}

/// Same as `wrap_secret`, with explicit validated Argon2id cost parameters.
pub fn wrap_secret_with_params(
    secret: &[u8],
    passphrase: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vec<u8>> {
    if secret.len() > MAX_SECRET_KEY_LEN || passphrase.is_empty() {
        return Err(Error::InvalidFormat);
    }
    parse_secret(secret)?;
    let mut salt = [0u8; 32];
    os_random(&mut salt)?;
    let mut nonce = [0u8; 12];
    os_random(&mut nonce)?;
    let mut header = Vec::with_capacity(8 + 1 + 12 + 32 + 12);
    header.extend_from_slice(b"QTALAWP2");
    header.push(2);
    header.extend_from_slice(&m_cost_kib.to_le_bytes());
    header.extend_from_slice(&t_cost.to_le_bytes());
    header.extend_from_slice(&p_cost.to_le_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    let mut key = derive_argon2id_key(passphrase, &salt, m_cost_kib, t_cost, p_cost)?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
    let ct = cipher.encrypt(
        (&nonce).into(),
        AesPayload {
            msg: secret,
            aad: &header,
        },
    );
    key.zeroize();
    let ct = ct.map_err(|_| Error::DecryptionFailed)?;
    let mut out = header;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Inverse of `wrap_secret`. Supports both `QTALAWP2` (Argon2id) and
/// legacy `QTALAWP1` (HKDF-SHA512). Rejects wrong passphrase / tampering.
pub fn unwrap_secret(wrapped: &[u8], passphrase: &[u8]) -> Result<Vec<u8>> {
    if wrapped.len() > MAX_SECRET_KEY_LEN + 128 || passphrase.is_empty() {
        return Err(Error::InvalidFormat);
    }
    if wrapped.len() < 9 {
        return Err(Error::InvalidFormat);
    }
    let mut r = Reader {
        buf: wrapped,
        pos: 0,
    };
    let magic = r.take(8)?;
    let ver = r.take(1)?[0];
    let (mut key, nonce, header_len) = match (magic, ver) {
        (b"QTALAWP2", 2) => {
            let m_cost = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
            let t_cost = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
            let p_cost = u32::from_le_bytes(r.take(4)?.try_into().unwrap());
            let salt: [u8; 32] = r.take(32)?.try_into().unwrap();
            let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
            let key = derive_argon2id_key(passphrase, &salt, m_cost, t_cost, p_cost)?;
            (key, nonce, r.pos)
        }
        (b"QTALAWP1", VERSION) => {
            let salt: [u8; 32] = r.take(32)?.try_into().unwrap();
            let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
            let hk = Hkdf::<Sha512>::new(Some(&salt), passphrase);
            let mut key = [0u8; 32];
            hk.expand(b"QTala v1 secret wrap key", &mut key)
                .expect("32-byte HKDF output is valid");
            (key, nonce, r.pos)
        }
        _ => return Err(Error::InvalidFormat),
    };
    let (aad, body) = wrapped.split_at(header_len);
    if body.len() < 16 {
        key.zeroize();
        return Err(Error::InvalidFormat);
    }
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
    let pt = cipher.decrypt((&nonce).into(), AesPayload { msg: body, aad });
    key.zeroize();
    let pt = pt.map_err(|_| Error::DecryptionFailed)?;
    parse_secret(&pt)?;
    Ok(pt)
}

// ---------- format helpers ----------
pub(crate) fn put_blob(out: &mut Vec<u8>, blob: &[u8]) {
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    out.extend_from_slice(blob);
}
pub(crate) struct Reader<'a> {
    pub(crate) buf: &'a [u8],
    pub(crate) pos: usize,
}
impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::InvalidFormat)?;
        if end > self.buf.len() {
            return Err(Error::InvalidFormat);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    pub(crate) fn blob_exact(&mut self, expected: usize) -> Result<&'a [u8]> {
        // Header-first: validate declared length BEFORE any allocation
        // or copying of large (McEliece) buffers.
        let len = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        if len != expected {
            return Err(Error::InvalidFormat);
        }
        self.take(len)
    }
    pub(crate) fn header(&mut self, magic: &[u8; 8]) -> Result<u8> {
        if self.take(8)? != magic {
            return Err(Error::InvalidFormat);
        }
        let v = self.take(1)?[0];
        if v != VERSION {
            return Err(Error::UnsupportedVersion);
        }
        let suite = self.take(1)?[0];
        if suite != SUITE_AES_GCM && suite != SUITE_CHACHA {
            return Err(Error::UnsupportedSuite);
        }
        Ok(suite)
    }
}

// ---------- keypair ----------
pub struct Keypair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}
impl Drop for Keypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}
/// Overwrite a buffer with zeros (for caller-held secret copies).
pub fn clear_buffer(buf: &mut [u8]) {
    buf.zeroize();
}

pub fn keypair() -> Result<Keypair> {
    keypair_with_suite(SUITE_AES_GCM)
}

pub fn keypair_with_suite(suite: u8) -> Result<Keypair> {
    if suite != SUITE_AES_GCM && suite != SUITE_CHACHA {
        return Err(Error::UnsupportedSuite);
    }
    // Parallelize independent KEM keygen layers when `parallel` feature is enabled (non-WASM).
    let gen_fast = || {
        // Layer 1: ML-KEM-1024 (seed-based decapsulation key storage)
        let (dk, ek) = MlKem1024::generate_keypair();
        // Layer 2: X25519
        let x_sk = StaticSecret::random();
        let x_pk = XPublic::from(&x_sk);
        (dk.to_bytes(), ek.to_bytes(), x_sk, x_pk)
    };
    let gen_mc = || {
        // Layer 3: Classic McEliece 6688128
        let mut rng = rand08::rngs::OsRng;
        classic_mceliece_rust::keypair_boxed(&mut rng)
    };
    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    let ((dk_seed, ek_bytes, x_sk, x_pk), (mc_pk, mc_sk)) = rayon::join(gen_fast, gen_mc);
    #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
    let ((dk_seed, ek_bytes, x_sk, x_pk), (mc_pk, mc_sk)) = (gen_fast(), gen_mc());

    let mut public = Vec::with_capacity(1_050_000);
    public.extend_from_slice(b"QTALAPK1");
    public.push(VERSION);
    public.push(suite);
    put_blob(&mut public, ek_bytes.as_ref());
    public.extend_from_slice(x_pk.as_bytes());
    put_blob(&mut public, mc_pk.as_ref());

    let mut secret = Vec::with_capacity(14_100);
    secret.extend_from_slice(b"QTALASK1");
    secret.push(SECRET_VERSION);
    secret.push(suite);
    put_blob(&mut secret, dk_seed.as_ref());
    secret.extend_from_slice(x_sk.as_bytes());
    put_blob(&mut secret, mc_sk.as_ref());
    tag_secret_blob(&mut secret);
    Ok(Keypair { public, secret })
}

pub(crate) struct ParsedPublic<'a> {
    pub(crate) suite: u8,
    pub(crate) mlkem_ek: &'a [u8],
    pub(crate) x_pk: [u8; 32],
    pub(crate) mc_pk: &'a [u8],
}
pub(crate) fn parse_public(buf: &[u8]) -> Result<ParsedPublic<'_>> {
    if buf.len() > MAX_PUBLIC_KEY_LEN {
        return Err(Error::InvalidFormat);
    }
    let mut r = Reader { buf, pos: 0 };
    let suite = r.header(b"QTALAPK1")?;
    let mlkem_ek = r.blob_exact(MLKEM_EK_LEN)?;
    let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
    let mc_pk = r.blob_exact(classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES)?;
    if r.pos != buf.len() {
        return Err(Error::InvalidFormat);
    }
    Ok(ParsedPublic {
        suite,
        mlkem_ek,
        x_pk,
        mc_pk,
    })
}
pub(crate) struct ParsedSecret<'a> {
    pub(crate) suite: u8,
    pub(crate) mlkem_seed: &'a [u8],
    pub(crate) x_sk: [u8; 32],
    pub(crate) mc_sk: &'a [u8],
}
pub(crate) fn parse_secret(buf: &[u8]) -> Result<ParsedSecret<'_>> {
    if buf.len() > MAX_SECRET_KEY_LEN {
        return Err(Error::InvalidFormat);
    }
    if buf.len() < 10 || &buf[..8] != b"QTALASK1" {
        return Err(Error::InvalidFormat);
    }
    // v2 (current): integrity tag verified before parsing components.
    // v1 (legacy, pre-tag): accepted for compatibility with blobs
    // issued before the tag existed; migrate with upgrade_secret_blob.
    let body = match buf[8] {
        SECRET_VERSION => {
            verify_secret_tag(buf)?;
            &buf[..buf.len() - SECRET_TAG_LEN]
        }
        VERSION => buf,
        _ => return Err(Error::UnsupportedVersion),
    };
    let suite = body[9];
    if suite != SUITE_AES_GCM && suite != SUITE_CHACHA {
        return Err(Error::UnsupportedSuite);
    }
    let mut r = Reader { buf: body, pos: 10 };
    let mlkem_seed = r.blob_exact(MLKEM_SEED_LEN)?;
    let x_sk: [u8; 32] = r.take(32)?.try_into().unwrap();
    let mc_sk = r.blob_exact(classic_mceliece_rust::CRYPTO_SECRETKEYBYTES)?;
    if r.pos != body.len() {
        return Err(Error::InvalidFormat);
    }
    Ok(ParsedSecret {
        suite,
        mlkem_seed,
        x_sk,
        mc_sk,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn derive_key(
    suite: u8,
    pk_hash: &[u8],
    mlkem_ct: &[u8],
    eph_pk: &[u8; 32],
    mc_ct: &[u8],
    context: &[u8],
    ss1: &[u8],
    ss2: &[u8],
    ss3: &[u8],
) -> [u8; 32] {
    // Fixed-length concatenation only: each shared secret is exactly
    // 32 bytes, so concatenation is unambiguous. Fail-closed: callers
    // must return Err if any layer fails; never derive from a subset.
    assert_eq!(ss1.len(), 32);
    assert_eq!(ss2.len(), 32);
    assert_eq!(ss3.len(), 32);
    let mut salt_hasher = Sha512::new();
    salt_hasher.update(b"QTala v1 Triple Seal sealed-box context");
    salt_hasher.update(pk_hash);
    salt_hasher.update(mlkem_ct);
    salt_hasher.update(eph_pk);
    salt_hasher.update(mc_ct);
    if !context.is_empty() {
        salt_hasher.update(b"QTala ctx");
        salt_hasher.update((context.len() as u64).to_le_bytes());
        salt_hasher.update(context);
    }
    let salt = salt_hasher.finalize();
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(ss1);
    ikm[32..64].copy_from_slice(ss2);
    ikm[64..96].copy_from_slice(ss3);
    let hk = Hkdf::<Sha512>::new(Some(&salt), &ikm);
    ikm.zeroize();
    let mut info = [0u8; 21];
    info[..20].copy_from_slice(b"QTala v1 message key");
    info[20] = suite;
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .expect("32-byte HKDF output is valid");
    key
}

// ---------- encrypt ----------
#[derive(Clone, Copy, Default)]
pub struct EncryptOptions {
    pub pad_to_bucket: bool,
}

pub(crate) fn bucket_len(n: usize) -> usize {
    // plaintext framing: u32 len || msg || zero pad, total in bucket
    let need = n + 4;
    for b in [
        256usize, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216, 67108864,
    ] {
        if need <= b {
            return b;
        }
    }
    need
}

/// Default encrypt: anonymous sealed-box only. The recipient learns
/// nothing about who sent it; sender authentication is the separate
/// `encrypt_authenticated` API (suites 0x03/0x04), not this function.
pub fn encrypt(public: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    encrypt_with_options(public, message, EncryptOptions::default())
}
pub fn encrypt_with_options(
    public: &[u8],
    message: &[u8],
    opts: EncryptOptions,
) -> Result<Vec<u8>> {
    encrypt_ctx(public, message, opts, b"")
}
/// Encrypt bound to a caller context (e.g. b"backup-v1"); the same
/// context is required to decrypt. Prevents cross-context transplant.
pub fn encrypt_with_context(public: &[u8], context: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    encrypt_ctx(public, message, EncryptOptions::default(), context)
}
fn encrypt_ctx(
    public: &[u8],
    message: &[u8],
    opts: EncryptOptions,
    context: &[u8],
) -> Result<Vec<u8>> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(Error::InvalidFormat);
    }
    // Auto-detect difficulty level from public key header.
    // Max (0x01/0x02) uses the existing Triple Seal wire format unchanged.
    if public.len() >= 10 && &public[..8] == b"QTALAPK1" {
        if let Some((level, use_chacha)) = levels::Level::from_suite(public[9]) {
            if level != levels::Level::Max {
                if opts.pad_to_bucket {
                    let total = bucket_len(message.len());
                    let mut f = Vec::with_capacity(total);
                    f.extend_from_slice(&(message.len() as u32).to_le_bytes());
                    f.extend_from_slice(message);
                    f.resize(total, 0);
                    return levels::encrypt_leveled(public, &f, context, level, use_chacha, true);
                }
                return levels::encrypt_leveled(public, message, context, level, use_chacha, false);
            }
        }
    }
    let pk = parse_public(public)?;
    // Validate Layer 1 & Layer 3 lengths before spawning parallel work.
    if pk.mc_pk.len() != classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES {
        return Err(Error::InvalidKey);
    }
    let ek_arr: &ml_kem::Key<EncapsulationKey1024> =
        pk.mlkem_ek.try_into().map_err(|_| Error::InvalidKey)?;
    let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;

    let fast_layers = || -> Result<(_, _, _, _, _)> {
        // Layer 1: ML-KEM-1024
        let (mlkem_ct, ss1) = ek.encapsulate();
        // Layer 2: ephemeral X25519
        let eph = EphemeralSecret::random();
        let eph_pk = XPublic::from(&eph);
        let ss2 = eph.diffie_hellman(&XPublic::from(pk.x_pk));
        if !ss2.was_contributory() {
            return Err(Error::InvalidKey);
        }
        // Hash 1 MB public key concurrently with McEliece encapsulation
        let pk_hash = Sha512::digest(public);
        Ok((mlkem_ct, ss1, eph_pk, ss2, pk_hash))
    };
    let mc_layer = || -> Result<_> {
        // Layer 3: Classic McEliece 6688128
        let mut mc_pk_buf =
            vec![0u8; classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES].into_boxed_slice();
        mc_pk_buf.copy_from_slice(pk.mc_pk);
        let mc_pk_arr: Box<[u8; classic_mceliece_rust::CRYPTO_PUBLICKEYBYTES]> =
            mc_pk_buf.try_into().map_err(|_| Error::InvalidKey)?;
        let mc_pk = classic_mceliece_rust::PublicKey::from(mc_pk_arr);
        let mut rng = rand08::rngs::OsRng;
        Ok(classic_mceliece_rust::encapsulate_boxed(&mc_pk, &mut rng))
    };
    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    let (fast_res, mc_res) = rayon::join(fast_layers, mc_layer);
    #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
    let (fast_res, mc_res) = (fast_layers(), mc_layer());
    let (mlkem_ct, ss1, eph_pk, ss2, pk_hash) = fast_res?;
    let (mc_ct, ss3) = mc_res?;

    // Header (also AEAD associated data, nonce inclusive)
    let header_cap = 8 + 1 + 1 + 1 + 64 + 4 + MLKEM_CT_LEN + 32 + 4 + mc_ct.as_array().len() + 12;
    let body_cap = if opts.pad_to_bucket {
        bucket_len(message.len()) + 16
    } else {
        message.len() + 16
    };
    let mut out = Vec::with_capacity(header_cap + body_cap);
    out.extend_from_slice(b"QTALACT1");
    out.push(VERSION);
    out.push(pk.suite);
    out.push(if opts.pad_to_bucket { FLAG_PADDED } else { 0 });
    out.extend_from_slice(&pk_hash);
    put_blob(&mut out, mlkem_ct.as_ref());
    out.extend_from_slice(eph_pk.as_bytes());
    put_blob(&mut out, mc_ct.as_array());
    let mut nonce = [0u8; 12];
    os_random(&mut nonce)?;
    out.extend_from_slice(&nonce);

    let mut key = derive_key(
        pk.suite,
        &pk_hash,
        mlkem_ct.as_ref(),
        eph_pk.as_bytes(),
        mc_ct.as_array(),
        context,
        ss1.as_ref(),
        ss2.as_bytes(),
        ss3.as_array(),
    );
    let framed;
    let message: &[u8] = if opts.pad_to_bucket {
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
    let ct_res = match pk.suite {
        SUITE_AES_GCM => {
            let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
            cipher
                .encrypt(
                    (&nonce).into(),
                    AesPayload {
                        msg: message,
                        aad: &out,
                    },
                )
                .map_err(|_| Error::DecryptionFailed)
        }
        _ => {
            let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
            cipher
                .encrypt(
                    (&nonce).into(),
                    AesPayload {
                        msg: message,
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

// ---------- decrypt ----------
pub fn decrypt(secret: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    decrypt_ctx(secret, ciphertext, b"")
}
pub fn decrypt_with_context(secret: &[u8], context: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    decrypt_ctx(secret, ciphertext, context)
}
fn decrypt_ctx(secret: &[u8], ciphertext: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    if ciphertext.len() > MAX_CIPHERTEXT_LEN {
        return Err(Error::InvalidFormat);
    }
    // Auto-detect difficulty level from ciphertext header.
    // Max (0x01/0x02) and legacy v1 blobs use the existing Triple Seal parser unchanged.
    if ciphertext.len() >= 10 && &ciphertext[..8] == b"QTALACT1" {
        if let Some((level, use_chacha)) = levels::Level::from_suite(ciphertext[9]) {
            if level != levels::Level::Max {
                return levels::decrypt_leveled(secret, ciphertext, context, level, use_chacha);
            }
        }
    }
    let sk = parse_secret(secret)?;
    let mut r = Reader {
        buf: ciphertext,
        pos: 0,
    };
    let suite = r.header(b"QTALACT1")?;
    if suite != sk.suite {
        return Err(Error::UnsupportedSuite);
    }
    let flags = r.take(1)?[0];
    if flags & !FLAG_PADDED != 0 {
        return Err(Error::InvalidFormat);
    }
    let pk_hash = r.take(64)?;
    let mlkem_ct = r.blob_exact(MLKEM_CT_LEN)?;
    let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
    let mc_ct = r.blob_exact(classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES)?;
    let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
    let header_len = r.pos;
    let body = &ciphertext[header_len..];
    // Cheap rejects before expensive decapsulation (audit M2):
    if body.len() < 16 {
        return Err(Error::InvalidFormat);
    }
    if flags & FLAG_PADDED != 0 {
        let pt_len = body.len() - 16;
        if ![
            256usize, 1024, 4096, 16384, 65536, 262144, 1048576, 4194304, 16777216, 67108864,
        ]
        .contains(&pt_len)
        {
            return Err(Error::InvalidFormat);
        }
    }
    let aad = &ciphertext[..header_len];

    if mc_ct.len() != classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES
        || sk.mc_sk.len() != classic_mceliece_rust::CRYPTO_SECRETKEYBYTES
    {
        return Err(Error::InvalidKey);
    }
    let seed_arr: &ml_kem::Seed = sk.mlkem_seed.try_into().map_err(|_| Error::InvalidKey)?;
    let ct_arr: &ml_kem::Ciphertext<MlKem1024> =
        mlkem_ct.try_into().map_err(|_| Error::InvalidKey)?;

    let fast_decaps = || -> Result<(_, _)> {
        let dk = DecapsulationKey1024::from_seed(*seed_arr);
        let ss1 = dk.decapsulate(ct_arr);
        let x_sk = StaticSecret::from(sk.x_sk);
        let ss2 = x_sk.diffie_hellman(&XPublic::from(eph_pk));
        if !ss2.was_contributory() {
            return Err(Error::DecryptionFailed);
        }
        Ok((ss1, ss2))
    };
    let mc_decaps = || -> Result<_> {
        let mc_ct_obj = classic_mceliece_rust::Ciphertext::from(
            <[u8; classic_mceliece_rust::CRYPTO_CIPHERTEXTBYTES]>::try_from(mc_ct)
                .map_err(|_| Error::InvalidKey)?,
        );
        let mut mc_sk_buf =
            vec![0u8; classic_mceliece_rust::CRYPTO_SECRETKEYBYTES].into_boxed_slice();
        mc_sk_buf.copy_from_slice(sk.mc_sk);
        let mc_sk_arr: Box<[u8; classic_mceliece_rust::CRYPTO_SECRETKEYBYTES]> =
            mc_sk_buf.try_into().map_err(|_| Error::InvalidKey)?;
        let mc_sk = classic_mceliece_rust::SecretKey::from(mc_sk_arr);
        Ok(classic_mceliece_rust::decapsulate_boxed(&mc_ct_obj, &mc_sk))
    };
    #[cfg(all(feature = "parallel", not(target_arch = "wasm32")))]
    let (fast_res, mc_res) = rayon::join(fast_decaps, mc_decaps);
    #[cfg(not(all(feature = "parallel", not(target_arch = "wasm32"))))]
    let (fast_res, mc_res) = (fast_decaps(), mc_decaps());
    let (ss1, ss2) = fast_res?;
    let ss3 = mc_res?;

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
            let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
            cipher
                .decrypt((&nonce).into(), AesPayload { msg: body, aad })
                .map_err(|_| Error::DecryptionFailed)
        }
        _ => {
            let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|_| Error::InvalidKey)?;
            cipher
                .decrypt((&nonce).into(), AesPayload { msg: body, aad })
                .map_err(|_| Error::DecryptionFailed)
        }
    };
    key.zeroize();
    let mut pt = pt_res?;
    if flags & FLAG_PADDED != 0 {
        let out = unpad(&pt).map(|msg| msg.to_vec());
        pt.zeroize();
        return out;
    }
    Ok(pt)
}

/// Verify and strip bucket padding: `u32_len || message || zero bytes`.
/// The padding bytes must all be zero (audit L2); anything else is
/// rejected with the same generic `DecryptionFailed` as an AEAD
/// failure, so this adds no error oracle. The scan covers the whole
/// framed plaintext (whose bucket size is already public) with a
/// mask instead of an early exit, so its timing does not depend on
/// where the message ends inside the bucket. In practice the AEAD
/// tag already authenticates the frame; this is strictness against
/// a non-conforming encryptor, not a confidentiality boundary.
pub(crate) fn unpad(pt: &[u8]) -> Result<&[u8]> {
    if pt.len() < 4 {
        return Err(Error::DecryptionFailed);
    }
    let n = u32::from_le_bytes(pt[..4].try_into().unwrap()) as usize;
    let end = 4usize.checked_add(n).ok_or(Error::DecryptionFailed)?;
    if end > pt.len() {
        return Err(Error::DecryptionFailed);
    }
    let mut acc = 0u8;
    for (i, &b) in pt.iter().enumerate().skip(4) {
        // 0xFF once i reaches the padding region, 0x00 before it.
        let mask = ((i >= end) as u8).wrapping_neg();
        acc |= b & mask;
    }
    if acc != 0 {
        return Err(Error::DecryptionFailed);
    }
    Ok(&pt[4..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn framed(msg: &[u8], total: usize) -> Vec<u8> {
        let mut f = Vec::with_capacity(total);
        f.extend_from_slice(&(msg.len() as u32).to_le_bytes());
        f.extend_from_slice(msg);
        f.resize(total, 0);
        f
    }

    #[test]
    fn unpad_accepts_zero_padding() {
        assert_eq!(unpad(&framed(b"hello", 256)).unwrap(), b"hello");
        assert_eq!(unpad(&framed(b"", 256)).unwrap(), b"");
        // Exact fit: no padding bytes at all.
        assert_eq!(unpad(&framed(b"hello", 9)).unwrap(), b"hello");
    }

    #[test]
    fn unpad_rejects_nonzero_padding() {
        // Regression (audit L2): a non-zero padding byte must be
        // rejected. Tested at the unpad layer because the AEAD tag
        // already catches external tampering of a real ciphertext;
        // only a non-conforming encryptor can produce this frame.
        for pos in [9usize, 100, 255] {
            let mut f = framed(b"hello", 256);
            f[pos] = 1;
            assert_eq!(unpad(&f), Err(Error::DecryptionFailed), "pos {pos}");
        }
        // Malformed length prefixes stay rejected too.
        assert_eq!(unpad(&[1, 0, 0]), Err(Error::DecryptionFailed));
        let mut f = framed(b"hello", 256);
        f[..4].copy_from_slice(&1000u32.to_le_bytes());
        assert_eq!(unpad(&f), Err(Error::DecryptionFailed));
    }
}

pub mod advanced;
pub mod auth_session;
pub mod handles;
pub mod levels;
pub mod stream;
pub use advanced::{
    decrypt_authenticated, encrypt_authenticated, encrypt_authenticated_with_options,
    identity_keypair, sign, upgrade_identity_secret_blob, verify, IdentityKeypair, Session,
    MAX_OUT_OF_ORDER_SKIP, SESSION_SUITE_AES, SESSION_SUITE_AES_SHA256, SESSION_SUITE_CHACHA,
    SESSION_SUITE_CHACHA_SHA256,
};
pub use auth_session::{AuthSession, RekeyPolicy};
pub use handles::{
    IdentityHandle, IdentityPublicHandle, LiteEphemeralPool, PublicKeyHandle, SecretKeyHandle,
    MAX_EPHEMERAL_POOL_SIZE,
};
pub use levels::{
    decrypt_with_min_level, detect_level, encrypt_with_min_level, keypair_with_level,
    keypair_with_level_and_suite, Level, SUITE_BALANCED_AES, SUITE_BALANCED_CHACHA,
    SUITE_COMPACT_AES, SUITE_COMPACT_CHACHA, SUITE_LITE_AES, SUITE_LITE_CHACHA,
};
pub use stream::{
    decrypt_chunked, decrypt_stream, encrypt_chunked, encrypt_stream, DEFAULT_STREAM_CHUNK_SIZE,
    MAX_STREAM_CHUNK_SIZE, MIN_STREAM_CHUNK_SIZE,
};

/// SHA-512 fingerprint of a public key blob, for out-of-band
/// verification. Compare the full fingerprint, not a prefix.
pub fn fingerprint(public: &[u8]) -> [u8; 64] {
    Sha512::digest(public).into()
}
