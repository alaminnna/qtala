//! QTala advanced modes: hybrid signatures, authenticated sender,
//! and forward-secret sessions with a per-message symmetric ratchet.
//!
//! Identity: ML-DSA-87 (FIPS 204, Category 5) + Ed25519. Both
//! signatures must verify (fail-closed); breaking sender
//! authentication requires forging both.
//!
//! Session: root secret delivered inside a Triple Seal sealed-box,
//! then direction-separated chain keys ratchet per message. Past
//! message keys are erased as the chain advances (forward secrecy
//! for past messages). A hybrid DH ratchet (fresh X25519 + ML-KEM-1024
//! ephemeral keys, `rekey_offer`/`recv_rekey_offer`/
//! `recv_rekey_response`) gives post-compromise security: after a
//! completed rekey round-trip, a passive attacker who leaked the old
//! state can no longer derive new message keys. Honest limits: an
//! active attacker holding leaked state can substitute their own
//! rekey keys (rekey offers are authenticated only by the current
//! session chains, not by identity signatures), and messages must
//! arrive in order; replay and out-of-order delivery are rejected.

use crate::{
    decrypt, encrypt_with_options, os_random, tag_secret_blob, verify_secret_tag, EncryptOptions,
    Error, Result, SECRET_TAG_LEN, SUITE_AUTH_AES_GCM, SUITE_AUTH_CHACHA, SUITE_SEALED_AES_GCM,
    SUITE_SEALED_CHACHA,
};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit as _};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::{
    Signature as EdSig, Signer as _, SigningKey as EdSk, Verifier as _, VerifyingKey as EdVk,
};
use hkdf::Hkdf;
use ml_dsa::{
    Keypair as _, MlDsa87, Signature as MlSig, SignatureEncoding as _, SigningKey as MlSk,
    VerifyingKey as MlVk,
};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::KeyExport;
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024, MlKem1024};
use sha2::{Digest, Sha256, Sha512};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

pub const MLDSA_VK_LEN: usize = 2592;
pub const MLDSA_SIG_LEN: usize = 4627;
pub const ED_VK_LEN: usize = 32;
pub const ED_SIG_LEN: usize = 64;
const VERSION: u8 = 1;
const MAX_IDENTITY_PUBLIC_LEN: usize = 8192;
const MAX_IDENTITY_SECRET_LEN: usize = 1024;
const MAX_AUTH_CIPHERTEXT_LEN: usize = crate::MAX_CIPHERTEXT_LEN + 16384;

fn put_blob(out: &mut Vec<u8>, blob: &[u8]) {
    out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
    out.extend_from_slice(blob);
}
struct Rd<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::InvalidFormat)?;
        if end > self.buf.len() {
            return Err(Error::InvalidFormat);
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn blob_exact(&mut self, expected: usize) -> Result<&'a [u8]> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        if len != expected {
            return Err(Error::InvalidFormat);
        }
        self.take(len)
    }
    fn done(&self) -> Result<()> {
        if self.pos != self.buf.len() {
            Err(Error::InvalidFormat)
        } else {
            Ok(())
        }
    }
}

// ---------- identity ----------
pub struct IdentityKeypair {
    pub public: Vec<u8>,
    pub secret: Vec<u8>,
}
impl Drop for IdentityKeypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

pub fn identity_keypair() -> Result<IdentityKeypair> {
    let mut ml_seed = [0u8; 32];
    os_random(&mut ml_seed)?;
    let ml_sk = MlSk::<MlDsa87>::from_seed(&ml_seed.into());
    let ml_vk = ml_sk.verifying_key().encode();
    let mut ed_seed = [0u8; 32];
    os_random(&mut ed_seed)?;
    let ed_sk = EdSk::from_bytes(&ed_seed);
    let ed_vk = ed_sk.verifying_key().to_bytes();

    let mut public = Vec::new();
    public.extend_from_slice(b"QTALAIDP");
    public.push(VERSION);
    put_blob(&mut public, ml_vk.as_ref());
    public.extend_from_slice(&ed_vk);
    let mut secret = Vec::new();
    secret.extend_from_slice(b"QTALAIDS");
    secret.push(2); // v2: integrity-tagged (see crate::tag_secret_blob)
    secret.push(0); // suite/flags byte, keeps tag header layout uniform
    secret.extend_from_slice(&ml_seed);
    secret.extend_from_slice(&ed_seed);
    tag_secret_blob(&mut secret);
    ml_seed.zeroize();
    ed_seed.zeroize();
    Ok(IdentityKeypair { public, secret })
}

pub(crate) fn parse_identity_public(buf: &[u8]) -> Result<(&[u8], [u8; 32])> {
    if buf.len() > MAX_IDENTITY_PUBLIC_LEN {
        return Err(Error::InvalidFormat);
    }
    let mut r = Rd { buf, pos: 0 };
    if r.take(8)? != b"QTALAIDP" || r.take(1)?[0] != VERSION {
        return Err(Error::InvalidFormat);
    }
    let ml = r.blob_exact(MLDSA_VK_LEN)?;
    let ed: [u8; 32] = r.take(32)?.try_into().unwrap();
    r.done()?;
    Ok((ml, ed))
}
pub(crate) fn parse_identity_secret(buf: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if buf.len() > MAX_IDENTITY_SECRET_LEN || buf.len() < 9 || &buf[..8] != b"QTALAIDS" {
        return Err(Error::InvalidFormat);
    }
    // v2: integrity tag verified first. v1 legacy accepted for
    // compatibility; migrate with upgrade_identity_secret_blob.
    let body = match buf[8] {
        2 => {
            verify_secret_tag(buf)?;
            &buf[..buf.len() - SECRET_TAG_LEN]
        }
        VERSION => buf,
        _ => return Err(Error::UnsupportedVersion),
    };
    let mut r = Rd { buf: body, pos: 9 };
    if body[8] == 2 && r.take(1)?[0] != 0 {
        return Err(Error::InvalidFormat);
    }
    let ml: [u8; 32] = r.take(32)?.try_into().unwrap();
    let ed: [u8; 32] = r.take(32)?.try_into().unwrap();
    r.done()?;
    Ok((ml, ed))
}

/// Upgrade a legacy v1 identity secret blob to tagged v2 format.
pub fn upgrade_identity_secret_blob(secret: &[u8]) -> Result<Vec<u8>> {
    if secret.len() < 9 || &secret[..8] != b"QTALAIDS" {
        return Err(Error::InvalidKey);
    }
    match secret[8] {
        2 => {
            parse_identity_secret(secret)?;
            Ok(secret.to_vec())
        }
        VERSION => {
            parse_identity_secret(secret)?;
            let mut out = Vec::new();
            out.extend_from_slice(&secret[..8]);
            out.push(2);
            out.push(0);
            out.extend_from_slice(&secret[9..]);
            tag_secret_blob(&mut out);
            Ok(out)
        }
        _ => Err(Error::UnsupportedVersion),
    }
}

/// Detached hybrid signature. Both ML-DSA-87 and Ed25519 sign a
/// domain-separated digest of the message.
pub fn sign(identity_secret: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    sign_with_domain(
        identity_secret,
        b"QTala v1 hybrid signature context",
        message,
    )
}

/// Internal signer with an explicit disjoint domain separator so public
/// `sign()` can never be used as an oracle to forge internal envelopes.
pub(crate) fn sign_with_domain_expanded(
    ml_sk: &MlSk<MlDsa87>,
    ed_sk: &EdSk,
    domain: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    if message.len() > crate::MAX_MESSAGE_LEN {
        return Err(Error::InvalidFormat);
    }
    let digest = sign_digest(domain, message);
    let ml_sig = ml_sk.sign(&digest);
    let ed_sig = ed_sk.sign(&digest);
    let mut out = Vec::with_capacity(8 + 1 + 4 + MLDSA_SIG_LEN + ED_SIG_LEN);
    out.extend_from_slice(b"QTALASIG");
    out.push(VERSION);
    put_blob(&mut out, ml_sig.to_bytes().as_ref());
    out.extend_from_slice(&ed_sig.to_bytes());
    Ok(out)
}

fn sign_with_domain(identity_secret: &[u8], domain: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    if message.len() > crate::MAX_MESSAGE_LEN {
        return Err(Error::InvalidFormat);
    }
    let (mut ml_seed, mut ed_seed) = parse_identity_secret(identity_secret)?;
    let ml_sk = MlSk::<MlDsa87>::from_seed(&ml_seed.into());
    let ed_sk = EdSk::from_bytes(&ed_seed);
    ml_seed.zeroize();
    ed_seed.zeroize();
    sign_with_domain_expanded(&ml_sk, &ed_sk, domain, message)
}

fn sign_digest(domain: &[u8], message: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(domain);
    h.update((message.len() as u64).to_le_bytes());
    h.update(message);
    h.finalize().into()
}

/// Verify a detached hybrid signature. Fail-closed: both must pass.
pub fn verify(identity_public: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    verify_with_domain(
        identity_public,
        b"QTala v1 hybrid signature context",
        message,
        signature,
    )
}

pub(crate) fn verify_with_domain_expanded(
    ml_vk: &MlVk<MlDsa87>,
    ed_vk: &EdVk,
    domain: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    if message.len() > crate::MAX_MESSAGE_LEN {
        return Err(Error::InvalidFormat);
    }
    let mut r = Rd {
        buf: signature,
        pos: 0,
    };
    if r.take(8)? != b"QTALASIG" || r.take(1)?[0] != VERSION {
        return Err(Error::InvalidFormat);
    }
    let ml_sig_bytes = r.blob_exact(MLDSA_SIG_LEN)?;
    let ed_sig_bytes: [u8; 64] = r.take(64)?.try_into().unwrap();
    r.done()?;
    let digest = sign_digest(domain, message);
    let ml_sig = MlSig::<MlDsa87>::try_from(ml_sig_bytes).map_err(|_| Error::DecryptionFailed)?;
    ml_vk
        .verify(&digest, &ml_sig)
        .map_err(|_| Error::DecryptionFailed)?;
    // verify_strict rejects small-order / non-canonical points.
    ed_vk
        .verify_strict(&digest, &EdSig::from_bytes(&ed_sig_bytes))
        .map_err(|_| Error::DecryptionFailed)?;
    Ok(())
}

fn verify_with_domain(
    identity_public: &[u8],
    domain: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<()> {
    if message.len() > crate::MAX_MESSAGE_LEN {
        return Err(Error::InvalidFormat);
    }
    let (ml_vk_bytes, ed_vk_bytes) = parse_identity_public(identity_public)?;
    let ml_vk_arr: &ml_dsa::EncodedVerifyingKey<MlDsa87> =
        ml_vk_bytes.try_into().map_err(|_| Error::InvalidKey)?;
    let ml_vk = MlVk::<MlDsa87>::decode(ml_vk_arr);
    let ed_vk = EdVk::from_bytes(&ed_vk_bytes).map_err(|_| Error::InvalidKey)?;
    verify_with_domain_expanded(&ml_vk, &ed_vk, domain, message, signature)
}

// ---------- authenticated sender (suites 0x03 / 0x04) ----------
/// Encrypt with sender authentication. Outer suite 0x03 (AES) or
/// 0x04 (ChaCha) wraps a sealed-box ciphertext and a hybrid
/// signature over the whole inner ciphertext plus recipient key
/// hash, so ciphertexts cannot be transplanted to another recipient.
pub fn encrypt_authenticated(
    recipient_public: &[u8],
    sender_identity_secret: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    encrypt_authenticated_with_options(
        recipient_public,
        sender_identity_secret,
        message,
        EncryptOptions::default(),
    )
}

pub fn encrypt_authenticated_with_options(
    recipient_public: &[u8],
    sender_identity_secret: &[u8],
    message: &[u8],
    opts: EncryptOptions,
) -> Result<Vec<u8>> {
    // Derive sender public from secret to bind identity in header hash.
    let (mut ml_seed, mut ed_seed) = parse_identity_secret(sender_identity_secret)?;
    let ml_vk = MlSk::<MlDsa87>::from_seed(&ml_seed.into())
        .verifying_key()
        .encode();
    let ed_vk = EdSk::from_bytes(&ed_seed).verifying_key().to_bytes();
    ml_seed.zeroize();
    ed_seed.zeroize();
    let mut sender_public = Vec::new();
    sender_public.extend_from_slice(b"QTALAIDP");
    sender_public.push(VERSION);
    put_blob(&mut sender_public, ml_vk.as_ref());
    sender_public.extend_from_slice(&ed_vk);

    let inner = encrypt_with_options(recipient_public, message, opts)?;
    let inner_suite = inner.get(9).copied().ok_or(Error::InvalidFormat)?;
    let outer_suite = match inner_suite {
        SUITE_SEALED_AES_GCM => SUITE_AUTH_AES_GCM,
        SUITE_SEALED_CHACHA => SUITE_AUTH_CHACHA,
        _ => return Err(Error::UnsupportedSuite),
    };
    let mut signed = Vec::new();
    signed.extend_from_slice(b"QTala v1 authenticated ciphertext");
    signed.extend_from_slice(&Sha512::digest(recipient_public));
    signed.extend_from_slice(&Sha512::digest(&sender_public));
    signed.extend_from_slice(&inner);
    let signature = sign_with_domain(
        sender_identity_secret,
        b"QTala v1 internal auth-ct signature context",
        &signed,
    )?;

    let mut out = Vec::new();
    out.extend_from_slice(b"QTALAACT");
    out.push(VERSION);
    out.push(outer_suite);
    out.extend_from_slice(&Sha512::digest(&sender_public));
    put_blob(&mut out, &inner);
    put_blob(&mut out, &signature);
    Ok(out)
}

/// Decrypt an authenticated ciphertext. The expected sender identity
/// public key must be supplied out-of-band; both signatures verify
/// before any decryption is attempted.
pub fn decrypt_authenticated(
    recipient_secret: &[u8],
    recipient_public: &[u8],
    sender_identity_public: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if ciphertext.len() > MAX_AUTH_CIPHERTEXT_LEN {
        return Err(Error::InvalidFormat);
    }
    parse_identity_public(sender_identity_public)?;
    let mut r = Rd {
        buf: ciphertext,
        pos: 0,
    };
    if r.take(8)? != b"QTALAACT" || r.take(1)?[0] != VERSION {
        return Err(Error::InvalidFormat);
    }
    let outer_suite = r.take(1)?[0];
    if outer_suite != SUITE_AUTH_AES_GCM && outer_suite != SUITE_AUTH_CHACHA {
        return Err(Error::UnsupportedSuite);
    }
    let sender_hash = r.take(64)?;
    let expected_sender = Sha512::digest(sender_identity_public);
    let mut diff = 0u8;
    for i in 0..64 {
        diff |= sender_hash[i] ^ expected_sender[i];
    }
    if diff != 0 {
        return Err(Error::DecryptionFailed);
    }
    let inner_len = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
    if inner_len > crate::MAX_CIPHERTEXT_LEN {
        return Err(Error::InvalidFormat);
    }
    let inner = r.take(inner_len)?;
    let sig_len = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
    if sig_len > 8192 {
        return Err(Error::InvalidFormat);
    }
    let signature = r.take(sig_len)?;
    r.done()?;
    let expected_inner = match outer_suite {
        SUITE_AUTH_AES_GCM => SUITE_SEALED_AES_GCM,
        _ => SUITE_SEALED_CHACHA,
    };
    if inner.get(9).copied() != Some(expected_inner) {
        return Err(Error::UnsupportedSuite);
    }
    let mut signed = Vec::new();
    signed.extend_from_slice(b"QTala v1 authenticated ciphertext");
    signed.extend_from_slice(&Sha512::digest(recipient_public));
    signed.extend_from_slice(&Sha512::digest(sender_identity_public));
    signed.extend_from_slice(inner);
    verify_with_domain(
        sender_identity_public,
        b"QTala v1 internal auth-ct signature context",
        &signed,
        signature,
    )?;
    decrypt(recipient_secret, inner)
}

// ---------- session with per-message ratchet ----------
/// Default session suite: AES-256-GCM + HKDF-SHA512 per-message ratchet.
pub const SESSION_SUITE_AES: u8 = 0x11;
/// Session suite: ChaCha20-Poly1305 + HKDF-SHA512 per-message ratchet.
pub const SESSION_SUITE_CHACHA: u8 = 0x12;
/// Session suite (v0.10.2, opt-in): AES-256-GCM + HKDF-SHA256 per-message ratchet.
pub const SESSION_SUITE_AES_SHA256: u8 = 0x13;
/// Session suite (v0.10.2, opt-in): ChaCha20-Poly1305 + HKDF-SHA256 per-message ratchet.
pub const SESSION_SUITE_CHACHA_SHA256: u8 = 0x14;
const RATCHET_BATCH: usize = 64;
const MAX_ACCEPTED_SESSIONS: usize = 16_384;
/// Maximum number of skipped out-of-order message keys cached by `recv_windowed`.
pub const MAX_OUT_OF_ORDER_SKIP: usize = 64;

/// Process-local replay cache for accepted session handshakes (H1).
/// Prevents a replayed handshake from creating two responder Sessions
/// with identical `(key, nonce_prefix)` streams.
pub(crate) fn record_accepted_session(sid: [u8; 16]) -> Result<()> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static SEEN: OnceLock<Mutex<HashSet<[u8; 16]>>> = OnceLock::new();
    let set = SEEN.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = set.lock().map_err(|_| Error::DecryptionFailed)?;
    if guard.contains(&sid) {
        return Err(Error::DecryptionFailed);
    }
    if guard.len() >= MAX_ACCEPTED_SESSIONS {
        // Fail closed when replay cache is full rather than evicting old IDs.
        return Err(Error::DecryptionFailed);
    }
    guard.insert(sid);
    Ok(())
}

fn hkdf32(salt: &[u8], ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("32-byte HKDF output is valid");
    out
}

pub struct Session {
    session_id: [u8; 16],
    suite: u8,
    initiator: bool,
    epoch: u64,
    nonce_prefix: [u8; 4],
    send_chain: [u8; 32],
    recv_chain: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
    // Pre-derived upcoming ratchet keys (exact same HKDF-SHA512 chain).
    // Each slot is zeroized immediately after use so past keys are never
    // recoverable from a leaked Session (forward secrecy preserved).
    send_batch: [[u8; 32]; RATCHET_BATCH],
    send_batch_pos: usize,
    send_batch_len: usize,
    recv_batch: [[u8; 32]; RATCHET_BATCH],
    recv_batch_pos: usize,
    recv_batch_len: usize,
    // Pending rekey ephemeral secrets (zeroized on completion/drop).
    pending_mlkem_seed: Option<[u8; 64]>,
    pending_x_sk: Option<[u8; 32]>,
    // Bounded out-of-order skipped message key cache (for opt-in `recv_windowed`).
    skipped_keys: Vec<(u64, [u8; 32])>,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        for k in &mut self.send_batch {
            k.zeroize();
        }
        for k in &mut self.recv_batch {
            k.zeroize();
        }
        for (_, k) in &mut self.skipped_keys {
            k.zeroize();
        }
        if let Some(mut v) = self.pending_mlkem_seed.take() {
            v.zeroize();
        }
        if let Some(mut v) = self.pending_x_sk.take() {
            v.zeroize();
        }
    }
}

impl Session {
    pub(crate) fn is_aes(&self) -> bool {
        matches!(self.suite, SESSION_SUITE_AES | SESSION_SUITE_AES_SHA256)
    }
    pub(crate) fn uses_sha256_ratchet(&self) -> bool {
        matches!(
            self.suite,
            SESSION_SUITE_AES_SHA256 | SESSION_SUITE_CHACHA_SHA256
        )
    }
    pub(crate) fn from_root(
        root: &[u8; 32],
        session_id: [u8; 16],
        suite: u8,
        initiator: bool,
    ) -> Self {
        let salt = Sha512::digest(session_id);
        let a = hkdf32(&salt, root, b"QTala v1 session chain A");
        let b = hkdf32(&salt, root, b"QTala v1 session chain B");
        let (send_chain, recv_chain) = if initiator { (a, b) } else { (b, a) };
        let mut nonce_prefix = [0u8; 4];
        let _ = os_random(&mut nonce_prefix);
        Session {
            session_id,
            suite,
            initiator,
            epoch: 0,
            nonce_prefix,
            send_chain,
            recv_chain,
            send_counter: 0,
            recv_counter: 0,
            send_batch: [[0u8; 32]; RATCHET_BATCH],
            send_batch_pos: 0,
            send_batch_len: 0,
            recv_batch: [[0u8; 32]; RATCHET_BATCH],
            recv_batch_pos: 0,
            recv_batch_len: 0,
            pending_mlkem_seed: None,
            pending_x_sk: None,
            skipped_keys: Vec::new(),
        }
    }

    /// Start a session to a recipient. Returns (session, handshake)
    /// where handshake is a Triple Seal sealed-box to deliver.
    pub fn initiate(recipient_public: &[u8]) -> Result<(Self, Vec<u8>)> {
        Self::initiate_with_suite(recipient_public, SUITE_SEALED_AES_GCM)
    }
    pub fn initiate_with_suite(
        recipient_public: &[u8],
        sealed_suite: u8,
    ) -> Result<(Self, Vec<u8>)> {
        let suite = match sealed_suite {
            SUITE_SEALED_AES_GCM => SESSION_SUITE_AES,
            SUITE_SEALED_CHACHA => SESSION_SUITE_CHACHA,
            _ => return Err(Error::UnsupportedSuite),
        };
        Self::initiate_with_session_suite(recipient_public, suite)
    }
    /// Start a session with an explicit session suite ID:
    /// - `0x11` (`SESSION_SUITE_AES`): AES-256-GCM + HKDF-SHA512 ratchet (default)
    /// - `0x12` (`SESSION_SUITE_CHACHA`): ChaCha20-Poly1305 + HKDF-SHA512 ratchet
    /// - `0x13` (`SESSION_SUITE_AES_SHA256`): AES-256-GCM + HKDF-SHA256 ratchet (faster)
    /// - `0x14` (`SESSION_SUITE_CHACHA_SHA256`): ChaCha20-Poly1305 + HKDF-SHA256 ratchet
    pub fn initiate_with_session_suite(
        recipient_public: &[u8],
        session_suite: u8,
    ) -> Result<(Self, Vec<u8>)> {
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
        let mut init = Vec::new();
        init.extend_from_slice(b"QTALASES");
        init.push(VERSION);
        init.push(session_suite);
        init.extend_from_slice(&session_id);
        init.extend_from_slice(&root);
        let handshake = if recipient_public.len() >= 10
            && &recipient_public[..8] == b"QTALAPK1"
            && matches!(
                crate::levels::Level::from_suite(recipient_public[9]),
                Some((l, _)) if l != crate::levels::Level::Max
            ) {
            crate::encrypt(recipient_public, &init)?
        } else {
            encrypt_with_options(
                recipient_public,
                &init,
                EncryptOptions {
                    pad_to_bucket: true,
                },
            )?
        };
        init.zeroize();
        let session = Self::from_root(&root, session_id, session_suite, true);
        root.zeroize();
        Ok((session, handshake))
    }

    pub(crate) fn parse_and_accept_init(init: &mut [u8]) -> Result<Self> {
        let parsed = (|| -> Result<(u8, [u8; 16], [u8; 32])> {
            let mut r = Rd { buf: init, pos: 0 };
            if r.take(8)? != b"QTALASES" || r.take(1)?[0] != VERSION {
                return Err(Error::InvalidFormat);
            }
            let suite = r.take(1)?[0];
            if !matches!(
                suite,
                SESSION_SUITE_AES
                    | SESSION_SUITE_CHACHA
                    | SESSION_SUITE_AES_SHA256
                    | SESSION_SUITE_CHACHA_SHA256
            ) {
                return Err(Error::UnsupportedSuite);
            }
            let sid: [u8; 16] = r.take(16)?.try_into().unwrap();
            let root: [u8; 32] = r.take(32)?.try_into().unwrap();
            r.done()?;
            Ok((suite, sid, root))
        })();
        init.zeroize();
        let (suite, sid, mut root) = parsed?;
        record_accepted_session(sid)?;
        let session = Self::from_root(&root, sid, suite, false);
        root.zeroize();
        Ok(session)
    }

    /// Accept a session handshake with the recipient secret key.
    pub fn accept(recipient_secret: &[u8], handshake: &[u8]) -> Result<Self> {
        let mut init = decrypt(recipient_secret, handshake)?;
        Self::parse_and_accept_init(&mut init)
    }

    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    pub fn suite(&self) -> u8 {
        self.suite
    }

    fn ratchet_sha512(chain: &mut [u8; 32], counter: u64) -> [u8; 32] {
        // Single HKDF-SHA512 Extract + two Expands (half the SHA-512 work),
        // stack-allocated info buffer (zero heap allocation). Byte-for-byte
        // identical keys to the original two-call derivation.
        let mut info = [0u8; 36];
        info[..28].copy_from_slice(b"QTala v1 session message key");
        info[28..36].copy_from_slice(&counter.to_le_bytes());
        let hk = Hkdf::<Sha512>::new(Some(&[]), chain);
        let mut msg_key = [0u8; 32];
        hk.expand(&info, &mut msg_key)
            .expect("32-byte HKDF output is valid");
        let mut next = [0u8; 32];
        hk.expand(b"QTala v1 session chain next", &mut next)
            .expect("32-byte HKDF output is valid");
        chain.zeroize();
        *chain = next;
        msg_key
    }

    fn ratchet_sha256(chain: &mut [u8; 32], counter: u64) -> [u8; 32] {
        // Suites 0x13/0x14: single HKDF-SHA256 Extract + two Expands.
        // Disjoint domain strings prevent cross-suite key equivalence.
        let mut info = [0u8; 39];
        info[..31].copy_from_slice(b"QTala v1 sha256 session msg key");
        info[31..39].copy_from_slice(&counter.to_le_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&[]), chain);
        let mut msg_key = [0u8; 32];
        hk.expand(&info, &mut msg_key)
            .expect("32-byte HKDF output is valid");
        let mut next = [0u8; 32];
        hk.expand(b"QTala v1 sha256 session chain", &mut next)
            .expect("32-byte HKDF output is valid");
        chain.zeroize();
        *chain = next;
        msg_key
    }

    fn refill_batch(
        use_sha256: bool,
        chain: &mut [u8; 32],
        base_counter: u64,
        batch: &mut [[u8; 32]; RATCHET_BATCH],
    ) -> usize {
        if use_sha256 {
            for (i, slot) in batch.iter_mut().enumerate() {
                *slot = Self::ratchet_sha256(chain, base_counter.wrapping_add(i as u64));
            }
        } else {
            for (i, slot) in batch.iter_mut().enumerate() {
                *slot = Self::ratchet_sha512(chain, base_counter.wrapping_add(i as u64));
            }
        }
        RATCHET_BATCH
    }

    fn next_send_key(&mut self, counter: u64) -> [u8; 32] {
        if self.send_batch_pos >= self.send_batch_len {
            let use_sha256 = self.uses_sha256_ratchet();
            self.send_batch_len = Self::refill_batch(
                use_sha256,
                &mut self.send_chain,
                counter,
                &mut self.send_batch,
            );
            self.send_batch_pos = 0;
        }
        let pos = self.send_batch_pos;
        let key = self.send_batch[pos];
        // Immediately erase used key from batch for forward secrecy.
        self.send_batch[pos].zeroize();
        self.send_batch_pos = pos + 1;
        key
    }

    fn peek_recv_key(&mut self, counter: u64) -> [u8; 32] {
        if self.recv_batch_pos >= self.recv_batch_len {
            let use_sha256 = self.uses_sha256_ratchet();
            self.recv_batch_len = Self::refill_batch(
                use_sha256,
                &mut self.recv_chain,
                counter,
                &mut self.recv_batch,
            );
            self.recv_batch_pos = 0;
        }
        self.recv_batch[self.recv_batch_pos]
    }

    fn commit_recv_key(&mut self) {
        let pos = self.recv_batch_pos;
        self.recv_batch[pos].zeroize();
        self.recv_batch_pos = pos + 1;
    }

    /// Zero-allocation in-place session send.
    /// `out` must have length >= `message.len() + 62`. Returns bytes written.
    /// Uses a deterministic counter nonce paired with a strictly single-use
    /// 256-bit ratchet key (never reused across messages).
    pub fn send_into(&mut self, message: &[u8], out: &mut [u8]) -> Result<usize> {
        if message.len() > crate::MAX_MESSAGE_LEN {
            return Err(Error::InvalidFormat);
        }
        let total = 46 + message.len() + 16;
        if out.len() < total {
            return Err(Error::InvalidFormat);
        }
        let counter = self.send_counter;
        let mut key = self.next_send_key(counter);
        self.send_counter = counter.checked_add(1).ok_or(Error::InvalidFormat)?;
        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());
        let (header, rest) = out.split_at_mut(46);
        header[..8].copy_from_slice(b"QTALAMSG");
        header[8] = VERSION;
        header[9] = self.suite;
        header[10..26].copy_from_slice(&self.session_id);
        header[26..34].copy_from_slice(&counter.to_le_bytes());
        header[34..46].copy_from_slice(&nonce);
        let (ct_buf, tag_buf) = rest.split_at_mut(message.len());
        ct_buf.copy_from_slice(message);
        let tag_res = if self.is_aes() {
            Aes256Gcm::new(&key.into())
                .encrypt_inout_detached((&nonce).into(), header, ct_buf.into())
                .map(|t| t.into())
        } else {
            ChaCha20Poly1305::new(&key.into())
                .encrypt_inout_detached((&nonce).into(), header, ct_buf.into())
                .map(|t| t.into())
        };
        key.zeroize();
        let tag: [u8; 16] = tag_res.map_err(|_| Error::DecryptionFailed)?;
        tag_buf[..16].copy_from_slice(&tag);
        Ok(total)
    }

    pub fn send(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        if message.len() > crate::MAX_MESSAGE_LEN {
            return Err(Error::InvalidFormat);
        }
        let total = 46 + message.len() + 16;
        let mut out = vec![0u8; total];
        self.send_into(message, &mut out)?;
        Ok(out)
    }

    /// Zero-allocation in-place session receive. Strictly in-order.
    /// `out` must have length >= `ciphertext.len() - 62`. Returns bytes written.
    pub fn recv_into(&mut self, ciphertext: &[u8], out: &mut [u8]) -> Result<usize> {
        if ciphertext.len() > crate::MAX_CIPHERTEXT_LEN {
            return Err(Error::InvalidFormat);
        }
        let mut r = Rd {
            buf: ciphertext,
            pos: 0,
        };
        if r.take(8)? != b"QTALAMSG" || r.take(1)?[0] != VERSION {
            return Err(Error::InvalidFormat);
        }
        if r.take(1)?[0] != self.suite {
            return Err(Error::UnsupportedSuite);
        }
        if r.take(16)? != self.session_id {
            return Err(Error::DecryptionFailed);
        }
        let counter = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        if counter != self.recv_counter {
            return Err(Error::DecryptionFailed);
        }
        let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
        let header_len = r.pos;
        let (aad, body) = ciphertext.split_at(header_len);
        if body.len() < 16 {
            return Err(Error::InvalidFormat);
        }
        let pt_len = body.len() - 16;
        if out.len() < pt_len {
            return Err(Error::InvalidFormat);
        }
        let (ct_in, tag_bytes) = body.split_at(pt_len);
        let tag_arr: [u8; 16] = tag_bytes.try_into().unwrap();
        let pt_buf = &mut out[..pt_len];
        pt_buf.copy_from_slice(ct_in);
        let mut key = self.peek_recv_key(counter);
        let res = if self.is_aes() {
            Aes256Gcm::new(&key.into()).decrypt_inout_detached(
                (&nonce).into(),
                aad,
                pt_buf.into(),
                (&tag_arr).into(),
            )
        } else {
            ChaCha20Poly1305::new(&key.into()).decrypt_inout_detached(
                (&nonce).into(),
                aad,
                pt_buf.into(),
                (&tag_arr).into(),
            )
        };
        key.zeroize();
        if res.is_err() {
            pt_buf.zeroize();
            return Err(Error::DecryptionFailed);
        }
        self.commit_recv_key();
        self.recv_counter = counter.checked_add(1).ok_or(Error::InvalidFormat)?;
        Ok(pt_len)
    }

    /// Receive the next message. Strictly in-order: replayed or
    /// out-of-order counters are rejected and do not advance state.
    pub fn recv(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 62 || ciphertext.len() > crate::MAX_CIPHERTEXT_LEN {
            return Err(Error::InvalidFormat);
        }
        let pt_len = ciphertext.len() - 62;
        let mut out = vec![0u8; pt_len];
        self.recv_into(ciphertext, &mut out)?;
        Ok(out)
    }

    /// Receive a message allowing bounded out-of-order delivery up to
    /// [`MAX_OUT_OF_ORDER_SKIP`] messages ahead of `recv_counter`.
    /// Replay (including previously delivered out-of-order messages) is
    /// strictly rejected. Skipped keys are erased immediately after use.
    pub fn recv_windowed(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 62 || ciphertext.len() > crate::MAX_CIPHERTEXT_LEN {
            return Err(Error::InvalidFormat);
        }
        let mut r = Rd {
            buf: ciphertext,
            pos: 0,
        };
        if r.take(8)? != b"QTALAMSG" || r.take(1)?[0] != VERSION {
            return Err(Error::InvalidFormat);
        }
        if r.take(1)?[0] != self.suite {
            return Err(Error::UnsupportedSuite);
        }
        if !crate::ct_eq(r.take(16)?, &self.session_id) {
            return Err(Error::DecryptionFailed);
        }
        let counter = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
        let header_len = r.pos;
        let (aad, body) = ciphertext.split_at(header_len);
        let pt_len = body.len() - 16;
        let (ct_in, tag_bytes) = body.split_at(pt_len);
        let tag_arr: [u8; 16] = tag_bytes.try_into().unwrap();

        // Exact next counter: use the fast path.
        if counter == self.recv_counter {
            return self.recv(ciphertext);
        }
        // Previously skipped counter: look up in bounded cache.
        if let Some(pos) = self.skipped_keys.iter().position(|(c, _)| *c == counter) {
            let mut key = self.skipped_keys[pos].1;
            let mut pt = ct_in.to_vec();
            let res = if self.is_aes() {
                Aes256Gcm::new(&key.into()).decrypt_inout_detached(
                    (&nonce).into(),
                    aad,
                    pt.as_mut_slice().into(),
                    (&tag_arr).into(),
                )
            } else {
                ChaCha20Poly1305::new(&key.into()).decrypt_inout_detached(
                    (&nonce).into(),
                    aad,
                    pt.as_mut_slice().into(),
                    (&tag_arr).into(),
                )
            };
            key.zeroize();
            if res.is_err() {
                pt.zeroize();
                return Err(Error::DecryptionFailed);
            }
            // Erase consumed skipped key immediately (forward secrecy + replay defense).
            self.skipped_keys[pos].1.zeroize();
            self.skipped_keys.swap_remove(pos);
            return Ok(pt);
        }
        // Past counter not in cache: replay.
        if counter < self.recv_counter {
            return Err(Error::DecryptionFailed);
        }
        // Enforce bounded forward window to prevent memory DoS.
        let gap = counter - self.recv_counter;
        if gap as usize > MAX_OUT_OF_ORDER_SKIP
            || self.skipped_keys.len() + gap as usize > MAX_OUT_OF_ORDER_SKIP
        {
            return Err(Error::DecryptionFailed);
        }
        // Derive candidate key for `counter` WITHOUT mutating live state first
        // so garbage ciphertexts cannot force skipped-key advancement (DoS).
        let mut temp_chain = self.recv_chain;
        let mut temp_batch = self.recv_batch;
        let mut temp_pos = self.recv_batch_pos;
        let mut temp_len = self.recv_batch_len;
        let mut temp_counter = self.recv_counter;
        let mut pending_skipped: Vec<(u64, [u8; 32])> = Vec::with_capacity(gap as usize);
        while temp_counter <= counter {
            if temp_pos >= temp_len {
                let use_sha256 = self.uses_sha256_ratchet();
                temp_len =
                    Self::refill_batch(use_sha256, &mut temp_chain, temp_counter, &mut temp_batch);
                temp_pos = 0;
            }
            let k = temp_batch[temp_pos];
            temp_batch[temp_pos].zeroize();
            temp_pos += 1;
            if temp_counter < counter {
                pending_skipped.push((temp_counter, k));
            } else {
                let mut key = k;
                let mut pt = ct_in.to_vec();
                let res = if self.is_aes() {
                    Aes256Gcm::new(&key.into()).decrypt_inout_detached(
                        (&nonce).into(),
                        aad,
                        pt.as_mut_slice().into(),
                        (&tag_arr).into(),
                    )
                } else {
                    ChaCha20Poly1305::new(&key.into()).decrypt_inout_detached(
                        (&nonce).into(),
                        aad,
                        pt.as_mut_slice().into(),
                        (&tag_arr).into(),
                    )
                };
                key.zeroize();
                if res.is_err() {
                    pt.zeroize();
                    for (_, sk) in &mut pending_skipped {
                        sk.zeroize();
                    }
                    for bk in &mut temp_batch {
                        bk.zeroize();
                    }
                    temp_chain.zeroize();
                    return Err(Error::DecryptionFailed);
                }
                // Authenticated! Commit state + skipped keys.
                self.recv_chain.zeroize();
                self.recv_chain = temp_chain;
                for bk in &mut self.recv_batch {
                    bk.zeroize();
                }
                self.recv_batch = temp_batch;
                self.recv_batch_pos = temp_pos;
                self.recv_batch_len = temp_len;
                self.recv_counter = counter + 1;
                self.skipped_keys.extend(pending_skipped);
                return Ok(pt);
            }
            temp_counter += 1;
        }
        Err(Error::DecryptionFailed)
    }
    /// Current rekey epoch (0 = initial handshake chains).
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    fn apply_rekey(&mut self, new_epoch: u64, ss_mlkem: &[u8], ss_x: &[u8]) {
        // Fresh root from the hybrid ephemeral secrets only; the old
        // chains contribute nothing, which is what heals the session
        // after a state leak (post-compromise security vs a passive
        // attacker). Transcript binds session id + epoch.
        let mut salt_hasher = Sha512::new();
        salt_hasher.update(b"QTala v1 session rekey");
        salt_hasher.update(self.session_id);
        salt_hasher.update(new_epoch.to_le_bytes());
        let salt = salt_hasher.finalize();
        let mut ikm = Vec::with_capacity(64);
        ikm.extend_from_slice(ss_mlkem);
        ikm.extend_from_slice(ss_x);
        let root = hkdf32(&salt, &ikm, b"QTala v1 session rekey root");
        ikm.zeroize();
        let fresh = Self::from_root(&root, self.session_id, self.suite, self.initiator);
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        for k in &mut self.send_batch {
            k.zeroize();
        }
        for k in &mut self.recv_batch {
            k.zeroize();
        }
        self.send_batch_pos = 0;
        self.send_batch_len = 0;
        self.recv_batch_pos = 0;
        self.recv_batch_len = 0;
        self.send_chain = fresh.send_chain;
        self.recv_chain = fresh.recv_chain;
        self.epoch = new_epoch;
        // Counters keep increasing across epochs so a replayed
        // pre-rekey message also fails the counter check.
    }

    /// Start a hybrid DH rekey: returns a wire message (send it like
    /// any session message) carrying fresh ephemeral ML-KEM-1024 +
    /// X25519 public keys. The peer answers with `recv_rekey_offer`;
    /// finish with `recv_rekey_response`. Quiesce normal messages
    /// during the round-trip: the peer switches chains as soon as it
    /// answers, this side switches when the response arrives.
    /// Only one rekey may be pending at a time.
    pub fn rekey_offer(&mut self) -> Result<Vec<u8>> {
        if self.pending_mlkem_seed.is_some() {
            return Err(Error::InvalidFormat);
        }
        let (dk, ek) = MlKem1024::generate_keypair();
        let ek_bytes = ek.to_bytes();
        let dk_seed = dk.to_bytes();
        let x_sk = StaticSecret::random();
        let x_pk = XPublic::from(&x_sk);
        let new_epoch = self.epoch.checked_add(1).ok_or(Error::InvalidFormat)?;
        let mut plain = Vec::new();
        plain.extend_from_slice(b"QTALARKO");
        plain.push(VERSION);
        plain.extend_from_slice(&new_epoch.to_le_bytes());
        put_blob(&mut plain, ek_bytes.as_ref());
        plain.extend_from_slice(x_pk.as_bytes());
        let wire = self.send(&plain)?;
        plain.zeroize();
        let mut seed = [0u8; 64];
        seed.copy_from_slice(dk_seed.as_ref());
        self.pending_mlkem_seed = Some(seed);
        self.pending_x_sk = Some(x_sk.to_bytes());
        Ok(wire)
    }

    /// Answer a peer rekey offer: encapsulates to the fresh keys,
    /// returns the response wire message, and switches this side to
    /// the new chains immediately (the response itself is sent on
    /// the old chains first).
    pub fn recv_rekey_offer(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        let plain = self.recv(wire)?;
        let parsed = (|| -> Result<(u64, Vec<u8>, [u8; 32])> {
            let mut r = Rd {
                buf: &plain,
                pos: 0,
            };
            if r.take(8)? != b"QTALARKO" || r.take(1)?[0] != VERSION {
                return Err(Error::InvalidFormat);
            }
            let epoch = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
            let ek = r.blob_exact(crate::MLKEM_EK_LEN)?.to_vec();
            let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
            r.done()?;
            Ok((epoch, ek, x_pk))
        })();
        let (epoch, ek_bytes, x_pk) = parsed?;
        if epoch != self.epoch.checked_add(1).ok_or(Error::InvalidFormat)? {
            return Err(Error::DecryptionFailed);
        }
        let ek_arr: &ml_kem::Key<EncapsulationKey1024> = ek_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;
        let (ct, ss1) = ek.encapsulate();
        let eph = EphemeralSecret::random();
        let eph_pk = XPublic::from(&eph);
        let ss2 = eph.diffie_hellman(&XPublic::from(x_pk));
        if !ss2.was_contributory() {
            return Err(Error::InvalidKey);
        }
        let mut plain = Vec::new();
        plain.extend_from_slice(b"QTALARKR");
        plain.push(VERSION);
        plain.extend_from_slice(&epoch.to_le_bytes());
        put_blob(&mut plain, ct.as_ref());
        plain.extend_from_slice(eph_pk.as_bytes());
        let response = self.send(&plain)?;
        plain.zeroize();
        self.apply_rekey(epoch, ss1.as_ref(), ss2.as_bytes());
        Ok(response)
    }

    /// Finish a rekey started with `rekey_offer`. On success this
    /// side switches to the new chains and the ephemeral secrets
    /// are erased. A tampered response fails AEAD in `recv` and
    /// leaves session state (and the pending rekey) untouched.
    pub fn recv_rekey_response(&mut self, wire: &[u8]) -> Result<()> {
        let mut seed = self.pending_mlkem_seed.ok_or(Error::InvalidFormat)?;
        let mut x_sk_bytes = self.pending_x_sk.ok_or(Error::InvalidFormat)?;
        let plain = self.recv(wire)?;
        let parsed = (|| -> Result<(u64, Vec<u8>, [u8; 32])> {
            let mut r = Rd {
                buf: &plain,
                pos: 0,
            };
            if r.take(8)? != b"QTALARKR" || r.take(1)?[0] != VERSION {
                return Err(Error::InvalidFormat);
            }
            let epoch = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
            let ct = r.blob_exact(crate::MLKEM_CT_LEN)?.to_vec();
            let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
            r.done()?;
            Ok((epoch, ct, eph_pk))
        })();
        let (epoch, ct_bytes, eph_pk) = parsed?;
        if epoch != self.epoch.checked_add(1).ok_or(Error::InvalidFormat)? {
            return Err(Error::DecryptionFailed);
        }
        let seed_arr: &ml_kem::Seed = (&seed).into();
        let dk = DecapsulationKey1024::from_seed(*seed_arr);
        let ct_arr: &ml_kem::Ciphertext<MlKem1024> = ct_bytes
            .as_slice()
            .try_into()
            .map_err(|_| Error::InvalidKey)?;
        let ss1 = dk.decapsulate(ct_arr);
        let x_sk = StaticSecret::from(x_sk_bytes);
        let ss2 = x_sk.diffie_hellman(&XPublic::from(eph_pk));
        if !ss2.was_contributory() {
            return Err(Error::DecryptionFailed);
        }
        self.apply_rekey(epoch, ss1.as_ref(), ss2.as_bytes());
        seed.zeroize();
        x_sk_bytes.zeroize();
        if let Some(mut v) = self.pending_mlkem_seed.take() {
            v.zeroize();
        }
        if let Some(mut v) = self.pending_x_sk.take() {
            v.zeroize();
        }
        Ok(())
    }
}
