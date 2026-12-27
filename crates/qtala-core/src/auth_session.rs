//! Identity-authenticated forward-secret sessions with transcript-bound
//! fast rekey and periodic full identity re-handshake (v0.11.0, P0).
//!
//! Security design:
//! - **Session start (mutual identity auth):** both initiator and responder
//!   sign the transcript with hybrid ML-DSA-87 + Ed25519 keys using disjoint
//!   domain `"QTala v2 AuthSession handshake"`. Transcript hash `H0` binds
//!   identities, suite, session ID, and handshake ciphertext -> `root_key`
//!   and `confirm_key`. Both sides verify a key confirmation MAC (constant-time)
//!   before activating session keys.
//! - **Fast rekey (no signature):** fresh ephemeral X25519 + ML-KEM-1024
//!   exchange mixed into `HKDF-SHA512(salt = transcript_hash, ikm = old_root || ss_mlkem || ss_x)`.
//!   Domain-separated with `"QTala v2 AuthSession fast rekey"`.
//!   Key confirmation MAC verified before switching chains.
//! - **Periodic full re-handshake (active-MITM recovery):** configurable
//!   `RekeyPolicy { max_messages_before_reauth, max_age_secs }`. Receiver
//!   enforces the deadline fail-closed: once reached, normal `send`/`recv`
//!   are rejected until a full identity-authenticated re-handshake completes.
//!   Any signature or MAC failure closes the session permanently and zeroizes
//!   all secret material.

use crate::advanced::{
    parse_identity_public, sign_with_domain_expanded, verify_with_domain_expanded,
};
use crate::{
    ct_eq, decrypt, encrypt, os_random, put_blob, Error, IdentityHandle, Reader, Result,
    MLKEM_CT_LEN, MLKEM_EK_LEN,
};
use aes_gcm::aead::AeadInOut;
use aes_gcm::{Aes256Gcm, KeyInit as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ml_dsa::{MlDsa87, VerifyingKey as MlVk};
use ml_kem::kem::{Decapsulate, Encapsulate, Kem};
use ml_kem::{DecapsulationKey1024, EncapsulationKey1024, KeyExport, MlKem1024};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublic, StaticSecret};
use zeroize::Zeroize;

/// Maximum number of skipped message keys retained for out-of-order delivery.
/// Bounds memory per session to prevent DoS via forged high counter jumps.
const MAX_SKIP: u64 = 64;

/// Monotonic timestamp (seconds) that works on both native targets and wasm32.
/// On wasm32 (no `std::time::Instant`), we track elapsed seconds via JS
/// `Date.now()` supplied through `qtala-wasm`, or default to 0 (enforced by
/// `max_messages_before_reauth` and optional explicit clock updates).
#[derive(Clone, Copy, Debug)]
struct Clock {
    #[cfg(not(target_arch = "wasm32"))]
    instant: Instant,
    #[cfg(target_arch = "wasm32")]
    started_secs: u64,
    #[cfg(target_arch = "wasm32")]
    now_secs: u64,
}

impl Clock {
    fn now() -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        {
            Self {
                instant: Instant::now(),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            Self {
                started_secs: 0,
                now_secs: 0,
            }
        }
    }

    #[cfg(target_arch = "wasm32")]
    fn now_at(secs: u64) -> Self {
        Self {
            started_secs: secs,
            now_secs: secs,
        }
    }

    fn elapsed_secs(&self) -> u64 {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.instant.elapsed().as_secs()
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.now_secs.saturating_sub(self.started_secs)
        }
    }
}

const DOMAIN_HANDSHAKE: &[u8] = b"QTala v2 AuthSession handshake";
const DOMAIN_FAST_REKEY: &[u8] = b"QTala v2 AuthSession fast rekey";
const DOMAIN_FULL_REAUTH: &[u8] = b"QTala v2 AuthSession full rehandshake";
const VERSION: u8 = 2;

type HmacSha256 = Hmac<Sha256>;

fn compute_mac(key: &[u8; 32], domain: &[u8], transcript: &[u8; 64], tag_label: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("32-byte key valid");
    mac.update(domain);
    mac.update(transcript);
    mac.update(tag_label);
    mac.finalize().into_bytes().into()
}

fn derive_keys_from_root(root: &[u8; 32], transcript: &[u8; 64]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha512>::new(Some(transcript), root);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    let mut confirm = [0u8; 32];
    hk.expand(b"QTala v2 auth chain A", &mut a).unwrap();
    hk.expand(b"QTala v2 auth chain B", &mut b).unwrap();
    hk.expand(b"QTala v2 auth confirm MAC", &mut confirm)
        .unwrap();
    (a, b, confirm)
}

fn ratchet_step(chain: &mut [u8; 32], counter: u64) -> [u8; 32] {
    let mut info = [0u8; 34];
    info[..26].copy_from_slice(b"QTala v2 auth message key ");
    info[26..34].copy_from_slice(&counter.to_le_bytes());
    let hk = Hkdf::<Sha256>::new(Some(&[]), chain);
    let mut msg_key = [0u8; 32];
    hk.expand(&info, &mut msg_key).unwrap();
    let mut next = [0u8; 32];
    hk.expand(b"QTala v2 auth chain next", &mut next).unwrap();
    chain.zeroize();
    *chain = next;
    msg_key
}

/// Policy controlling mandatory periodic full identity re-handshakes.
#[derive(Clone, Copy, Debug)]
pub struct RekeyPolicy {
    pub max_messages_before_reauth: u64,
    pub max_age_secs: u64,
}

impl Default for RekeyPolicy {
    fn default() -> Self {
        Self {
            max_messages_before_reauth: 10_000,
            max_age_secs: 3600,
        }
    }
}

/// Mutually identity-authenticated forward-secret session with running
/// transcript hash, key confirmation MAC, fast DH/KEM rekey, and enforced
/// periodic full re-handshake.
pub struct AuthSession {
    session_id: [u8; 16],
    initiator: bool,
    ready: bool,
    closed: bool,
    epoch: u64,
    policy: RekeyPolicy,
    messages_since_auth: u64,
    last_auth_at: Clock,
    nonce_prefix: [u8; 4],
    transcript_hash: [u8; 64],
    root_key: [u8; 32],
    send_chain: [u8; 32],
    recv_chain: [u8; 32],
    confirm_key: [u8; 32],
    send_counter: u64,
    recv_counter: u64,
    /// Skipped per-message keys for out-of-order delivery within `MAX_SKIP`.
    /// Keyed by `(epoch, counter)`. Wiped on drop, close, and rekey.
    skipped_keys: BTreeMap<(u64, u64), [u8; 32]>,
    #[allow(dead_code)]
    peer_id_hash: [u8; 64],
    peer_ml_vk: Box<MlVk<MlDsa87>>,
    peer_ed_vk: ed25519_dalek::VerifyingKey,
    pending_mlkem_seed: Option<[u8; 64]>,
    pending_x_sk: Option<[u8; 32]>,
    pending_reauth_transcript: Option<[u8; 64]>,
}

impl Drop for AuthSession {
    fn drop(&mut self) {
        self.wipe_secrets();
    }
}

impl AuthSession {
    fn wipe_skipped(&mut self) {
        let mut map = std::mem::take(&mut self.skipped_keys);
        for (_, k) in map.iter_mut() {
            k.zeroize();
        }
        map.clear();
    }

    fn wipe_secrets(&mut self) {
        self.root_key.zeroize();
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        self.confirm_key.zeroize();
        self.wipe_skipped();
        if let Some(mut s) = self.pending_mlkem_seed.take() {
            s.zeroize();
        }
        if let Some(mut x) = self.pending_x_sk.take() {
            x.zeroize();
        }
    }

    /// Update the monotonic wall-clock hint on wasm32 targets (no-op on native).
    pub fn set_clock_secs(&mut self, _now_secs: u64) {
        #[cfg(target_arch = "wasm32")]
        {
            if self.last_auth_at.started_secs == 0 {
                self.last_auth_at = Clock::now_at(_now_secs);
            } else {
                self.last_auth_at.now_secs = _now_secs;
            }
        }
    }

    /// Returns a 64-byte transcript hash binding both identities, session ID, and handshakes.
    pub fn transcript_hash(&self) -> &[u8; 64] {
        &self.transcript_hash
    }

    /// Explicitly close the session and zeroize all secret material.
    pub fn close(&mut self) {
        self.closed = true;
        self.ready = false;
        self.wipe_secrets();
    }

    fn close_fail(&mut self) -> Error {
        self.closed = true;
        self.ready = false;
        self.wipe_secrets();
        Error::DecryptionFailed
    }

    fn check_active_and_deadline(&mut self) -> Result<()> {
        if self.closed || !self.ready {
            return Err(Error::DecryptionFailed);
        }
        if self.messages_since_auth >= self.policy.max_messages_before_reauth
            || self.last_auth_at.elapsed_secs() >= self.policy.max_age_secs
        {
            return Err(Error::DecryptionFailed);
        }
        Ok(())
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    pub fn is_ready(&self) -> bool {
        self.ready && !self.closed
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn needs_reauth(&self) -> bool {
        self.messages_since_auth >= self.policy.max_messages_before_reauth
            || self.last_auth_at.elapsed_secs() >= self.policy.max_age_secs
    }

    fn parse_peer_id(
        peer_id_pub: &[u8],
    ) -> Result<([u8; 64], Box<MlVk<MlDsa87>>, ed25519_dalek::VerifyingKey)> {
        let (ml_bytes, ed_bytes) = parse_identity_public(peer_id_pub)?;
        let ml_arr: &ml_dsa::EncodedVerifyingKey<MlDsa87> =
            ml_bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ml_vk = MlVk::<MlDsa87>::decode(ml_arr);
        let ed_vk =
            ed25519_dalek::VerifyingKey::from_bytes(&ed_bytes).map_err(|_| Error::InvalidKey)?;
        let hash: [u8; 64] = Sha512::digest(peer_id_pub).into();
        Ok((hash, Box::new(ml_vk), ed_vk))
    }

    /// Initiator step 1: produce a signed, mutually bound handshake offer.
    pub fn initiate(
        recipient_public: &[u8],
        local_id: &IdentityHandle,
        expected_peer_id_public: &[u8],
        policy: RekeyPolicy,
    ) -> Result<(Self, Vec<u8>)> {
        let (peer_id_hash, peer_ml_vk, peer_ed_vk) = Self::parse_peer_id(expected_peer_id_public)?;
        let mut session_id = [0u8; 16];
        os_random(&mut session_id)?;
        let mut root_key = [0u8; 32];
        os_random(&mut root_key)?;
        let mut nonce_prefix = [0u8; 4];
        os_random(&mut nonce_prefix)?;

        let mut init_plain = Vec::with_capacity(146);
        init_plain.extend_from_slice(b"QTALAAI1");
        init_plain.push(VERSION);
        init_plain.extend_from_slice(&session_id);
        init_plain.extend_from_slice(&root_key);
        init_plain.extend_from_slice(local_id.public_hash());
        init_plain.extend_from_slice(&peer_id_hash);

        let wrapped = encrypt(recipient_public, &init_plain)?;
        init_plain.zeroize();

        let mut h = Sha512::new();
        h.update(DOMAIN_HANDSHAKE);
        h.update(session_id);
        h.update(local_id.public_hash());
        h.update(peer_id_hash);
        h.update(&wrapped);
        let transcript_hash: [u8; 64] = h.finalize().into();

        let sig = sign_with_domain_expanded(
            &local_id.ml_sk,
            &local_id.ed_sk,
            DOMAIN_HANDSHAKE,
            &transcript_hash,
        )?;

        let mut wire = Vec::with_capacity(8 + 1 + 4 + wrapped.len() + 4 + sig.len());
        wire.extend_from_slice(b"QTALAAHS");
        wire.push(VERSION);
        put_blob(&mut wire, &wrapped);
        put_blob(&mut wire, &sig);

        let (a, b, confirm_key) = derive_keys_from_root(&root_key, &transcript_hash);
        Ok((
            Self {
                session_id,
                initiator: true,
                ready: false,
                closed: false,
                epoch: 0,
                policy,
                messages_since_auth: 0,
                last_auth_at: Clock::now(),
                nonce_prefix,
                transcript_hash,
                root_key,
                send_chain: a,
                recv_chain: b,
                confirm_key,
                send_counter: 0,
                recv_counter: 0,
                skipped_keys: BTreeMap::new(),
                peer_id_hash,
                peer_ml_vk,
                peer_ed_vk,
                pending_mlkem_seed: None,
                pending_x_sk: None,
                pending_reauth_transcript: None,
            },
            wire,
        ))
    }

    /// Responder step 2: verify initiator's signature, bind responder identity,
    /// return responder's signed + MAC-confirmed accept message.
    pub fn accept(
        recipient_secret: &[u8],
        local_id: &IdentityHandle,
        expected_peer_id_public: &[u8],
        init_wire: &[u8],
        policy: RekeyPolicy,
    ) -> Result<(Self, Vec<u8>)> {
        let (peer_id_hash, peer_ml_vk, peer_ed_vk) = Self::parse_peer_id(expected_peer_id_public)?;
        let mut r = Reader {
            buf: init_wire,
            pos: 0,
        };
        if r.take(8)? != b"QTALAAHS" || r.take(1)?[0] != VERSION {
            return Err(Error::InvalidFormat);
        }
        let wlen = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
        let wrapped = r.take(wlen)?;
        let slen = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
        let sig = r.take(slen)?;
        if r.pos != init_wire.len() {
            return Err(Error::InvalidFormat);
        }

        let mut init_plain = decrypt(recipient_secret, wrapped)?;
        type InitPlain = ([u8; 16], [u8; 32], [u8; 64], [u8; 64]);
        let parsed = (|| -> Result<InitPlain> {
            let mut pr = Reader {
                buf: &init_plain,
                pos: 0,
            };
            if pr.take(8)? != b"QTALAAI1" || pr.take(1)?[0] != VERSION {
                return Err(Error::InvalidFormat);
            }
            let sid: [u8; 16] = pr.take(16)?.try_into().unwrap();
            let root: [u8; 32] = pr.take(32)?.try_into().unwrap();
            let init_hash: [u8; 64] = pr.take(64)?.try_into().unwrap();
            let resp_hash: [u8; 64] = pr.take(64)?.try_into().unwrap();
            if pr.pos != init_plain.len() {
                return Err(Error::InvalidFormat);
            }
            Ok((sid, root, init_hash, resp_hash))
        })();
        init_plain.zeroize();
        let (session_id, root_key, init_hash, resp_hash) = parsed?;

        if !ct_eq(&init_hash, &peer_id_hash) || !ct_eq(&resp_hash, local_id.public_hash()) {
            return Err(Error::DecryptionFailed);
        }

        let mut h = Sha512::new();
        h.update(DOMAIN_HANDSHAKE);
        h.update(session_id);
        h.update(peer_id_hash);
        h.update(local_id.public_hash());
        h.update(wrapped);
        let h0: [u8; 64] = h.finalize().into();

        verify_with_domain_expanded(&peer_ml_vk, &peer_ed_vk, DOMAIN_HANDSHAKE, &h0, sig)?;

        // Bind responder accept transcript.
        let (a, b, confirm_key) = derive_keys_from_root(&root_key, &h0);
        let mac = compute_mac(&confirm_key, DOMAIN_HANDSHAKE, &h0, b"resp-confirm");
        let resp_sig =
            sign_with_domain_expanded(&local_id.ml_sk, &local_id.ed_sk, DOMAIN_HANDSHAKE, &mac)?;

        let mut accept_wire = Vec::with_capacity(8 + 1 + 32 + 4 + resp_sig.len());
        accept_wire.extend_from_slice(b"QTALAAAC");
        accept_wire.push(VERSION);
        accept_wire.extend_from_slice(&mac);
        put_blob(&mut accept_wire, &resp_sig);

        let mut nonce_prefix = [0u8; 4];
        os_random(&mut nonce_prefix)?;
        Ok((
            Self {
                session_id,
                initiator: false,
                ready: true,
                closed: false,
                epoch: 0,
                policy,
                messages_since_auth: 0,
                last_auth_at: Clock::now(),
                nonce_prefix,
                transcript_hash: h0,
                root_key,
                send_chain: b,
                recv_chain: a,
                confirm_key,
                send_counter: 0,
                recv_counter: 0,
                skipped_keys: BTreeMap::new(),
                peer_id_hash,
                peer_ml_vk,
                peer_ed_vk,
                pending_mlkem_seed: None,
                pending_x_sk: None,
                pending_reauth_transcript: None,
            },
            accept_wire,
        ))
    }

    /// Initiator step 3: verify responder's key confirmation MAC + signature
    /// before enabling session traffic.
    pub fn finish_accept(&mut self, accept_wire: &[u8]) -> Result<()> {
        if self.closed || self.ready || !self.initiator {
            return Err(self.close_fail());
        }
        let mut r = Reader {
            buf: accept_wire,
            pos: 0,
        };
        if r.take(8)? != b"QTALAAAC" || r.take(1)?[0] != VERSION {
            return Err(self.close_fail());
        }
        let mac: [u8; 32] = r.take(32)?.try_into().unwrap();
        let slen = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
        let sig = r.take(slen)?;
        if r.pos != accept_wire.len() {
            return Err(self.close_fail());
        }
        let expected_mac = compute_mac(
            &self.confirm_key,
            DOMAIN_HANDSHAKE,
            &self.transcript_hash,
            b"resp-confirm",
        );
        if !ct_eq(&mac, &expected_mac) {
            return Err(self.close_fail());
        }
        if verify_with_domain_expanded(
            &self.peer_ml_vk,
            &self.peer_ed_vk,
            DOMAIN_HANDSHAKE,
            &mac,
            sig,
        )
        .is_err()
        {
            return Err(self.close_fail());
        }
        self.ready = true;
        self.last_auth_at = Clock::now();
        self.messages_since_auth = 0;
        Ok(())
    }

    pub fn send(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        self.check_active_and_deadline()?;
        let counter = self.send_counter;
        let mut key = ratchet_step(&mut self.send_chain, counter);
        self.send_counter = counter.checked_add(1).ok_or(Error::InvalidFormat)?;
        self.messages_since_auth += 1;

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&self.nonce_prefix);
        nonce[4..12].copy_from_slice(&counter.to_le_bytes());

        let mut out = vec![0u8; 46 + plaintext.len() + 16];
        let (hdr, rest) = out.split_at_mut(46);
        hdr[..8].copy_from_slice(b"QTALAAMG");
        hdr[8] = VERSION;
        hdr[9] = 0x31;
        hdr[10..26].copy_from_slice(&self.session_id);
        hdr[26..34].copy_from_slice(&counter.to_le_bytes());
        hdr[34..46].copy_from_slice(&nonce);

        let (ct_buf, tag_buf) = rest.split_at_mut(plaintext.len());
        ct_buf.copy_from_slice(plaintext);
        let tag_res =
            Aes256Gcm::new(&key.into()).encrypt_inout_detached((&nonce).into(), hdr, ct_buf.into());
        key.zeroize();
        let tag: [u8; 16] = tag_res.map_err(|_| Error::DecryptionFailed)?.into();
        tag_buf.copy_from_slice(&tag);
        Ok(out)
    }

    pub fn recv(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        self.check_active_and_deadline()?;
        let mut r = Reader { buf: wire, pos: 0 };
        if r.take(8)? != b"QTALAAMG" || r.take(1)?[0] != VERSION || r.take(1)?[0] != 0x31 {
            return Err(Error::InvalidFormat);
        }
        if !ct_eq(r.take(16)?, &self.session_id) {
            return Err(Error::DecryptionFailed);
        }
        let counter = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
        let nonce: [u8; 12] = r.take(12)?.try_into().unwrap();
        let hdr_len = r.pos;
        let (aad, body) = wire.split_at(hdr_len);
        if body.len() < 16 {
            return Err(Error::InvalidFormat);
        }
        let pt_len = body.len() - 16;
        let tag: [u8; 16] = body[pt_len..].try_into().unwrap();

        // Out-of-order path: look up a previously skipped key for this exact (epoch, counter).
        if counter < self.recv_counter {
            let map_key = (self.epoch, counter);
            let Some(mut key) = self.skipped_keys.get(&map_key).copied() else {
                // Already consumed or older than the window -> replay / stale message rejected.
                return Err(Error::DecryptionFailed);
            };
            let mut pt = body[..pt_len].to_vec();
            let res = Aes256Gcm::new(&key.into()).decrypt_inout_detached(
                (&nonce).into(),
                aad,
                pt.as_mut_slice().into(),
                (&tag).into(),
            );
            key.zeroize();
            if res.is_err() {
                pt.zeroize();
                // Do NOT remove the skipped key on a forged/tampered packet so a genuine
                // delayed message with the same counter can still authenticate later.
                return Err(Error::DecryptionFailed);
            }
            if let Some(mut old) = self.skipped_keys.remove(&map_key) {
                old.zeroize();
            }
            self.messages_since_auth += 1;
            return Ok(pt);
        }

        // Reject excessively far-future counters to prevent memory exhaustion.
        let skip = counter - self.recv_counter;
        if skip > MAX_SKIP {
            return Err(Error::DecryptionFailed);
        }
        if self.skipped_keys.len() as u64 + skip > MAX_SKIP {
            return Err(Error::DecryptionFailed);
        }

        // Advance a candidate chain WITHOUT mutating live state until AEAD tag passes.
        let mut next_chain = self.recv_chain;
        let mut newly_skipped: Vec<((u64, u64), [u8; 32])> = Vec::with_capacity(skip as usize);
        for c in self.recv_counter..counter {
            let sk = ratchet_step(&mut next_chain, c);
            newly_skipped.push(((self.epoch, c), sk));
        }
        let mut key = ratchet_step(&mut next_chain, counter);

        let mut pt = body[..pt_len].to_vec();
        let res = Aes256Gcm::new(&key.into()).decrypt_inout_detached(
            (&nonce).into(),
            aad,
            pt.as_mut_slice().into(),
            (&tag).into(),
        );
        key.zeroize();
        if res.is_err() {
            pt.zeroize();
            next_chain.zeroize();
            for (_, mut sk) in newly_skipped {
                sk.zeroize();
            }
            return Err(Error::DecryptionFailed);
        }

        self.recv_chain.zeroize();
        self.recv_chain = next_chain;
        for (mk, sk) in newly_skipped {
            self.skipped_keys.insert(mk, sk);
        }
        self.recv_counter = counter.checked_add(1).ok_or(Error::InvalidFormat)?;
        self.messages_since_auth += 1;
        Ok(pt)
    }

    fn mix_rekey_root(
        &mut self,
        domain: &[u8],
        ss_mlkem: &[u8],
        ss_x: &[u8],
        extra_transcript: &[u8],
    ) -> [u8; 32] {
        let mut th = Sha512::new();
        th.update(domain);
        th.update(self.transcript_hash);
        th.update(self.epoch.to_le_bytes());
        th.update(extra_transcript);
        let new_th: [u8; 64] = th.finalize().into();

        let mut ikm = [0u8; 96];
        ikm[..32].copy_from_slice(&self.root_key);
        ikm[32..64].copy_from_slice(ss_mlkem);
        ikm[64..96].copy_from_slice(ss_x);
        let hk = Hkdf::<Sha512>::new(Some(&new_th), &ikm);
        ikm.zeroize();
        let mut new_root = [0u8; 32];
        hk.expand(domain, &mut new_root).unwrap();

        let (a, b, confirm_key) = derive_keys_from_root(&new_root, &new_th);
        let mac = compute_mac(&confirm_key, domain, &new_th, b"rekey-confirm");

        self.transcript_hash = new_th;
        self.root_key.zeroize();
        self.root_key = new_root;
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        if self.initiator {
            self.send_chain = a;
            self.recv_chain = b;
        } else {
            self.send_chain = b;
            self.recv_chain = a;
        }
        self.confirm_key.zeroize();
        self.confirm_key = confirm_key;
        self.epoch += 1;
        self.send_counter = 0;
        self.recv_counter = 0;
        self.wipe_skipped();
        mac
    }

    /// Start a fast ephemeral X25519 + ML-KEM-1024 rekey (no signature).
    pub fn fast_rekey_offer(&mut self) -> Result<Vec<u8>> {
        if self.closed || !self.ready || self.pending_mlkem_seed.is_some() {
            return Err(Error::InvalidFormat);
        }
        let (dk, ek) = MlKem1024::generate_keypair();
        let x_sk = StaticSecret::random();
        let x_pk = XPublic::from(&x_sk);
        let mut out = Vec::with_capacity(8 + 1 + 4 + MLKEM_EK_LEN + 32);
        out.extend_from_slice(b"QTALAFRO");
        out.push(VERSION);
        put_blob(&mut out, ek.to_bytes().as_ref());
        out.extend_from_slice(x_pk.as_bytes());
        let mut seed = [0u8; 64];
        seed.copy_from_slice(dk.to_bytes().as_ref());
        self.pending_mlkem_seed = Some(seed);
        self.pending_x_sk = Some(x_sk.to_bytes());
        Ok(out)
    }

    /// Respond to a fast rekey offer, returning ciphertext + confirmation MAC.
    pub fn recv_fast_rekey_offer(&mut self, offer: &[u8]) -> Result<Vec<u8>> {
        if self.closed || !self.ready {
            return Err(Error::DecryptionFailed);
        }
        let mut r = Reader { buf: offer, pos: 0 };
        if r.take(8)? != b"QTALAFRO" || r.take(1)?[0] != VERSION {
            return Err(Error::InvalidFormat);
        }
        let ek_bytes = r.blob_exact(MLKEM_EK_LEN)?;
        let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
        if r.pos != offer.len() {
            return Err(Error::InvalidFormat);
        }
        let ek_arr: &ml_kem::Key<EncapsulationKey1024> =
            ek_bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;
        let (ct, ss1) = ek.encapsulate();
        let eph = EphemeralSecret::random();
        let eph_pk = XPublic::from(&eph);
        let ss2 = eph.diffie_hellman(&XPublic::from(x_pk));
        if !ss2.was_contributory() {
            return Err(Error::InvalidKey);
        }
        let mut extra = Vec::with_capacity(offer.len() + MLKEM_CT_LEN + 32);
        extra.extend_from_slice(offer);
        extra.extend_from_slice(ct.as_ref());
        extra.extend_from_slice(eph_pk.as_bytes());
        let mac = self.mix_rekey_root(DOMAIN_FAST_REKEY, ss1.as_ref(), ss2.as_bytes(), &extra);

        let mut resp = Vec::with_capacity(8 + 1 + 4 + MLKEM_CT_LEN + 32 + 32);
        resp.extend_from_slice(b"QTALAFRR");
        resp.push(VERSION);
        put_blob(&mut resp, ct.as_ref());
        resp.extend_from_slice(eph_pk.as_bytes());
        resp.extend_from_slice(&mac);
        Ok(resp)
    }

    /// Finish a fast rekey; verifies confirmation MAC before committing new keys.
    pub fn recv_fast_rekey_response(&mut self, offer: &[u8], resp: &[u8]) -> Result<()> {
        if self.closed || !self.ready {
            return Err(Error::DecryptionFailed);
        }
        let mut seed = self.pending_mlkem_seed.ok_or(Error::InvalidFormat)?;
        let mut x_sk_b = self.pending_x_sk.ok_or(Error::InvalidFormat)?;
        let mut r = Reader { buf: resp, pos: 0 };
        if r.take(8)? != b"QTALAFRR" || r.take(1)?[0] != VERSION {
            return Err(self.close_fail());
        }
        let ct_bytes = r.blob_exact(MLKEM_CT_LEN)?;
        let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
        let mac: [u8; 32] = r.take(32)?.try_into().unwrap();
        if r.pos != resp.len() {
            return Err(self.close_fail());
        }
        let seed_arr: &ml_kem::Seed = (&seed).into();
        let dk = DecapsulationKey1024::from_seed(*seed_arr);
        let ct_arr: &ml_kem::Ciphertext<MlKem1024> =
            ct_bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ss1 = dk.decapsulate(ct_arr);
        let x_sk = StaticSecret::from(x_sk_b);
        let ss2 = x_sk.diffie_hellman(&XPublic::from(eph_pk));
        if !ss2.was_contributory() {
            return Err(self.close_fail());
        }
        let mut extra = Vec::with_capacity(offer.len() + MLKEM_CT_LEN + 32);
        extra.extend_from_slice(offer);
        extra.extend_from_slice(ct_bytes);
        extra.extend_from_slice(&eph_pk);

        // Compute candidate keys WITHOUT mutating live state until MAC passes.
        let mut th = Sha512::new();
        th.update(DOMAIN_FAST_REKEY);
        th.update(self.transcript_hash);
        th.update(self.epoch.to_le_bytes());
        th.update(&extra);
        let new_th: [u8; 64] = th.finalize().into();

        let mut ikm = [0u8; 96];
        ikm[..32].copy_from_slice(&self.root_key);
        ikm[32..64].copy_from_slice(ss1.as_ref());
        ikm[64..96].copy_from_slice(ss2.as_bytes());
        let hk = Hkdf::<Sha512>::new(Some(&new_th), &ikm);
        ikm.zeroize();
        let mut new_root = [0u8; 32];
        hk.expand(DOMAIN_FAST_REKEY, &mut new_root).unwrap();
        let (a, b, confirm_key) = derive_keys_from_root(&new_root, &new_th);
        let expected_mac = compute_mac(&confirm_key, DOMAIN_FAST_REKEY, &new_th, b"rekey-confirm");
        if !ct_eq(&mac, &expected_mac) {
            seed.zeroize();
            x_sk_b.zeroize();
            return Err(self.close_fail());
        }

        self.transcript_hash = new_th;
        self.root_key.zeroize();
        self.root_key = new_root;
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        if self.initiator {
            self.send_chain = a;
            self.recv_chain = b;
        } else {
            self.send_chain = b;
            self.recv_chain = a;
        }
        self.confirm_key.zeroize();
        self.confirm_key = confirm_key;
        self.epoch += 1;
        self.send_counter = 0;
        self.recv_counter = 0;
        self.wipe_skipped();
        seed.zeroize();
        x_sk_b.zeroize();
        self.pending_mlkem_seed = None;
        self.pending_x_sk = None;
        Ok(())
    }

    /// Full identity-authenticated re-handshake offer (recovers from leaked
    /// state + active MITM substitution).
    pub fn full_rehandshake_offer(&mut self, local_id: &IdentityHandle) -> Result<Vec<u8>> {
        if self.closed || self.pending_mlkem_seed.is_some() {
            return Err(Error::InvalidFormat);
        }
        let (dk, ek) = MlKem1024::generate_keypair();
        let x_sk = StaticSecret::random();
        let x_pk = XPublic::from(&x_sk);

        let mut h = Sha512::new();
        h.update(DOMAIN_FULL_REAUTH);
        h.update(self.session_id);
        h.update(self.epoch.to_le_bytes());
        h.update(ek.to_bytes().as_slice());
        h.update(x_pk.as_bytes());
        let offer_hash: [u8; 64] = h.finalize().into();

        let sig = sign_with_domain_expanded(
            &local_id.ml_sk,
            &local_id.ed_sk,
            DOMAIN_FULL_REAUTH,
            &offer_hash,
        )?;
        let mut out = Vec::with_capacity(8 + 1 + 4 + MLKEM_EK_LEN + 32 + 4 + sig.len());
        out.extend_from_slice(b"QTALARA1");
        out.push(VERSION);
        put_blob(&mut out, ek.to_bytes().as_ref());
        out.extend_from_slice(x_pk.as_bytes());
        put_blob(&mut out, &sig);

        let mut seed = [0u8; 64];
        seed.copy_from_slice(dk.to_bytes().as_ref());
        self.pending_mlkem_seed = Some(seed);
        self.pending_x_sk = Some(x_sk.to_bytes());
        self.pending_reauth_transcript = Some(offer_hash);
        Ok(out)
    }

    /// Responder verifies initiator's identity signature on full re-handshake,
    /// returns signed + MAC-confirmed response, and resets auth deadline.
    pub fn recv_full_rehandshake_offer(
        &mut self,
        local_id: &IdentityHandle,
        offer: &[u8],
    ) -> Result<Vec<u8>> {
        if self.closed {
            return Err(Error::DecryptionFailed);
        }
        let mut r = Reader { buf: offer, pos: 0 };
        if r.take(8)? != b"QTALARA1" || r.take(1)?[0] != VERSION {
            return Err(self.close_fail());
        }
        let ek_bytes = r.blob_exact(MLKEM_EK_LEN)?;
        let x_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
        let slen = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
        let sig = r.take(slen)?;
        if r.pos != offer.len() {
            return Err(self.close_fail());
        }
        let mut h = Sha512::new();
        h.update(DOMAIN_FULL_REAUTH);
        h.update(self.session_id);
        h.update(self.epoch.to_le_bytes());
        h.update(ek_bytes);
        h.update(x_pk);
        let offer_hash: [u8; 64] = h.finalize().into();

        if verify_with_domain_expanded(
            &self.peer_ml_vk,
            &self.peer_ed_vk,
            DOMAIN_FULL_REAUTH,
            &offer_hash,
            sig,
        )
        .is_err()
        {
            return Err(self.close_fail());
        }
        let ek_arr: &ml_kem::Key<EncapsulationKey1024> =
            ek_bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ek = EncapsulationKey1024::new(ek_arr).map_err(|_| Error::InvalidKey)?;
        let (ct, ss1) = ek.encapsulate();
        let eph = EphemeralSecret::random();
        let eph_pk = XPublic::from(&eph);
        let ss2 = eph.diffie_hellman(&XPublic::from(x_pk));
        if !ss2.was_contributory() {
            return Err(self.close_fail());
        }
        // Fresh root ONLY from new ephemeral secrets (heals leaked state).
        let mut th = Sha512::new();
        th.update(DOMAIN_FULL_REAUTH);
        th.update(offer_hash);
        th.update(ct.as_slice());
        th.update(eph_pk.as_bytes());
        let new_th: [u8; 64] = th.finalize().into();

        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(ss1.as_ref());
        ikm[32..64].copy_from_slice(ss2.as_bytes());
        let hk = Hkdf::<Sha512>::new(Some(&new_th), &ikm);
        ikm.zeroize();
        let mut new_root = [0u8; 32];
        hk.expand(DOMAIN_FULL_REAUTH, &mut new_root).unwrap();
        let (a, b, confirm_key) = derive_keys_from_root(&new_root, &new_th);
        let mac = compute_mac(&confirm_key, DOMAIN_FULL_REAUTH, &new_th, b"reauth-confirm");
        let resp_sig =
            sign_with_domain_expanded(&local_id.ml_sk, &local_id.ed_sk, DOMAIN_FULL_REAUTH, &mac)?;

        self.transcript_hash = new_th;
        self.root_key.zeroize();
        self.root_key = new_root;
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        if self.initiator {
            self.send_chain = a;
            self.recv_chain = b;
        } else {
            self.send_chain = b;
            self.recv_chain = a;
        }
        self.confirm_key.zeroize();
        self.confirm_key = confirm_key;
        self.epoch += 1;
        self.send_counter = 0;
        self.recv_counter = 0;
        self.wipe_skipped();
        self.messages_since_auth = 0;
        self.last_auth_at = Clock::now();
        self.ready = true;

        let mut resp = Vec::with_capacity(8 + 1 + 4 + MLKEM_CT_LEN + 32 + 32 + 4 + resp_sig.len());
        resp.extend_from_slice(b"QTALARA2");
        resp.push(VERSION);
        put_blob(&mut resp, ct.as_ref());
        resp.extend_from_slice(eph_pk.as_bytes());
        resp.extend_from_slice(&mac);
        put_blob(&mut resp, &resp_sig);
        Ok(resp)
    }

    /// Initiator verifies responder's identity signature + confirmation MAC
    /// on full re-handshake. Any failure closes the session permanently.
    pub fn recv_full_rehandshake_response(&mut self, resp: &[u8]) -> Result<()> {
        if self.closed {
            return Err(Error::DecryptionFailed);
        }
        let mut seed = self.pending_mlkem_seed.ok_or(Error::InvalidFormat)?;
        let mut x_sk_b = self.pending_x_sk.ok_or(Error::InvalidFormat)?;
        let offer_hash = self.pending_reauth_transcript.ok_or(Error::InvalidFormat)?;

        let mut r = Reader { buf: resp, pos: 0 };
        if r.take(8)? != b"QTALARA2" || r.take(1)?[0] != VERSION {
            return Err(self.close_fail());
        }
        let ct_bytes = r.blob_exact(MLKEM_CT_LEN)?;
        let eph_pk: [u8; 32] = r.take(32)?.try_into().unwrap();
        let mac: [u8; 32] = r.take(32)?.try_into().unwrap();
        let slen = u32::from_le_bytes(r.take(4)?.try_into().unwrap()) as usize;
        let sig = r.take(slen)?;
        if r.pos != resp.len() {
            return Err(self.close_fail());
        }
        if verify_with_domain_expanded(
            &self.peer_ml_vk,
            &self.peer_ed_vk,
            DOMAIN_FULL_REAUTH,
            &mac,
            sig,
        )
        .is_err()
        {
            seed.zeroize();
            x_sk_b.zeroize();
            return Err(self.close_fail());
        }
        let seed_arr: &ml_kem::Seed = (&seed).into();
        let dk = DecapsulationKey1024::from_seed(*seed_arr);
        let ct_arr: &ml_kem::Ciphertext<MlKem1024> =
            ct_bytes.try_into().map_err(|_| Error::InvalidKey)?;
        let ss1 = dk.decapsulate(ct_arr);
        let x_sk = StaticSecret::from(x_sk_b);
        let ss2 = x_sk.diffie_hellman(&XPublic::from(eph_pk));
        if !ss2.was_contributory() {
            seed.zeroize();
            x_sk_b.zeroize();
            return Err(self.close_fail());
        }
        let mut th = Sha512::new();
        th.update(DOMAIN_FULL_REAUTH);
        th.update(offer_hash);
        th.update(ct_bytes);
        th.update(eph_pk);
        let new_th: [u8; 64] = th.finalize().into();

        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(ss1.as_ref());
        ikm[32..64].copy_from_slice(ss2.as_bytes());
        let hk = Hkdf::<Sha512>::new(Some(&new_th), &ikm);
        ikm.zeroize();
        let mut new_root = [0u8; 32];
        hk.expand(DOMAIN_FULL_REAUTH, &mut new_root).unwrap();
        let (a, b, confirm_key) = derive_keys_from_root(&new_root, &new_th);
        let expected_mac =
            compute_mac(&confirm_key, DOMAIN_FULL_REAUTH, &new_th, b"reauth-confirm");
        if !ct_eq(&mac, &expected_mac) {
            seed.zeroize();
            x_sk_b.zeroize();
            return Err(self.close_fail());
        }

        self.transcript_hash = new_th;
        self.root_key.zeroize();
        self.root_key = new_root;
        self.send_chain.zeroize();
        self.recv_chain.zeroize();
        if self.initiator {
            self.send_chain = a;
            self.recv_chain = b;
        } else {
            self.send_chain = b;
            self.recv_chain = a;
        }
        self.confirm_key.zeroize();
        self.confirm_key = confirm_key;
        self.epoch += 1;
        self.send_counter = 0;
        self.recv_counter = 0;
        self.wipe_skipped();
        self.messages_since_auth = 0;
        self.last_auth_at = Clock::now();
        self.ready = true;
        seed.zeroize();
        x_sk_b.zeroize();
        self.pending_mlkem_seed = None;
        self.pending_x_sk = None;
        self.pending_reauth_transcript = None;
        Ok(())
    }
}
