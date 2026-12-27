use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

/// Opaque secret-key handle. Secret bytes never leave WASM memory
/// except via explicit export_secret(). Zeroized on drop/free().
#[wasm_bindgen]
pub struct SecretKeyHandle { secret: Vec<u8> }
#[wasm_bindgen]
impl SecretKeyHandle {
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        qtala_core::decrypt(&self.secret, ciphertext)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn decrypt_with_context(&self, context: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        qtala_core::decrypt_with_context(&self.secret, context, ciphertext)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn decrypt_with_min_level(&self, ciphertext: &[u8], min_level: &str) -> Result<Vec<u8>, JsError> {
        let lvl = qtala_core::Level::parse(min_level).map_err(|e| JsError::new(&e.to_string()))?;
        qtala_core::decrypt_with_min_level(&self.secret, ciphertext, lvl)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn decrypt_authenticated(&self, recipient_public: &[u8],
        sender_identity_public: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        qtala_core::decrypt_authenticated(&self.secret, recipient_public, sender_identity_public, ciphertext)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn session_accept(&self, handshake: &[u8]) -> Result<Session, JsError> {
        let s = qtala_core::Session::accept(&self.secret, handshake)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Session { inner: s })
    }
    pub fn auth_session_accept(
        &self,
        local_id: &IdentityHandle,
        expected_peer_id_public: &[u8],
        init_wire: &[u8],
        max_messages_before_reauth: u64,
        max_age_secs: u64,
    ) -> Result<AcceptedAuthSession, JsError> {
        let policy = qtala_core::RekeyPolicy {
            max_messages_before_reauth,
            max_age_secs,
        };
        let (s, accept_wire) = qtala_core::AuthSession::accept(
            &self.secret,
            &local_id.inner,
            expected_peer_id_public,
            init_wire,
            policy,
        )
        .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(AcceptedAuthSession {
            session: Some(AuthSession { inner: s }),
            accept_wire,
        })
    }
    /// DEPRECATED for runtime use: prefer handle methods so secret bytes stay in WASM memory.
    pub fn export_secret(&self) -> Vec<u8> { self.secret.clone() }
    pub fn clear(&mut self) { self.secret.zeroize(); }
}
impl Drop for SecretKeyHandle {
    fn drop(&mut self) { self.secret.zeroize(); }
}

#[wasm_bindgen]
pub struct Keypair { public: Vec<u8>, secret: Vec<u8> }
#[wasm_bindgen]
impl Keypair {
    #[wasm_bindgen(getter)] pub fn public(&self) -> Vec<u8> { self.public.clone() }
    /// Prefer take_secret_handle(); this copies secret bytes to JS.
    #[wasm_bindgen(getter)] pub fn secret(&self) -> Vec<u8> { self.secret.clone() }
    pub fn take_secret_handle(&mut self) -> SecretKeyHandle {
        SecretKeyHandle { secret: std::mem::take(&mut self.secret) }
    }
}
impl Drop for Keypair {
    fn drop(&mut self) { self.secret.zeroize(); }
}

#[wasm_bindgen]
pub fn keypair() -> Result<Keypair, JsError> {
    let kp = qtala_core::keypair().map_err(|e| JsError::new(&e.to_string()))?;
    Ok(Keypair { public: kp.public.clone(), secret: kp.secret.clone() })
}
/// Generate a keypair for a difficulty level: "lite", "compact", "balanced", or "max" (default).
/// "lite" is X25519 only and is NOT quantum-safe.
#[wasm_bindgen]
pub fn keypair_level(level: &str) -> Result<Keypair, JsError> {
    let lvl = qtala_core::Level::parse(level).map_err(|e| JsError::new(&e.to_string()))?;
    let kp = qtala_core::keypair_with_level(lvl).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(Keypair { public: kp.public.clone(), secret: kp.secret.clone() })
}
#[wasm_bindgen]
pub fn encrypt(public: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::encrypt(public, message).map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn encrypt_padded(public: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::encrypt_with_options(public, message,
        qtala_core::EncryptOptions { pad_to_bucket: true })
        .map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn decrypt(secret: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::decrypt(secret, ciphertext).map_err(|e| JsError::new(&e.to_string()))
}
/// Overwrite a JS-owned buffer copy with zeros.
#[wasm_bindgen]
pub fn clear_buffer(buf: &mut [u8]) { qtala_core::clear_buffer(buf); }

#[wasm_bindgen]
pub struct IdentityKeypair { public: Vec<u8>, secret: Vec<u8> }
#[wasm_bindgen]
impl IdentityKeypair {
    #[wasm_bindgen(getter)] pub fn public(&self) -> Vec<u8> { self.public.clone() }
    #[wasm_bindgen(getter)] pub fn secret(&self) -> Vec<u8> { self.secret.clone() }
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        qtala_core::sign(&self.secret, message).map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn clear(&mut self) { self.secret.zeroize(); }
}
impl Drop for IdentityKeypair {
    fn drop(&mut self) { self.secret.zeroize(); }
}
#[wasm_bindgen]
pub fn identity_keypair() -> Result<IdentityKeypair, JsError> {
    let kp = qtala_core::identity_keypair().map_err(|e| JsError::new(&e.to_string()))?;
    Ok(IdentityKeypair { public: kp.public.clone(), secret: kp.secret.clone() })
}
#[wasm_bindgen]
pub fn sign(identity_secret: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::sign(identity_secret, message).map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn verify(identity_public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), JsError> {
    qtala_core::verify(identity_public, message, signature)
        .map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn encrypt_authenticated(recipient_public: &[u8], sender_identity_secret: &[u8],
    message: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::encrypt_authenticated(recipient_public, sender_identity_secret, message)
        .map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn decrypt_authenticated(recipient_secret: &[u8], recipient_public: &[u8],
    sender_identity_public: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::decrypt_authenticated(
        recipient_secret, recipient_public, sender_identity_public, ciphertext)
        .map_err(|e| JsError::new(&e.to_string()))
}

/// Forward-secret session (per-message ratchet, in-order only).
#[wasm_bindgen]
pub struct Session { inner: qtala_core::Session }
#[wasm_bindgen]
impl Session {
    pub fn send(&mut self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.send(message).map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.recv(ciphertext).map_err(|e| JsError::new(&e.to_string()))
    }
    #[wasm_bindgen(getter)] pub fn epoch(&self) -> u64 { self.inner.epoch() }
    pub fn rekey_offer(&mut self) -> Result<Vec<u8>, JsError> {
        self.inner.rekey_offer().map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv_rekey_offer(&mut self, wire: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner.recv_rekey_offer(wire).map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv_rekey_response(&mut self, wire: &[u8]) -> Result<(), JsError> {
        self.inner.recv_rekey_response(wire).map_err(|e| JsError::new(&e.to_string()))
    }
}
#[wasm_bindgen]
pub struct InitiatedSession { session: Option<Session>, handshake: Vec<u8> }
#[wasm_bindgen]
impl InitiatedSession {
    #[wasm_bindgen(getter)] pub fn handshake(&self) -> Vec<u8> { self.handshake.clone() }
    pub fn take_session(&mut self) -> Result<Session, JsError> {
        self.session.take().ok_or_else(|| JsError::new("session already taken"))
    }
}
#[wasm_bindgen]
pub fn session_initiate(recipient_public: &[u8]) -> Result<InitiatedSession, JsError> {
    let (s, hs) = qtala_core::Session::initiate(recipient_public)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(InitiatedSession { session: Some(Session { inner: s }), handshake: hs })
}
#[wasm_bindgen]
pub fn session_accept(recipient_secret: &[u8], handshake: &[u8]) -> Result<Session, JsError> {
    let s = qtala_core::Session::accept(recipient_secret, handshake)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(Session { inner: s })
}

#[wasm_bindgen]
pub fn import_secret_handle(secret: &[u8]) -> SecretKeyHandle {
    SecretKeyHandle { secret: secret.to_vec() }
}
#[wasm_bindgen]
pub fn keypair_with_suite(suite: u8) -> Result<Keypair, JsError> {
    let kp = qtala_core::keypair_with_suite(suite).map_err(|e| JsError::new(&e.to_string()))?;
    Ok(Keypair { public: kp.public.clone(), secret: kp.secret.clone() })
}
#[wasm_bindgen]
pub fn encrypt_with_context(public: &[u8], context: &[u8], message: &[u8])
    -> Result<Vec<u8>, JsError> {
    qtala_core::encrypt_with_context(public, context, message)
        .map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn decrypt_with_context(secret: &[u8], context: &[u8], ciphertext: &[u8])
    -> Result<Vec<u8>, JsError> {
    qtala_core::decrypt_with_context(secret, context, ciphertext)
        .map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn fingerprint(public: &[u8]) -> Vec<u8> { qtala_core::fingerprint(public).to_vec() }

#[wasm_bindgen]
pub fn wrap_secret(secret: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::wrap_secret(secret, passphrase).map_err(|e| JsError::new(&e.to_string()))
}
#[wasm_bindgen]
pub fn unwrap_secret(wrapped: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::unwrap_secret(wrapped, passphrase).map_err(|e| JsError::new(&e.to_string()))
}
/// Opaque cached public-key handle (`pk_hash` + parsed KEM keys).
/// Eliminates repeated 1 MB SHA-512 hashing and 1 MB McEliece copy on encrypt().
#[wasm_bindgen]
pub struct PublicKeyHandle {
    inner: qtala_core::PublicKeyHandle,
}
#[wasm_bindgen]
impl PublicKeyHandle {
    pub fn from_bytes(public_key: &[u8]) -> Result<PublicKeyHandle, JsError> {
        let inner = qtala_core::PublicKeyHandle::from_bytes(public_key)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(PublicKeyHandle { inner })
    }
    #[wasm_bindgen(getter)]
    pub fn level(&self) -> String {
        self.inner.level().as_str().to_string()
    }
    pub fn fingerprint(&self) -> Vec<u8> {
        self.inner.pk_hash().to_vec()
    }
    pub fn encrypt(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .encrypt(message)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn encrypt_padded(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .encrypt_with_options(
                message,
                qtala_core::EncryptOptions {
                    pad_to_bucket: true,
                },
            )
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn encrypt_with_context(&self, context: &[u8], message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .encrypt_with_context(context, message)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn encrypt_authenticated(
        &self,
        sender: &IdentityHandle,
        message: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.inner
            .encrypt_authenticated_with_handle(&sender.inner, message)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn session_initiate(&self) -> Result<InitiatedSession, JsError> {
        let (s, hs) = self
            .inner
            .session_initiate()
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(InitiatedSession {
            session: Some(Session { inner: s }),
            handshake: hs,
        })
    }
    pub fn session_initiate_with_suite(
        &self,
        session_suite: u8,
    ) -> Result<InitiatedSession, JsError> {
        let (s, hs) = self
            .inner
            .session_initiate_with_session_suite(session_suite)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(InitiatedSession {
            session: Some(Session { inner: s }),
            handshake: hs,
        })
    }
}

/// Opaque expanded identity signing handle (ML-DSA-87 + Ed25519).
/// Zeroized on drop.
#[wasm_bindgen]
pub struct IdentityHandle {
    inner: qtala_core::IdentityHandle,
}
#[wasm_bindgen]
impl IdentityHandle {
    pub fn from_secret(identity_secret: &[u8]) -> Result<IdentityHandle, JsError> {
        let inner = qtala_core::IdentityHandle::from_secret(identity_secret)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(IdentityHandle { inner })
    }
    #[wasm_bindgen(getter)]
    pub fn public_bytes(&self) -> Vec<u8> {
        self.inner.public_bytes().to_vec()
    }
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .sign(message)
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

/// Opaque cached identity verifying handle (ML-DSA-87 + Ed25519).
#[wasm_bindgen]
pub struct IdentityPublicHandle {
    inner: qtala_core::IdentityPublicHandle,
}
#[wasm_bindgen]
impl IdentityPublicHandle {
    pub fn from_bytes(identity_public: &[u8]) -> Result<IdentityPublicHandle, JsError> {
        let inner = qtala_core::IdentityPublicHandle::from_bytes(identity_public)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(IdentityPublicHandle { inner })
    }
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), JsError> {
        self.inner
            .verify(message, signature)
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

/// Opt-in precomputed X25519 ephemeral pool for `lite` ONLY (NOT quantum-safe).
/// Pool leak loses forward secrecy for pooled messages. Single-use + zeroized.
#[wasm_bindgen]
pub struct LiteEphemeralPool {
    inner: qtala_core::LiteEphemeralPool,
}
#[wasm_bindgen]
impl LiteEphemeralPool {
    pub fn create(recipient: &PublicKeyHandle, count: u32) -> Result<LiteEphemeralPool, JsError> {
        let inner = qtala_core::LiteEphemeralPool::new(&recipient.inner, count as usize)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(LiteEphemeralPool { inner })
    }
    #[wasm_bindgen(getter)]
    pub fn remaining(&self) -> u32 {
        self.inner.remaining() as u32
    }
    pub fn encrypt(&mut self, message: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .encrypt(message)
            .map_err(|e| JsError::new(&e.to_string()))
    }
}

#[wasm_bindgen]
pub fn session_initiate_with_suite(
    recipient_public: &[u8],
    session_suite: u8,
) -> Result<InitiatedSession, JsError> {
    let (s, hs) = qtala_core::Session::initiate_with_session_suite(recipient_public, session_suite)
        .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(InitiatedSession {
        session: Some(Session { inner: s }),
        handshake: hs,
    })
}

#[wasm_bindgen]
pub fn upgrade_secret_blob(secret: &[u8]) -> Result<Vec<u8>, JsError> {
    qtala_core::upgrade_secret_blob(secret).map_err(|e| JsError::new(&e.to_string()))
}

/// Mutually identity-authenticated forward-secret session (ML-DSA-87 + Ed25519
/// handshake, per-message HKDF ratchet, bounded out-of-order window, fast
/// DH/KEM rekey, and mandatory periodic full re-handshake).
#[wasm_bindgen]
pub struct AuthSession {
    inner: qtala_core::AuthSession,
}

#[wasm_bindgen]
impl AuthSession {
    pub fn finish_accept(&mut self, accept_wire: &[u8]) -> Result<(), JsError> {
        self.inner
            .finish_accept(accept_wire)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn send(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .send(plaintext)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv(&mut self, wire: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .recv(wire)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn fast_rekey_offer(&mut self) -> Result<Vec<u8>, JsError> {
        self.inner
            .fast_rekey_offer()
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv_fast_rekey_offer(&mut self, offer: &[u8]) -> Result<Vec<u8>, JsError> {
        self.inner
            .recv_fast_rekey_offer(offer)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv_fast_rekey_response(&mut self, offer: &[u8], resp: &[u8]) -> Result<(), JsError> {
        self.inner
            .recv_fast_rekey_response(offer, resp)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn full_rehandshake_offer(&mut self, local_id: &IdentityHandle) -> Result<Vec<u8>, JsError> {
        self.inner
            .full_rehandshake_offer(&local_id.inner)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv_full_rehandshake_offer(
        &mut self,
        local_id: &IdentityHandle,
        offer: &[u8],
    ) -> Result<Vec<u8>, JsError> {
        self.inner
            .recv_full_rehandshake_offer(&local_id.inner, offer)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    pub fn recv_full_rehandshake_response(&mut self, resp: &[u8]) -> Result<(), JsError> {
        self.inner
            .recv_full_rehandshake_response(resp)
            .map_err(|e| JsError::new(&e.to_string()))
    }
    #[wasm_bindgen(getter)]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }
    #[wasm_bindgen(getter)]
    pub fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }
    #[wasm_bindgen(getter)]
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    #[wasm_bindgen(getter)]
    pub fn needs_reauth(&self) -> bool {
        self.inner.needs_reauth()
    }
    #[wasm_bindgen(getter)]
    pub fn transcript_hash(&self) -> Vec<u8> {
        self.inner.transcript_hash().to_vec()
    }
    pub fn set_clock_secs(&mut self, now_secs: u64) {
        self.inner.set_clock_secs(now_secs);
    }
    pub fn close(&mut self) {
        self.inner.close();
    }
}

#[wasm_bindgen]
pub struct InitiatedAuthSession {
    session: Option<AuthSession>,
    handshake: Vec<u8>,
}

#[wasm_bindgen]
impl InitiatedAuthSession {
    #[wasm_bindgen(getter)]
    pub fn handshake(&self) -> Vec<u8> {
        self.handshake.clone()
    }
    pub fn take_session(&mut self) -> Result<AuthSession, JsError> {
        self.session
            .take()
            .ok_or_else(|| JsError::new("auth session already taken"))
    }
}

#[wasm_bindgen]
pub struct AcceptedAuthSession {
    session: Option<AuthSession>,
    accept_wire: Vec<u8>,
}

#[wasm_bindgen]
impl AcceptedAuthSession {
    #[wasm_bindgen(getter)]
    pub fn accept_wire(&self) -> Vec<u8> {
        self.accept_wire.clone()
    }
    pub fn take_session(&mut self) -> Result<AuthSession, JsError> {
        self.session
            .take()
            .ok_or_else(|| JsError::new("auth session already taken"))
    }
}

#[wasm_bindgen]
pub fn auth_session_initiate(
    recipient_public: &[u8],
    local_id: &IdentityHandle,
    expected_peer_id_public: &[u8],
    max_messages_before_reauth: u64,
    max_age_secs: u64,
) -> Result<InitiatedAuthSession, JsError> {
    let policy = qtala_core::RekeyPolicy {
        max_messages_before_reauth,
        max_age_secs,
    };
    let (s, handshake) = qtala_core::AuthSession::initiate(
        recipient_public,
        &local_id.inner,
        expected_peer_id_public,
        policy,
    )
    .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(InitiatedAuthSession {
        session: Some(AuthSession { inner: s }),
        handshake,
    })
}

#[wasm_bindgen]
pub fn auth_session_accept(
    recipient_secret: &[u8],
    local_id: &IdentityHandle,
    expected_peer_id_public: &[u8],
    init_wire: &[u8],
    max_messages_before_reauth: u64,
    max_age_secs: u64,
) -> Result<AcceptedAuthSession, JsError> {
    let policy = qtala_core::RekeyPolicy {
        max_messages_before_reauth,
        max_age_secs,
    };
    let (s, accept_wire) = qtala_core::AuthSession::accept(
        recipient_secret,
        &local_id.inner,
        expected_peer_id_public,
        init_wire,
        policy,
    )
    .map_err(|e| JsError::new(&e.to_string()))?;
    Ok(AcceptedAuthSession {
        session: Some(AuthSession { inner: s }),
        accept_wire,
    })
}
