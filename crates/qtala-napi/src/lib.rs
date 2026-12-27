//! Native Node.js (napi-rs) binding for QTala.
//! Preserves opaque handle semantics: secret material stays in Rust memory
//! and is zeroized on drop.

use napi::bindgen_prelude::*;
use napi_derive::napi;
use qtala_core::{
    identity_keypair as core_id_kp, keypair as core_kp, keypair_with_level, EncryptOptions,
    IdentityHandle as CoreIdentityHandle, IdentityPublicHandle as CoreIdentityPublicHandle, Level,
    LiteEphemeralPool as CoreLitePool, PublicKeyHandle as CorePublicKeyHandle,
    SecretKeyHandle as CoreSecretKeyHandle, Session as CoreSession, SESSION_SUITE_AES,
    SESSION_SUITE_AES_SHA256, SESSION_SUITE_CHACHA, SESSION_SUITE_CHACHA_SHA256,
};
use zeroize::Zeroize;

fn to_napi_err(e: qtala_core::Error) -> Error {
    Error::from_reason(e.to_string())
}

#[napi]
pub struct PublicKeyHandle {
    inner: CorePublicKeyHandle,
}

#[napi]
impl PublicKeyHandle {
    #[napi(factory)]
    pub fn from_bytes(public_key: Buffer) -> Result<Self> {
        let inner = CorePublicKeyHandle::from_bytes(public_key.as_ref()).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    #[napi(getter)]
    pub fn level(&self) -> String {
        self.inner.level().as_str().to_string()
    }

    #[napi]
    pub fn fingerprint(&self) -> Buffer {
        Buffer::from(self.inner.pk_hash().to_vec())
    }

    #[napi]
    pub fn encrypt(&self, message: Buffer) -> Result<Buffer> {
        self.inner
            .encrypt(message.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn encrypt_padded(&self, message: Buffer) -> Result<Buffer> {
        self.inner
            .encrypt_with_options(
                message.as_ref(),
                EncryptOptions {
                    pad_to_bucket: true,
                },
            )
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn encrypt_with_context(&self, context: Buffer, message: Buffer) -> Result<Buffer> {
        self.inner
            .encrypt_with_context(context.as_ref(), message.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn encrypt_authenticated(&self, sender: &IdentityHandle, message: Buffer) -> Result<Buffer> {
        self.inner
            .encrypt_authenticated_with_handle(&sender.inner, message.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn session_initiate(&self, session_suite: Option<u8>) -> Result<InitiatedSession> {
        let suite = session_suite.unwrap_or(SESSION_SUITE_AES);
        let (s, hs) = self
            .inner
            .session_initiate_with_session_suite(suite)
            .map_err(to_napi_err)?;
        Ok(InitiatedSession {
            session: Some(Session { inner: s }),
            handshake: hs,
        })
    }
}

#[napi]
pub struct SecretKeyHandle {
    inner: CoreSecretKeyHandle,
}

#[napi]
impl SecretKeyHandle {
    #[napi(factory)]
    pub fn from_bytes(secret_key: Buffer) -> Result<Self> {
        let inner = CoreSecretKeyHandle::from_bytes(secret_key.as_ref()).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    #[napi(getter)]
    pub fn level(&self) -> String {
        self.inner.level().as_str().to_string()
    }

    #[napi]
    pub fn decrypt(&self, ciphertext: Buffer) -> Result<Buffer> {
        self.inner
            .decrypt(ciphertext.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn decrypt_with_context(&self, context: Buffer, ciphertext: Buffer) -> Result<Buffer> {
        self.inner
            .decrypt_with_context(context.as_ref(), ciphertext.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn decrypt_with_min_level(&self, ciphertext: Buffer, min_level: String) -> Result<Buffer> {
        let lvl = Level::parse(&min_level).map_err(to_napi_err)?;
        self.inner
            .decrypt_with_min_level(ciphertext.as_ref(), lvl)
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn session_accept(&self, handshake: Buffer) -> Result<Session> {
        let inner = self
            .inner
            .session_accept(handshake.as_ref())
            .map_err(to_napi_err)?;
        Ok(Session { inner })
    }
}

#[napi]
pub struct IdentityHandle {
    inner: CoreIdentityHandle,
}

#[napi]
impl IdentityHandle {
    #[napi(factory)]
    pub fn from_secret(identity_secret: Buffer) -> Result<Self> {
        let inner =
            CoreIdentityHandle::from_secret(identity_secret.as_ref()).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    #[napi(getter)]
    pub fn public_bytes(&self) -> Buffer {
        Buffer::from(self.inner.public_bytes().to_vec())
    }

    #[napi]
    pub fn sign(&self, message: Buffer) -> Result<Buffer> {
        self.inner
            .sign(message.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }
}

#[napi]
pub struct IdentityPublicHandle {
    inner: CoreIdentityPublicHandle,
}

#[napi]
impl IdentityPublicHandle {
    #[napi(factory)]
    pub fn from_bytes(identity_public: Buffer) -> Result<Self> {
        let inner =
            CoreIdentityPublicHandle::from_bytes(identity_public.as_ref()).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    #[napi]
    pub fn verify(&self, message: Buffer, signature: Buffer) -> Result<()> {
        self.inner
            .verify(message.as_ref(), signature.as_ref())
            .map_err(to_napi_err)
    }
}

#[napi]
pub struct Session {
    inner: CoreSession,
}

#[napi]
impl Session {
    #[napi]
    pub fn send(&mut self, message: Buffer) -> Result<Buffer> {
        self.inner
            .send(message.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi]
    pub fn recv(&mut self, ciphertext: Buffer) -> Result<Buffer> {
        self.inner
            .recv(ciphertext.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }

    #[napi(getter)]
    pub fn epoch(&self) -> i64 {
        self.inner.epoch() as i64
    }

    #[napi(getter)]
    pub fn suite(&self) -> u8 {
        self.inner.suite()
    }
}

#[napi]
pub struct InitiatedSession {
    session: Option<Session>,
    handshake: Vec<u8>,
}

#[napi]
impl InitiatedSession {
    #[napi(getter)]
    pub fn handshake(&self) -> Buffer {
        Buffer::from(self.handshake.clone())
    }

    #[napi]
    pub fn take_session(&mut self) -> Result<Session> {
        self.session
            .take()
            .ok_or_else(|| Error::from_reason("session already taken"))
    }
}

#[napi]
pub struct LiteEphemeralPool {
    inner: CoreLitePool,
}

#[napi]
impl LiteEphemeralPool {
    #[napi(factory)]
    pub fn create(recipient: &PublicKeyHandle, count: u32) -> Result<Self> {
        let inner = CoreLitePool::new(&recipient.inner, count as usize).map_err(to_napi_err)?;
        Ok(Self { inner })
    }

    #[napi(getter)]
    pub fn remaining(&self) -> u32 {
        self.inner.remaining() as u32
    }

    #[napi]
    pub fn encrypt(&mut self, message: Buffer) -> Result<Buffer> {
        self.inner
            .encrypt(message.as_ref())
            .map(Buffer::from)
            .map_err(to_napi_err)
    }
}

#[napi]
pub struct GeneratedKeypair {
    public: Vec<u8>,
    secret: Vec<u8>,
}

impl Drop for GeneratedKeypair {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

#[napi]
impl GeneratedKeypair {
    #[napi(getter)]
    pub fn public_key(&self) -> Buffer {
        Buffer::from(self.public.clone())
    }

    #[napi]
    pub fn take_public_handle(&self) -> Result<PublicKeyHandle> {
        let inner = CorePublicKeyHandle::from_bytes(&self.public).map_err(to_napi_err)?;
        Ok(PublicKeyHandle { inner })
    }

    #[napi]
    pub fn take_secret_handle(&mut self) -> Result<SecretKeyHandle> {
        let inner = CoreSecretKeyHandle::from_bytes(&self.secret).map_err(to_napi_err)?;
        self.secret.zeroize();
        self.secret.clear();
        Ok(SecretKeyHandle { inner })
    }
}

#[napi]
pub fn keypair(level: Option<String>) -> Result<GeneratedKeypair> {
    let kp = match level {
        Some(s) => {
            let lvl = Level::parse(&s).map_err(to_napi_err)?;
            keypair_with_level(lvl).map_err(to_napi_err)?
        }
        None => core_kp().map_err(to_napi_err)?,
    };
    Ok(GeneratedKeypair {
        public: kp.public.clone(),
        secret: kp.secret.clone(),
    })
}

#[napi]
pub fn identity_keypair() -> Result<IdentityHandle> {
    let kp = core_id_kp().map_err(to_napi_err)?;
    let inner = CoreIdentityHandle::from_secret(&kp.secret).map_err(to_napi_err)?;
    Ok(IdentityHandle { inner })
}

#[napi]
pub const SESSION_AES_SHA512: u8 = SESSION_SUITE_AES;
#[napi]
pub const SESSION_CHACHA_SHA512: u8 = SESSION_SUITE_CHACHA;
#[napi]
pub const SESSION_AES_SHA256: u8 = SESSION_SUITE_AES_SHA256;
#[napi]
pub const SESSION_CHACHA_SHA256: u8 = SESSION_SUITE_CHACHA_SHA256;
