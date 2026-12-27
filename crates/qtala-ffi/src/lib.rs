//! C FFI bindings for QTala using opaque, zeroize-on-drop handles.
//!
//! All returned byte buffers must be freed with `qtala_buffer_free` (or
//! `qtala_buffer_free_zeroize` for secret blobs and plaintexts).

use qtala_core::{
    identity_keypair, keypair_with_level, Error, IdentityHandle, IdentityPublicHandle, Level,
    PublicKeyHandle, SecretKeyHandle, Session,
};
use std::slice;
use zeroize::Zeroize;

pub const QTALA_OK: i32 = 0;
pub const QTALA_ERR_NULL: i32 = 1;
pub const QTALA_ERR_INVALID_FORMAT: i32 = 2;
pub const QTALA_ERR_UNSUPPORTED_VERSION: i32 = 3;
pub const QTALA_ERR_UNSUPPORTED_SUITE: i32 = 4;
pub const QTALA_ERR_INVALID_KEY: i32 = 5;
pub const QTALA_ERR_DECRYPTION_FAILED: i32 = 6;
pub const QTALA_ERR_RANDOM_FAILED: i32 = 7;

pub const QTALA_LEVEL_LITE: u8 = 0;
pub const QTALA_LEVEL_COMPACT: u8 = 1;
pub const QTALA_LEVEL_BALANCED: u8 = 2;
pub const QTALA_LEVEL_MAX: u8 = 3;

fn map_err(e: Error) -> i32 {
    match e {
        Error::InvalidFormat => QTALA_ERR_INVALID_FORMAT,
        Error::UnsupportedVersion => QTALA_ERR_UNSUPPORTED_VERSION,
        Error::UnsupportedSuite => QTALA_ERR_UNSUPPORTED_SUITE,
        Error::InvalidKey => QTALA_ERR_INVALID_KEY,
        Error::DecryptionFailed => QTALA_ERR_DECRYPTION_FAILED,
        Error::RandomFailed => QTALA_ERR_RANDOM_FAILED,
    }
}

fn parse_level(level: u8) -> Result<Level, i32> {
    match level {
        QTALA_LEVEL_LITE => Ok(Level::Lite),
        QTALA_LEVEL_COMPACT => Ok(Level::Compact),
        QTALA_LEVEL_BALANCED => Ok(Level::Balanced),
        QTALA_LEVEL_MAX => Ok(Level::Max),
        _ => Err(QTALA_ERR_UNSUPPORTED_SUITE),
    }
}

#[repr(C)]
pub struct QtalaBuffer {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
}

impl QtalaBuffer {
    fn from_vec(mut v: Vec<u8>) -> Self {
        let ptr = v.as_mut_ptr();
        let len = v.len();
        let cap = v.capacity();
        std::mem::forget(v);
        Self { ptr, len, cap }
    }
    fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }
}

/// Opaque handle to a parsed QTala public key (cached `pk_hash` + KEM keys).
pub struct QtalaPublicKey(PublicKeyHandle);
/// Opaque handle to an expanded QTala secret key (zeroized on free).
pub struct QtalaSecretKey(SecretKeyHandle);
/// Opaque handle to an expanded QTala identity signing key (zeroized on free).
pub struct QtalaIdentity(IdentityHandle);
/// Opaque handle to a decoded QTala identity verifying key.
pub struct QtalaIdentityPublic(IdentityPublicHandle);
/// Opaque handle to a forward-secret QTala session (zeroized on free).
pub struct QtalaSession(Session);

unsafe fn read_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(QTALA_ERR_NULL);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

/// Free a buffer returned by QTala FFI.
///
/// # Safety
/// `buf` must point to a `QtalaBuffer` populated by this library and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn qtala_buffer_free(buf: *mut QtalaBuffer) {
    if buf.is_null() {
        return;
    }
    let b = &mut *buf;
    if !b.ptr.is_null() && b.cap > 0 {
        drop(Vec::from_raw_parts(b.ptr, b.len, b.cap));
    }
    *b = QtalaBuffer::empty();
}

/// Zeroize and free a buffer containing secret material or plaintext.
///
/// # Safety
/// `buf` must point to a `QtalaBuffer` populated by this library and not yet freed.
#[no_mangle]
pub unsafe extern "C" fn qtala_buffer_free_zeroize(buf: *mut QtalaBuffer) {
    if buf.is_null() {
        return;
    }
    let b = &mut *buf;
    if !b.ptr.is_null() && b.cap > 0 {
        let mut v = Vec::from_raw_parts(b.ptr, b.len, b.cap);
        v.zeroize();
    }
    *b = QtalaBuffer::empty();
}

/// Generate a keypair for `level` (default `QTALA_LEVEL_MAX = 3`).
///
/// # Safety
/// `out_public` and `out_secret` must be valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn qtala_keypair_generate(
    level: u8,
    out_public: *mut QtalaBuffer,
    out_secret: *mut QtalaBuffer,
) -> i32 {
    if out_public.is_null() || out_secret.is_null() {
        return QTALA_ERR_NULL;
    }
    let lvl = match parse_level(level) {
        Ok(l) => l,
        Err(code) => return code,
    };
    match keypair_with_level(lvl) {
        Ok(kp) => {
            *out_public = QtalaBuffer::from_vec(kp.public.clone());
            *out_secret = QtalaBuffer::from_vec(kp.secret.clone());
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Import a public key blob into an opaque cached handle.
///
/// # Safety
/// `pk_ptr` must be valid for `pk_len` bytes; `out_handle` must be writable.
#[no_mangle]
pub unsafe extern "C" fn qtala_public_key_import(
    pk_ptr: *const u8,
    pk_len: usize,
    out_handle: *mut *mut QtalaPublicKey,
) -> i32 {
    if out_handle.is_null() {
        return QTALA_ERR_NULL;
    }
    let pk = match read_slice(pk_ptr, pk_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match PublicKeyHandle::from_bytes(pk) {
        Ok(h) => {
            *out_handle = Box::into_raw(Box::new(QtalaPublicKey(h)));
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Free a `QtalaPublicKey` handle.
///
/// # Safety
/// `handle` must come from `qtala_public_key_import` and not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn qtala_public_key_free(handle: *mut QtalaPublicKey) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Write the cached 64-byte SHA-512 fingerprint of a public key handle.
///
/// # Safety
/// `handle` must be valid; `out_64` must be writable for 64 bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_public_key_fingerprint(
    handle: *const QtalaPublicKey,
    out_64: *mut u8,
) -> i32 {
    if handle.is_null() || out_64.is_null() {
        return QTALA_ERR_NULL;
    }
    let fp = (*handle).0.pk_hash();
    std::ptr::copy_nonoverlapping(fp.as_ptr(), out_64, 64);
    QTALA_OK
}

/// Import a secret key blob into an opaque expanded handle (zeroized on free).
///
/// # Safety
/// `sk_ptr` must be valid for `sk_len` bytes; `out_handle` must be writable.
#[no_mangle]
pub unsafe extern "C" fn qtala_secret_key_import(
    sk_ptr: *const u8,
    sk_len: usize,
    out_handle: *mut *mut QtalaSecretKey,
) -> i32 {
    if out_handle.is_null() {
        return QTALA_ERR_NULL;
    }
    let sk = match read_slice(sk_ptr, sk_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match SecretKeyHandle::from_bytes(sk) {
        Ok(h) => {
            *out_handle = Box::into_raw(Box::new(QtalaSecretKey(h)));
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Zeroize and free a `QtalaSecretKey` handle.
///
/// # Safety
/// `handle` must come from `qtala_secret_key_import` and not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn qtala_secret_key_free(handle: *mut QtalaSecretKey) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Encrypt a message using a cached `QtalaPublicKey` handle.
///
/// # Safety
/// `pk` and `out_ct` must be valid pointers; `msg_ptr` valid for `msg_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_encrypt(
    pk: *const QtalaPublicKey,
    msg_ptr: *const u8,
    msg_len: usize,
    out_ct: *mut QtalaBuffer,
) -> i32 {
    if pk.is_null() || out_ct.is_null() {
        return QTALA_ERR_NULL;
    }
    let msg = match read_slice(msg_ptr, msg_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*pk).0.encrypt(msg) {
        Ok(ct) => {
            *out_ct = QtalaBuffer::from_vec(ct);
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Decrypt a ciphertext using an expanded `QtalaSecretKey` handle.
///
/// # Safety
/// `sk` and `out_pt` must be valid pointers; `ct_ptr` valid for `ct_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_decrypt(
    sk: *const QtalaSecretKey,
    ct_ptr: *const u8,
    ct_len: usize,
    out_pt: *mut QtalaBuffer,
) -> i32 {
    if sk.is_null() || out_pt.is_null() {
        return QTALA_ERR_NULL;
    }
    let ct = match read_slice(ct_ptr, ct_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*sk).0.decrypt(ct) {
        Ok(pt) => {
            *out_pt = QtalaBuffer::from_vec(pt);
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Generate a hybrid identity keypair (ML-DSA-87 + Ed25519).
///
/// # Safety
/// `out_public` and `out_secret` must be valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn qtala_identity_generate(
    out_public: *mut QtalaBuffer,
    out_secret: *mut QtalaBuffer,
) -> i32 {
    if out_public.is_null() || out_secret.is_null() {
        return QTALA_ERR_NULL;
    }
    match identity_keypair() {
        Ok(kp) => {
            *out_public = QtalaBuffer::from_vec(kp.public.clone());
            *out_secret = QtalaBuffer::from_vec(kp.secret.clone());
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Import an identity secret key into an opaque expanded signing handle.
///
/// # Safety
/// `sk_ptr` valid for `sk_len` bytes; `out_handle` writable.
#[no_mangle]
pub unsafe extern "C" fn qtala_identity_import(
    sk_ptr: *const u8,
    sk_len: usize,
    out_handle: *mut *mut QtalaIdentity,
) -> i32 {
    if out_handle.is_null() {
        return QTALA_ERR_NULL;
    }
    let sk = match read_slice(sk_ptr, sk_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match IdentityHandle::from_secret(sk) {
        Ok(h) => {
            *out_handle = Box::into_raw(Box::new(QtalaIdentity(h)));
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Zeroize and free a `QtalaIdentity` handle.
///
/// # Safety
/// `handle` must come from `qtala_identity_import` and not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn qtala_identity_free(handle: *mut QtalaIdentity) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Import an identity public key into an opaque verifying handle.
///
/// # Safety
/// `pk_ptr` valid for `pk_len` bytes; `out_handle` writable.
#[no_mangle]
pub unsafe extern "C" fn qtala_identity_public_import(
    pk_ptr: *const u8,
    pk_len: usize,
    out_handle: *mut *mut QtalaIdentityPublic,
) -> i32 {
    if out_handle.is_null() {
        return QTALA_ERR_NULL;
    }
    let pk = match read_slice(pk_ptr, pk_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match IdentityPublicHandle::from_bytes(pk) {
        Ok(h) => {
            *out_handle = Box::into_raw(Box::new(QtalaIdentityPublic(h)));
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Free a `QtalaIdentityPublic` handle.
///
/// # Safety
/// `handle` must come from `qtala_identity_public_import` and not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn qtala_identity_public_free(handle: *mut QtalaIdentityPublic) {
    if !handle.is_null() {
        drop(Box::from_raw(handle));
    }
}

/// Sign a message using an expanded `QtalaIdentity` handle.
///
/// # Safety
/// `id` and `out_sig` must be valid; `msg_ptr` valid for `msg_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_sign(
    id: *const QtalaIdentity,
    msg_ptr: *const u8,
    msg_len: usize,
    out_sig: *mut QtalaBuffer,
) -> i32 {
    if id.is_null() || out_sig.is_null() {
        return QTALA_ERR_NULL;
    }
    let msg = match read_slice(msg_ptr, msg_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*id).0.sign(msg) {
        Ok(sig) => {
            *out_sig = QtalaBuffer::from_vec(sig);
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Verify a hybrid signature using a cached `QtalaIdentityPublic` handle.
///
/// # Safety
/// `id_pub` valid; `msg_ptr`/`sig_ptr` valid for their respective lengths.
#[no_mangle]
pub unsafe extern "C" fn qtala_verify(
    id_pub: *const QtalaIdentityPublic,
    msg_ptr: *const u8,
    msg_len: usize,
    sig_ptr: *const u8,
    sig_len: usize,
) -> i32 {
    if id_pub.is_null() {
        return QTALA_ERR_NULL;
    }
    let msg = match read_slice(msg_ptr, msg_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let sig = match read_slice(sig_ptr, sig_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*id_pub).0.verify(msg, sig) {
        Ok(()) => QTALA_OK,
        Err(e) => map_err(e),
    }
}

/// Initiate a forward-secret session (suite: `0x11`..=`0x14`).
///
/// # Safety
/// `pk`, `out_session`, and `out_handshake` must be valid writable pointers.
#[no_mangle]
pub unsafe extern "C" fn qtala_session_initiate(
    pk: *const QtalaPublicKey,
    session_suite: u8,
    out_session: *mut *mut QtalaSession,
    out_handshake: *mut QtalaBuffer,
) -> i32 {
    if pk.is_null() || out_session.is_null() || out_handshake.is_null() {
        return QTALA_ERR_NULL;
    }
    match (*pk).0.session_initiate_with_session_suite(session_suite) {
        Ok((s, hs)) => {
            *out_session = Box::into_raw(Box::new(QtalaSession(s)));
            *out_handshake = QtalaBuffer::from_vec(hs);
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Accept a session handshake using a `QtalaSecretKey` handle.
///
/// # Safety
/// `sk` and `out_session` must be valid; `hs_ptr` valid for `hs_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_session_accept(
    sk: *const QtalaSecretKey,
    hs_ptr: *const u8,
    hs_len: usize,
    out_session: *mut *mut QtalaSession,
) -> i32 {
    if sk.is_null() || out_session.is_null() {
        return QTALA_ERR_NULL;
    }
    let hs = match read_slice(hs_ptr, hs_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*sk).0.session_accept(hs) {
        Ok(s) => {
            *out_session = Box::into_raw(Box::new(QtalaSession(s)));
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Send a message over a session.
///
/// # Safety
/// `session` and `out_ct` must be valid; `msg_ptr` valid for `msg_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_session_send(
    session: *mut QtalaSession,
    msg_ptr: *const u8,
    msg_len: usize,
    out_ct: *mut QtalaBuffer,
) -> i32 {
    if session.is_null() || out_ct.is_null() {
        return QTALA_ERR_NULL;
    }
    let msg = match read_slice(msg_ptr, msg_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*session).0.send(msg) {
        Ok(ct) => {
            *out_ct = QtalaBuffer::from_vec(ct);
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Receive a message over a session (strictly in-order).
///
/// # Safety
/// `session` and `out_pt` must be valid; `ct_ptr` valid for `ct_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn qtala_session_recv(
    session: *mut QtalaSession,
    ct_ptr: *const u8,
    ct_len: usize,
    out_pt: *mut QtalaBuffer,
) -> i32 {
    if session.is_null() || out_pt.is_null() {
        return QTALA_ERR_NULL;
    }
    let ct = match read_slice(ct_ptr, ct_len) {
        Ok(s) => s,
        Err(code) => return code,
    };
    match (*session).0.recv(ct) {
        Ok(pt) => {
            *out_pt = QtalaBuffer::from_vec(pt);
            QTALA_OK
        }
        Err(e) => map_err(e),
    }
}

/// Zeroize and free a `QtalaSession` handle.
///
/// # Safety
/// `session` must come from `qtala_session_initiate`/`accept` and not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn qtala_session_free(session: *mut QtalaSession) {
    if !session.is_null() {
        drop(Box::from_raw(session));
    }
}
