use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use zeroize::Zeroize;

/// Opaque secret-key handle; zeroized on close()/drop.
#[pyclass]
struct SecretKey { secret: Vec<u8> }
#[pymethods]
impl SecretKey {
    fn decrypt(&self, py: Python<'_>, ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
        let pt = qtala_core::decrypt(&self.secret, ciphertext)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &pt).unbind())
    }
    fn decrypt_with_context(&self, py: Python<'_>, context: &[u8], ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
        let pt = qtala_core::decrypt_with_context(&self.secret, context, ciphertext)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &pt).unbind())
    }
    fn decrypt_with_min_level(&self, py: Python<'_>, ciphertext: &[u8], min_level: &str) -> PyResult<Py<PyBytes>> {
        let lvl = qtala_core::Level::parse(min_level).map_err(|e| PyValueError::new_err(e.to_string()))?;
        let pt = qtala_core::decrypt_with_min_level(&self.secret, ciphertext, lvl)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &pt).unbind())
    }
    fn decrypt_authenticated(&self, py: Python<'_>, recipient_public: &[u8],
        sender_identity_public: &[u8], ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
        let pt = qtala_core::decrypt_authenticated(&self.secret, recipient_public, sender_identity_public, ciphertext)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &pt).unbind())
    }
    fn session_accept(&self, handshake: &[u8]) -> PyResult<Session> {
        let s = qtala_core::Session::accept(&self.secret, handshake)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Session { inner: s })
    }
    /// DEPRECATED for runtime use: prefer handle methods so secret bytes stay in Rust memory.
    fn export_secret(&self, py: Python<'_>) -> Py<PyBytes> {
        PyBytes::new(py, &self.secret).unbind()
    }
    fn close(&mut self) { self.secret.zeroize(); }
    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> { slf }
    fn __exit__(&mut self, _a: Py<PyAny>, _b: Py<PyAny>, _c: Py<PyAny>) { self.close(); }
}
impl Drop for SecretKey {
    fn drop(&mut self) { self.secret.zeroize(); }
}

#[pyfunction]
fn keypair(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let kp = qtala_core::keypair().map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &kp.public).unbind(), PyBytes::new(py, &kp.secret).unbind()))
}
#[pyfunction]
fn keypair_level(py: Python<'_>, level: &str) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let lvl = qtala_core::Level::parse(level).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let kp = qtala_core::keypair_with_level(lvl).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &kp.public).unbind(), PyBytes::new(py, &kp.secret).unbind()))
}
#[pyfunction]
fn keypair_handle(py: Python<'_>) -> PyResult<(Py<PyBytes>, SecretKey)> {
    let kp = qtala_core::keypair().map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &kp.public).unbind(), SecretKey { secret: kp.secret.clone() }))
}
#[pyfunction]
fn encrypt(py: Python<'_>, public: &[u8], message: &[u8]) -> PyResult<Py<PyBytes>> {
    let ct = qtala_core::encrypt(public, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &ct).unbind())
}
#[pyfunction]
fn encrypt_padded(py: Python<'_>, public: &[u8], message: &[u8]) -> PyResult<Py<PyBytes>> {
    let ct = qtala_core::encrypt_with_options(public, message,
        qtala_core::EncryptOptions { pad_to_bucket: true })
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &ct).unbind())
}
#[pyfunction]
fn decrypt(py: Python<'_>, secret: &[u8], ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
    let pt = qtala_core::decrypt(secret, ciphertext)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &pt).unbind())
}
#[pyfunction]
fn clear_buffer(buf: &Bound<'_, PyAny>) -> PyResult<()> {
    // Works on bytearray/memoryview-like writable buffers via buffer protocol
    let view = buf.extract::<pyo3::buffer::PyBuffer<u8>>()?;
    if view.readonly() { return Err(PyValueError::new_err("buffer is read-only")); }
    // AUDIT H1: non-contiguous/strided views must be rejected, else
    // buf_ptr+item_count writes past the allocation (heap corruption).
    if !view.is_c_contiguous() {
        return Err(PyValueError::new_err("buffer must be C-contiguous"));
    }
    let slice = unsafe { std::slice::from_raw_parts_mut(view.buf_ptr() as *mut u8, view.item_count()) };
    qtala_core::clear_buffer(slice);
    Ok(())
}

#[pyfunction]
fn identity_keypair(py: Python<'_>) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let kp = qtala_core::identity_keypair().map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &kp.public).unbind(), PyBytes::new(py, &kp.secret).unbind()))
}
#[pyfunction]
fn sign(py: Python<'_>, identity_secret: &[u8], message: &[u8]) -> PyResult<Py<PyBytes>> {
    let sig = qtala_core::sign(identity_secret, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &sig).unbind())
}
#[pyfunction]
fn verify(identity_public: &[u8], message: &[u8], signature: &[u8]) -> PyResult<()> {
    qtala_core::verify(identity_public, message, signature)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}
#[pyfunction]
fn encrypt_authenticated(py: Python<'_>, recipient_public: &[u8],
    sender_identity_secret: &[u8], message: &[u8]) -> PyResult<Py<PyBytes>> {
    let ct = qtala_core::encrypt_authenticated(recipient_public, sender_identity_secret, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &ct).unbind())
}
#[pyfunction]
fn decrypt_authenticated(py: Python<'_>, recipient_secret: &[u8], recipient_public: &[u8],
    sender_identity_public: &[u8], ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
    let pt = qtala_core::decrypt_authenticated(
        recipient_secret, recipient_public, sender_identity_public, ciphertext)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &pt).unbind())
}
/// Forward-secret session (per-message ratchet, in-order only).
#[pyclass]
struct Session { inner: qtala_core::Session }
#[pymethods]
impl Session {
    fn send(&mut self, py: Python<'_>, message: &[u8]) -> PyResult<Py<PyBytes>> {
        let ct = self.inner.send(message).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ct).unbind())
    }
    fn recv(&mut self, py: Python<'_>, ciphertext: &[u8]) -> PyResult<Py<PyBytes>> {
        let pt = self.inner.recv(ciphertext).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &pt).unbind())
    }
    #[getter]
    fn epoch(&self) -> u64 { self.inner.epoch() }
    fn rekey_offer(&mut self, py: Python<'_>) -> PyResult<Py<PyBytes>> {
        let w = self.inner.rekey_offer().map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &w).unbind())
    }
    fn recv_rekey_offer(&mut self, py: Python<'_>, wire: &[u8]) -> PyResult<Py<PyBytes>> {
        let w = self.inner.recv_rekey_offer(wire).map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &w).unbind())
    }
    fn recv_rekey_response(&mut self, wire: &[u8]) -> PyResult<()> {
        self.inner.recv_rekey_response(wire).map_err(|e| PyValueError::new_err(e.to_string()))
    }
}
#[pyfunction]
fn session_initiate(py: Python<'_>, recipient_public: &[u8])
    -> PyResult<(Session, Py<PyBytes>)> {
    let (s, hs) = qtala_core::Session::initiate(recipient_public)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((Session { inner: s }, PyBytes::new(py, &hs).unbind()))
}
#[pyfunction]
fn session_accept(recipient_secret: &[u8], handshake: &[u8]) -> PyResult<Session> {
    let s = qtala_core::Session::accept(recipient_secret, handshake)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(Session { inner: s })
}

#[pyfunction]
fn import_secret_handle(secret: &[u8]) -> SecretKey { SecretKey { secret: secret.to_vec() } }
#[pyfunction]
fn keypair_with_suite(py: Python<'_>, suite: u8) -> PyResult<(Py<PyBytes>, Py<PyBytes>)> {
    let kp = qtala_core::keypair_with_suite(suite).map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((PyBytes::new(py, &kp.public).unbind(), PyBytes::new(py, &kp.secret).unbind()))
}
#[pyfunction]
fn encrypt_with_context(py: Python<'_>, public: &[u8], context: &[u8], message: &[u8])
    -> PyResult<Py<PyBytes>> {
    let ct = qtala_core::encrypt_with_context(public, context, message)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &ct).unbind())
}
#[pyfunction]
fn decrypt_with_context(py: Python<'_>, secret: &[u8], context: &[u8], ciphertext: &[u8])
    -> PyResult<Py<PyBytes>> {
    let pt = qtala_core::decrypt_with_context(secret, context, ciphertext)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &pt).unbind())
}
#[pyfunction]
fn fingerprint(py: Python<'_>, public: &[u8]) -> Py<PyBytes> {
    PyBytes::new(py, &qtala_core::fingerprint(public)).unbind()
}
#[pyfunction]
fn wrap_secret(py: Python<'_>, secret: &[u8], passphrase: &[u8]) -> PyResult<Py<PyBytes>> {
    let w = qtala_core::wrap_secret(secret, passphrase)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &w).unbind())
}
#[pyfunction]
fn unwrap_secret(py: Python<'_>, wrapped: &[u8], passphrase: &[u8]) -> PyResult<Py<PyBytes>> {
    let s = qtala_core::unwrap_secret(wrapped, passphrase)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &s).unbind())
}
#[pyfunction]
fn upgrade_secret_blob(py: Python<'_>, secret: &[u8]) -> PyResult<Py<PyBytes>> {
    let s = qtala_core::upgrade_secret_blob(secret)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok(PyBytes::new(py, &s).unbind())
}
/// Opaque cached public-key handle (`pk_hash` + parsed KEM keys).
#[pyclass]
struct PublicKeyHandle {
    inner: qtala_core::PublicKeyHandle,
}
#[pymethods]
impl PublicKeyHandle {
    #[staticmethod]
    fn from_bytes(public_key: &[u8]) -> PyResult<Self> {
        let inner = qtala_core::PublicKeyHandle::from_bytes(public_key)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }
    #[getter]
    fn level(&self) -> &'static str {
        self.inner.level().as_str()
    }
    fn fingerprint(&self, py: Python<'_>) -> Py<PyBytes> {
        PyBytes::new(py, self.inner.pk_hash()).unbind()
    }
    fn encrypt(&self, py: Python<'_>, message: &[u8]) -> PyResult<Py<PyBytes>> {
        let ct = self
            .inner
            .encrypt(message)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ct).unbind())
    }
    fn encrypt_padded(&self, py: Python<'_>, message: &[u8]) -> PyResult<Py<PyBytes>> {
        let ct = self
            .inner
            .encrypt_with_options(
                message,
                qtala_core::EncryptOptions {
                    pad_to_bucket: true,
                },
            )
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ct).unbind())
    }
    fn encrypt_with_context(
        &self,
        py: Python<'_>,
        context: &[u8],
        message: &[u8],
    ) -> PyResult<Py<PyBytes>> {
        let ct = self
            .inner
            .encrypt_with_context(context, message)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ct).unbind())
    }
    fn encrypt_authenticated(
        &self,
        py: Python<'_>,
        sender: &IdentityHandle,
        message: &[u8],
    ) -> PyResult<Py<PyBytes>> {
        let ct = self
            .inner
            .encrypt_authenticated_with_handle(&sender.inner, message)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ct).unbind())
    }
    #[pyo3(signature = (session_suite=None))]
    fn session_initiate(
        &self,
        py: Python<'_>,
        session_suite: Option<u8>,
    ) -> PyResult<(Session, Py<PyBytes>)> {
        let suite = session_suite.unwrap_or(qtala_core::SESSION_SUITE_AES);
        let (s, hs) = self
            .inner
            .session_initiate_with_session_suite(suite)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok((Session { inner: s }, PyBytes::new(py, &hs).unbind()))
    }
}

/// Opaque expanded identity signing handle (ML-DSA-87 + Ed25519). Zeroized on drop.
#[pyclass]
struct IdentityHandle {
    inner: qtala_core::IdentityHandle,
}
#[pymethods]
impl IdentityHandle {
    #[staticmethod]
    fn from_secret(identity_secret: &[u8]) -> PyResult<Self> {
        let inner = qtala_core::IdentityHandle::from_secret(identity_secret)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }
    #[getter]
    fn public_bytes(&self, py: Python<'_>) -> Py<PyBytes> {
        PyBytes::new(py, self.inner.public_bytes()).unbind()
    }
    fn sign(&self, py: Python<'_>, message: &[u8]) -> PyResult<Py<PyBytes>> {
        let sig = self
            .inner
            .sign(message)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &sig).unbind())
    }
}

/// Opaque cached identity verifying handle (ML-DSA-87 + Ed25519).
#[pyclass]
struct IdentityPublicHandle {
    inner: qtala_core::IdentityPublicHandle,
}
#[pymethods]
impl IdentityPublicHandle {
    #[staticmethod]
    fn from_bytes(identity_public: &[u8]) -> PyResult<Self> {
        let inner = qtala_core::IdentityPublicHandle::from_bytes(identity_public)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> PyResult<()> {
        self.inner
            .verify(message, signature)
            .map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

/// Opt-in precomputed X25519 ephemeral pool for `lite` ONLY (NOT quantum-safe).
/// Pool leak loses forward secrecy for pooled messages. Single-use + zeroized.
#[pyclass]
struct LiteEphemeralPool {
    inner: qtala_core::LiteEphemeralPool,
}
#[pymethods]
impl LiteEphemeralPool {
    #[staticmethod]
    fn create(recipient: &PublicKeyHandle, count: usize) -> PyResult<Self> {
        let inner = qtala_core::LiteEphemeralPool::new(&recipient.inner, count)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(Self { inner })
    }
    #[getter]
    fn remaining(&self) -> usize {
        self.inner.remaining()
    }
    fn encrypt(&mut self, py: Python<'_>, message: &[u8]) -> PyResult<Py<PyBytes>> {
        let ct = self
            .inner
            .encrypt(message)
            .map_err(|e| PyValueError::new_err(e.to_string()))?;
        Ok(PyBytes::new(py, &ct).unbind())
    }
}

#[pyfunction]
fn session_initiate_with_suite(
    py: Python<'_>,
    recipient_public: &[u8],
    session_suite: u8,
) -> PyResult<(Session, Py<PyBytes>)> {
    let (s, hs) = qtala_core::Session::initiate_with_session_suite(recipient_public, session_suite)
        .map_err(|e| PyValueError::new_err(e.to_string()))?;
    Ok((Session { inner: s }, PyBytes::new(py, &hs).unbind()))
}

#[pymodule]
fn qtala(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SecretKey>()?;
    m.add_class::<PublicKeyHandle>()?;
    m.add_class::<IdentityHandle>()?;
    m.add_class::<IdentityPublicHandle>()?;
    m.add_class::<LiteEphemeralPool>()?;
    m.add_class::<Session>()?;
    m.add("SESSION_AES_SHA512", qtala_core::SESSION_SUITE_AES)?;
    m.add("SESSION_CHACHA_SHA512", qtala_core::SESSION_SUITE_CHACHA)?;
    m.add("SESSION_AES_SHA256", qtala_core::SESSION_SUITE_AES_SHA256)?;
    m.add(
        "SESSION_CHACHA_SHA256",
        qtala_core::SESSION_SUITE_CHACHA_SHA256,
    )?;
    m.add_function(wrap_pyfunction!(keypair, m)?)?;
    m.add_function(wrap_pyfunction!(keypair_level, m)?)?;
    m.add_function(wrap_pyfunction!(keypair_handle, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_padded, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt, m)?)?;
    m.add_function(wrap_pyfunction!(clear_buffer, m)?)?;
        m.add_function(wrap_pyfunction!(identity_keypair, m)?)?;
    m.add_function(wrap_pyfunction!(sign, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_authenticated, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_authenticated, m)?)?;
    m.add_function(wrap_pyfunction!(session_initiate, m)?)?;
    m.add_function(wrap_pyfunction!(session_initiate_with_suite, m)?)?;
    m.add_function(wrap_pyfunction!(session_accept, m)?)?;
        m.add_function(wrap_pyfunction!(import_secret_handle, m)?)?;
    m.add_function(wrap_pyfunction!(keypair_with_suite, m)?)?;
    m.add_function(wrap_pyfunction!(encrypt_with_context, m)?)?;
    m.add_function(wrap_pyfunction!(decrypt_with_context, m)?)?;
    m.add_function(wrap_pyfunction!(fingerprint, m)?)?;
    m.add_function(wrap_pyfunction!(wrap_secret, m)?)?;
    m.add_function(wrap_pyfunction!(unwrap_secret, m)?)?;
    m.add_function(wrap_pyfunction!(upgrade_secret_blob, m)?)?;
    Ok(())
}
