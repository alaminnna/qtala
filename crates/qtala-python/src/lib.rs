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
#[pymodule]
fn qtala(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<SecretKey>()?;
    m.add_class::<Session>()?;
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
