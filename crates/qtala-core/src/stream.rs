//! Chunked streaming AEAD encryption for large files/streams (v0.11.0).
//!
//! Wire format:
//! - Header: `"QTALASTR"` (8B) || version `0x01` (1B) || suite `0x01`/`0x02` (1B)
//!   || chunk_size `u32` LE (4B) || nonce_prefix (4B) || wrapped_key_len `u32` LE (4B)
//!   || QTala sealed-box ciphertext wrapping the 32-byte stream key.
//! - Chunks (0..=N): `chunk_index u64` LE (8B) || `is_final u8` (1B: 0 or 1)
//!   || `ct_len u32` LE (4B) || AEAD(ciphertext || 16B tag).
//!
//! Per-chunk nonce = `nonce_prefix (4B) || chunk_index u64 LE (8B)` (unique per chunk).
//! Per-chunk AAD = `SHA256(header) (32B) || chunk_index u64 LE (8B) || is_final u8 (1B) || chunk_size u32 LE (4B)`.
//!
//! Guarantees (fail-closed):
//! - Detects truncation (EOF before a chunk with `is_final == 1`).
//! - Detects trailing bytes after the final chunk.
//! - Detects reordering, duplication, or omission (`chunk_index` must increment strictly from 0).
//! - Detects chunk tampering or header swap (header hash bound into every chunk AAD).
//! - Zeroizes the stream key on completion or error.

use crate::{decrypt, encrypt, os_random, Error, Result, SUITE_AES_GCM, SUITE_CHACHA};
use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use chacha20poly1305::ChaCha20Poly1305;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use zeroize::Zeroize;

pub const STREAM_MAGIC: &[u8; 8] = b"QTALASTR";
pub const STREAM_VERSION: u8 = 1;
pub const DEFAULT_STREAM_CHUNK_SIZE: usize = 64 * 1024;
pub const MIN_STREAM_CHUNK_SIZE: usize = 1024;
pub const MAX_STREAM_CHUNK_SIZE: usize = 16 * 1024 * 1024;
const MAX_WRAPPED_KEY_LEN: usize = 16 * 1024;

fn aead_encrypt_chunk(
    suite: u8,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>> {
    match suite {
        SUITE_AES_GCM => Aes256Gcm::new(key.into())
            .encrypt(nonce.into(), Payload { msg, aad })
            .map_err(|_| Error::DecryptionFailed),
        SUITE_CHACHA => ChaCha20Poly1305::new(key.into())
            .encrypt(nonce.into(), Payload { msg, aad })
            .map_err(|_| Error::DecryptionFailed),
        _ => Err(Error::UnsupportedSuite),
    }
}

fn aead_decrypt_chunk(
    suite: u8,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>> {
    match suite {
        SUITE_AES_GCM => Aes256Gcm::new(key.into())
            .decrypt(nonce.into(), Payload { msg: ct, aad })
            .map_err(|_| Error::DecryptionFailed),
        SUITE_CHACHA => ChaCha20Poly1305::new(key.into())
            .decrypt(nonce.into(), Payload { msg: ct, aad })
            .map_err(|_| Error::DecryptionFailed),
        _ => Err(Error::UnsupportedSuite),
    }
}

fn chunk_nonce(prefix: &[u8; 4], index: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(prefix);
    n[4..12].copy_from_slice(&index.to_le_bytes());
    n
}

fn chunk_aad(header_hash: &[u8; 32], index: u64, is_final: u8, chunk_size: u32) -> [u8; 45] {
    let mut aad = [0u8; 45];
    aad[..32].copy_from_slice(header_hash);
    aad[32..40].copy_from_slice(&index.to_le_bytes());
    aad[40] = is_final;
    aad[41..45].copy_from_slice(&chunk_size.to_le_bytes());
    aad
}

/// Encrypt a stream from `reader` to `writer` using chunked AEAD.
/// Always wraps the fresh 32-byte stream key under the recipient's QTala public key.
pub fn encrypt_stream<R: Read, W: Write>(
    recipient_public: &[u8],
    reader: &mut R,
    writer: &mut W,
    chunk_size: usize,
) -> Result<u64> {
    if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::InvalidFormat);
    }
    let suite = if recipient_public.len() >= 10 && &recipient_public[..8] == b"QTALAPK1" {
        match crate::levels::Level::from_suite(recipient_public[9]) {
            Some((_, true)) => SUITE_CHACHA,
            Some((_, false)) => SUITE_AES_GCM,
            None => return Err(Error::UnsupportedSuite),
        }
    } else {
        return Err(Error::InvalidFormat);
    };

    let mut stream_key = [0u8; 32];
    os_random(&mut stream_key)?;
    let mut nonce_prefix = [0u8; 4];
    os_random(&mut nonce_prefix)?;

    let wrapped_key = encrypt(recipient_public, &stream_key);
    let wrapped_key = match wrapped_key {
        Ok(wk) => wk,
        Err(e) => {
            stream_key.zeroize();
            return Err(e);
        }
    };

    let mut header = Vec::with_capacity(22 + wrapped_key.len());
    header.extend_from_slice(STREAM_MAGIC);
    header.push(STREAM_VERSION);
    header.push(suite);
    header.extend_from_slice(&(chunk_size as u32).to_le_bytes());
    header.extend_from_slice(&nonce_prefix);
    header.extend_from_slice(&(wrapped_key.len() as u32).to_le_bytes());
    header.extend_from_slice(&wrapped_key);

    let header_hash: [u8; 32] = Sha256::digest(&header).into();
    if writer.write_all(&header).is_err() {
        stream_key.zeroize();
        return Err(Error::InvalidFormat);
    }

    let mut buf = vec![0u8; chunk_size];
    let mut next_buf = vec![0u8; chunk_size];
    let mut index: u64 = 0;
    let mut total_bytes: u64 = 0;

    let read_exact_or_eof = |r: &mut R, dst: &mut [u8]| -> Result<usize> {
        let mut filled = 0;
        while filled < dst.len() {
            match r.read(&mut dst[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(_) => return Err(Error::InvalidFormat),
            }
        }
        Ok(filled)
    };

    let mut cur_len = match read_exact_or_eof(reader, &mut buf) {
        Ok(n) => n,
        Err(e) => {
            stream_key.zeroize();
            buf.zeroize();
            next_buf.zeroize();
            return Err(e);
        }
    };

    loop {
        let next_len = match read_exact_or_eof(reader, &mut next_buf) {
            Ok(n) => n,
            Err(e) => {
                stream_key.zeroize();
                buf.zeroize();
                next_buf.zeroize();
                return Err(e);
            }
        };
        let is_final: u8 = if next_len == 0 { 1 } else { 0 };
        let nonce = chunk_nonce(&nonce_prefix, index);
        let aad = chunk_aad(&header_hash, index, is_final, chunk_size as u32);
        let ct = match aead_encrypt_chunk(suite, &stream_key, &nonce, &aad, &buf[..cur_len]) {
            Ok(c) => c,
            Err(e) => {
                stream_key.zeroize();
                buf.zeroize();
                next_buf.zeroize();
                return Err(e);
            }
        };
        let mut chunk_hdr = [0u8; 13];
        chunk_hdr[..8].copy_from_slice(&index.to_le_bytes());
        chunk_hdr[8] = is_final;
        chunk_hdr[9..13].copy_from_slice(&(ct.len() as u32).to_le_bytes());
        if writer.write_all(&chunk_hdr).is_err() || writer.write_all(&ct).is_err() {
            stream_key.zeroize();
            buf.zeroize();
            next_buf.zeroize();
            return Err(Error::InvalidFormat);
        }
        total_bytes += cur_len as u64;
        if is_final == 1 {
            break;
        }
        std::mem::swap(&mut buf, &mut next_buf);
        cur_len = next_len;
        index = index.checked_add(1).ok_or_else(|| {
            stream_key.zeroize();
            Error::InvalidFormat
        })?;
    }

    stream_key.zeroize();
    buf.zeroize();
    next_buf.zeroize();
    Ok(total_bytes)
}

/// Decrypt a chunked stream from `reader` to `writer`.
/// Fail-closed against truncation, trailing bytes, reordering, duplication, and tampering.
pub fn decrypt_stream<R: Read, W: Write>(
    recipient_secret: &[u8],
    reader: &mut R,
    writer: &mut W,
) -> Result<u64> {
    let mut fixed = [0u8; 22];
    reader
        .read_exact(&mut fixed)
        .map_err(|_| Error::InvalidFormat)?;
    if &fixed[..8] != STREAM_MAGIC {
        return Err(Error::InvalidFormat);
    }
    if fixed[8] != STREAM_VERSION {
        return Err(Error::UnsupportedVersion);
    }
    let suite = fixed[9];
    if suite != SUITE_AES_GCM && suite != SUITE_CHACHA {
        return Err(Error::UnsupportedSuite);
    }
    let chunk_size = u32::from_le_bytes(fixed[10..14].try_into().unwrap()) as usize;
    if !(MIN_STREAM_CHUNK_SIZE..=MAX_STREAM_CHUNK_SIZE).contains(&chunk_size) {
        return Err(Error::InvalidFormat);
    }
    let nonce_prefix: [u8; 4] = fixed[14..18].try_into().unwrap();
    let wrapped_len = u32::from_le_bytes(fixed[18..22].try_into().unwrap()) as usize;
    if wrapped_len == 0 || wrapped_len > MAX_WRAPPED_KEY_LEN {
        return Err(Error::InvalidFormat);
    }
    let mut wrapped_key = vec![0u8; wrapped_len];
    reader
        .read_exact(&mut wrapped_key)
        .map_err(|_| Error::InvalidFormat)?;

    let mut header = Vec::with_capacity(22 + wrapped_len);
    header.extend_from_slice(&fixed);
    header.extend_from_slice(&wrapped_key);
    let header_hash: [u8; 32] = Sha256::digest(&header).into();

    let mut stream_key_vec = decrypt(recipient_secret, &wrapped_key)?;
    if stream_key_vec.len() != 32 {
        stream_key_vec.zeroize();
        return Err(Error::DecryptionFailed);
    }
    let mut stream_key = [0u8; 32];
    stream_key.copy_from_slice(&stream_key_vec);
    stream_key_vec.zeroize();

    let mut expected_index: u64 = 0;
    let mut total_bytes: u64 = 0;

    loop {
        let mut chunk_hdr = [0u8; 13];
        match reader.read_exact(&mut chunk_hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                stream_key.zeroize();
                // Truncation: EOF before seeing a chunk with is_final == 1.
                return Err(Error::DecryptionFailed);
            }
            Err(_) => {
                stream_key.zeroize();
                return Err(Error::InvalidFormat);
            }
        }
        let idx = u64::from_le_bytes(chunk_hdr[..8].try_into().unwrap());
        let is_final = chunk_hdr[8];
        let ct_len = u32::from_le_bytes(chunk_hdr[9..13].try_into().unwrap()) as usize;
        if idx != expected_index || is_final > 1 || ct_len < 16 || ct_len > chunk_size + 16 {
            stream_key.zeroize();
            return Err(Error::DecryptionFailed);
        }
        let mut ct = vec![0u8; ct_len];
        if reader.read_exact(&mut ct).is_err() {
            stream_key.zeroize();
            return Err(Error::DecryptionFailed);
        }
        let nonce = chunk_nonce(&nonce_prefix, idx);
        let aad = chunk_aad(&header_hash, idx, is_final, chunk_size as u32);
        let mut pt = match aead_decrypt_chunk(suite, &stream_key, &nonce, &aad, &ct) {
            Ok(p) => p,
            Err(e) => {
                stream_key.zeroize();
                return Err(e);
            }
        };
        if writer.write_all(&pt).is_err() {
            pt.zeroize();
            stream_key.zeroize();
            return Err(Error::InvalidFormat);
        }
        total_bytes += pt.len() as u64;
        pt.zeroize();

        if is_final == 1 {
            break;
        }
        expected_index = match expected_index.checked_add(1) {
            Some(v) => v,
            None => {
                stream_key.zeroize();
                return Err(Error::InvalidFormat);
            }
        };
    }

    stream_key.zeroize();
    // Reject trailing bytes after the final chunk.
    let mut extra = [0u8; 1];
    if let Ok(n) = reader.read(&mut extra) {
        if n > 0 {
            return Err(Error::DecryptionFailed);
        }
    }
    Ok(total_bytes)
}

/// Convenience wrapper to encrypt a byte slice using chunked streaming AEAD.
pub fn encrypt_chunked(recipient_public: &[u8], data: &[u8], chunk_size: usize) -> Result<Vec<u8>> {
    let mut reader = std::io::Cursor::new(data);
    let mut out = Vec::new();
    encrypt_stream(recipient_public, &mut reader, &mut out, chunk_size)?;
    Ok(out)
}

/// Convenience wrapper to decrypt a chunked streaming AEAD blob.
pub fn decrypt_chunked(recipient_secret: &[u8], stream_blob: &[u8]) -> Result<Vec<u8>> {
    let mut reader = std::io::Cursor::new(stream_blob);
    let mut out = Vec::new();
    decrypt_stream(recipient_secret, &mut reader, &mut out)?;
    Ok(out)
}
