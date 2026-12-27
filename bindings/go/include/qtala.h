#ifndef QTALA_H
#define QTALA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define QTALA_OK                       0
#define QTALA_ERR_NULL                 1
#define QTALA_ERR_INVALID_FORMAT       2
#define QTALA_ERR_UNSUPPORTED_VERSION  3
#define QTALA_ERR_UNSUPPORTED_SUITE    4
#define QTALA_ERR_INVALID_KEY          5
#define QTALA_ERR_DECRYPTION_FAILED    6
#define QTALA_ERR_RANDOM_FAILED        7

/* Security levels (default: QTALA_LEVEL_MAX) */
#define QTALA_LEVEL_LITE               0  /* X25519 only — NOT quantum-safe */
#define QTALA_LEVEL_COMPACT            1  /* ML-KEM-768 + X25519 */
#define QTALA_LEVEL_BALANCED           2  /* ML-KEM-1024 + X25519 */
#define QTALA_LEVEL_MAX                3  /* Triple Seal (default) */

/* Session suites */
#define QTALA_SESSION_AES_SHA512       0x11
#define QTALA_SESSION_CHACHA_SHA512    0x12
#define QTALA_SESSION_AES_SHA256       0x13
#define QTALA_SESSION_CHACHA_SHA256    0x14

/* Owned byte buffer returned by QTala FFI */
typedef struct QtalaBuffer {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} QtalaBuffer;

/* Opaque handles (zeroized on free where holding secret material) */
typedef struct QtalaPublicKey QtalaPublicKey;
typedef struct QtalaSecretKey QtalaSecretKey;
typedef struct QtalaIdentity QtalaIdentity;
typedef struct QtalaIdentityPublic QtalaIdentityPublic;
typedef struct QtalaSession QtalaSession;

void qtala_buffer_free(QtalaBuffer *buf);
void qtala_buffer_free_zeroize(QtalaBuffer *buf);

int32_t qtala_keypair_generate(uint8_t level, QtalaBuffer *out_public, QtalaBuffer *out_secret);

int32_t qtala_public_key_import(const uint8_t *pk_ptr, size_t pk_len, QtalaPublicKey **out_handle);
void qtala_public_key_free(QtalaPublicKey *handle);
int32_t qtala_public_key_fingerprint(const QtalaPublicKey *handle, uint8_t *out_64);

int32_t qtala_secret_key_import(const uint8_t *sk_ptr, size_t sk_len, QtalaSecretKey **out_handle);
void qtala_secret_key_free(QtalaSecretKey *handle);

int32_t qtala_encrypt(const QtalaPublicKey *pk, const uint8_t *msg_ptr, size_t msg_len, QtalaBuffer *out_ct);
int32_t qtala_decrypt(const QtalaSecretKey *sk, const uint8_t *ct_ptr, size_t ct_len, QtalaBuffer *out_pt);

int32_t qtala_identity_generate(QtalaBuffer *out_public, QtalaBuffer *out_secret);
int32_t qtala_identity_import(const uint8_t *sk_ptr, size_t sk_len, QtalaIdentity **out_handle);
void qtala_identity_free(QtalaIdentity *handle);

int32_t qtala_identity_public_import(const uint8_t *pk_ptr, size_t pk_len, QtalaIdentityPublic **out_handle);
void qtala_identity_public_free(QtalaIdentityPublic *handle);

int32_t qtala_sign(const QtalaIdentity *id, const uint8_t *msg_ptr, size_t msg_len, QtalaBuffer *out_sig);
int32_t qtala_verify(const QtalaIdentityPublic *id_pub, const uint8_t *msg_ptr, size_t msg_len, const uint8_t *sig_ptr, size_t sig_len);

int32_t qtala_session_initiate(const QtalaPublicKey *pk, uint8_t session_suite, QtalaSession **out_session, QtalaBuffer *out_handshake);
int32_t qtala_session_accept(const QtalaSecretKey *sk, const uint8_t *hs_ptr, size_t hs_len, QtalaSession **out_session);
int32_t qtala_session_send(QtalaSession *session, const uint8_t *msg_ptr, size_t msg_len, QtalaBuffer *out_ct);
int32_t qtala_session_recv(QtalaSession *session, const uint8_t *ct_ptr, size_t ct_len, QtalaBuffer *out_pt);
void qtala_session_free(QtalaSession *session);

#ifdef __cplusplus
}
#endif

#endif /* QTALA_H */
