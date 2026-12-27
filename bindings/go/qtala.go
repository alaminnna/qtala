// Package qtala provides cgo bindings to libqtala_ffi using opaque,
// zeroize-on-drop handles.
package qtala

/*
#cgo CFLAGS: -I${SRCDIR}/../../crates/qtala-ffi/include
#cgo LDFLAGS: -L${SRCDIR}/../../crates/qtala-ffi/target/release -lqtala_ffi
#include "qtala.h"
*/
import "C"
import (
	"fmt"
	"runtime"
	"unsafe"
)

const (
	LevelLite     uint8 = C.QTALA_LEVEL_LITE
	LevelCompact  uint8 = C.QTALA_LEVEL_COMPACT
	LevelBalanced uint8 = C.QTALA_LEVEL_BALANCED
	LevelMax      uint8 = C.QTALA_LEVEL_MAX

	SessionAESSHA512    uint8 = C.QTALA_SESSION_AES_SHA512
	SessionChaChaSHA512 uint8 = C.QTALA_SESSION_CHACHA_SHA512
	SessionAESSHA256    uint8 = C.QTALA_SESSION_AES_SHA256
	SessionChaChaSHA256 uint8 = C.QTALA_SESSION_CHACHA_SHA256
)

func errFromCode(code C.int32_t) error {
	if code == C.QTALA_OK {
		return nil
	}
	return fmt.Errorf("qtala error code %d", int(code))
}

func ptrLen(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func copyAndFree(buf *C.QtalaBuffer, zeroize bool) []byte {
	var out []byte
	if buf.ptr != nil && buf.len > 0 {
		out = C.GoBytes(unsafe.Pointer(buf.ptr), C.int(buf.len))
	} else {
		out = []byte{}
	}
	if zeroize {
		C.qtala_buffer_free_zeroize(buf)
	} else {
		C.qtala_buffer_free(buf)
	}
	return out
}

// GenerateKeypair generates a QTala keypair for the specified level (default LevelMax).
func GenerateKeypair(level uint8) (pub, sec []byte, err error) {
	var cPub, cSec C.QtalaBuffer
	if e := errFromCode(C.qtala_keypair_generate(C.uint8_t(level), &cPub, &cSec)); e != nil {
		return nil, nil, e
	}
	return copyAndFree(&cPub, false), copyAndFree(&cSec, true), nil
}

// PublicKey is an opaque cached recipient public key handle.
type PublicKey struct{ ptr *C.QtalaPublicKey }

func ImportPublicKey(raw []byte) (*PublicKey, error) {
	p, n := ptrLen(raw)
	var h *C.QtalaPublicKey
	if err := errFromCode(C.qtala_public_key_import(p, n, &h)); err != nil {
		return nil, err
	}
	pk := &PublicKey{ptr: h}
	runtime.SetFinalizer(pk, (*PublicKey).Close)
	return pk, nil
}

func (pk *PublicKey) Close() {
	if pk != nil && pk.ptr != nil {
		C.qtala_public_key_free(pk.ptr)
		pk.ptr = nil
	}
}

func (pk *PublicKey) Fingerprint() ([64]byte, error) {
	var fp [64]byte
	if pk == nil || pk.ptr == nil {
		return fp, fmt.Errorf("qtala: closed PublicKey")
	}
	err := errFromCode(C.qtala_public_key_fingerprint(pk.ptr, (*C.uint8_t)(unsafe.Pointer(&fp[0]))))
	return fp, err
}

func (pk *PublicKey) Encrypt(msg []byte) ([]byte, error) {
	if pk == nil || pk.ptr == nil {
		return nil, fmt.Errorf("qtala: closed PublicKey")
	}
	p, n := ptrLen(msg)
	var ct C.QtalaBuffer
	if err := errFromCode(C.qtala_encrypt(pk.ptr, p, n, &ct)); err != nil {
		return nil, err
	}
	return copyAndFree(&ct, false), nil
}

// SecretKey is an opaque expanded secret key handle (zeroized on Close/GC).
type SecretKey struct{ ptr *C.QtalaSecretKey }

func ImportSecretKey(raw []byte) (*SecretKey, error) {
	p, n := ptrLen(raw)
	var h *C.QtalaSecretKey
	if err := errFromCode(C.qtala_secret_key_import(p, n, &h)); err != nil {
		return nil, err
	}
	sk := &SecretKey{ptr: h}
	runtime.SetFinalizer(sk, (*SecretKey).Close)
	return sk, nil
}

func (sk *SecretKey) Close() {
	if sk != nil && sk.ptr != nil {
		C.qtala_secret_key_free(sk.ptr)
		sk.ptr = nil
	}
}

func (sk *SecretKey) Decrypt(ct []byte) ([]byte, error) {
	if sk == nil || sk.ptr == nil {
		return nil, fmt.Errorf("qtala: closed SecretKey")
	}
	p, n := ptrLen(ct)
	var pt C.QtalaBuffer
	if err := errFromCode(C.qtala_decrypt(sk.ptr, p, n, &pt)); err != nil {
		return nil, err
	}
	return copyAndFree(&pt, true), nil
}

func GenerateIdentity() (pub, sec []byte, err error) {
	var cPub, cSec C.QtalaBuffer
	if e := errFromCode(C.qtala_identity_generate(&cPub, &cSec)); e != nil {
		return nil, nil, e
	}
	return copyAndFree(&cPub, false), copyAndFree(&cSec, true), nil
}

type Identity struct{ ptr *C.QtalaIdentity }

func ImportIdentity(raw []byte) (*Identity, error) {
	p, n := ptrLen(raw)
	var h *C.QtalaIdentity
	if err := errFromCode(C.qtala_identity_import(p, n, &h)); err != nil {
		return nil, err
	}
	id := &Identity{ptr: h}
	runtime.SetFinalizer(id, (*Identity).Close)
	return id, nil
}

func (id *Identity) Close() {
	if id != nil && id.ptr != nil {
		C.qtala_identity_free(id.ptr)
		id.ptr = nil
	}
}

func (id *Identity) Sign(msg []byte) ([]byte, error) {
	p, n := ptrLen(msg)
	var sig C.QtalaBuffer
	if err := errFromCode(C.qtala_sign(id.ptr, p, n, &sig)); err != nil {
		return nil, err
	}
	return copyAndFree(&sig, false), nil
}

type IdentityPublic struct{ ptr *C.QtalaIdentityPublic }

func ImportIdentityPublic(raw []byte) (*IdentityPublic, error) {
	p, n := ptrLen(raw)
	var h *C.QtalaIdentityPublic
	if err := errFromCode(C.qtala_identity_public_import(p, n, &h)); err != nil {
		return nil, err
	}
	id := &IdentityPublic{ptr: h}
	runtime.SetFinalizer(id, (*IdentityPublic).Close)
	return id, nil
}

func (id *IdentityPublic) Close() {
	if id != nil && id.ptr != nil {
		C.qtala_identity_public_free(id.ptr)
		id.ptr = nil
	}
}

func (id *IdentityPublic) Verify(msg, sig []byte) error {
	mp, mn := ptrLen(msg)
	sp, sn := ptrLen(sig)
	return errFromCode(C.qtala_verify(id.ptr, mp, mn, sp, sn))
}

type Session struct{ ptr *C.QtalaSession }

func (pk *PublicKey) InitiateSession(suite uint8) (*Session, []byte, error) {
	var s *C.QtalaSession
	var hs C.QtalaBuffer
	if err := errFromCode(C.qtala_session_initiate(pk.ptr, C.uint8_t(suite), &s, &hs)); err != nil {
		return nil, nil, err
	}
	sess := &Session{ptr: s}
	runtime.SetFinalizer(sess, (*Session).Close)
	return sess, copyAndFree(&hs, false), nil
}

func (sk *SecretKey) AcceptSession(handshake []byte) (*Session, error) {
	p, n := ptrLen(handshake)
	var s *C.QtalaSession
	if err := errFromCode(C.qtala_session_accept(sk.ptr, p, n, &s)); err != nil {
		return nil, err
	}
	sess := &Session{ptr: s}
	runtime.SetFinalizer(sess, (*Session).Close)
	return sess, nil
}

func (s *Session) Close() {
	if s != nil && s.ptr != nil {
		C.qtala_session_free(s.ptr)
		s.ptr = nil
	}
}

func (s *Session) Send(msg []byte) ([]byte, error) {
	p, n := ptrLen(msg)
	var ct C.QtalaBuffer
	if err := errFromCode(C.qtala_session_send(s.ptr, p, n, &ct)); err != nil {
		return nil, err
	}
	return copyAndFree(&ct, false), nil
}

func (s *Session) Recv(ct []byte) ([]byte, error) {
	p, n := ptrLen(ct)
	var pt C.QtalaBuffer
	if err := errFromCode(C.qtala_session_recv(s.ptr, p, n, &pt)); err != nil {
		return nil, err
	}
	return copyAndFree(&pt, true), nil
}
