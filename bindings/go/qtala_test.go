package qtala

import (
	"bytes"
	"testing"
)

func TestRoundTripSignVerifyAndSession(t *testing.T) {
	pub, sec, err := GenerateKeypair(LevelBalanced)
	if err != nil {
		t.Fatalf("GenerateKeypair: %v", err)
	}
	pkh, err := ImportPublicKey(pub)
	if err != nil {
		t.Fatalf("ImportPublicKey: %v", err)
	}
	defer pkh.Close()
	skh, err := ImportSecretKey(sec)
	if err != nil {
		t.Fatalf("ImportSecretKey: %v", err)
	}
	defer skh.Close()

	msg := []byte("hello from go cgo qtala")
	ct, err := pkh.Encrypt(msg)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	pt, err := skh.Decrypt(ct)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("mismatch: got %q want %q", pt, msg)
	}

	idPub, idSec, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	idH, err := ImportIdentity(idSec)
	if err != nil {
		t.Fatalf("ImportIdentity: %v", err)
	}
	defer idH.Close()
	idPH, err := ImportIdentityPublic(idPub)
	if err != nil {
		t.Fatalf("ImportIdentityPublic: %v", err)
	}
	defer idPH.Close()

	sig, err := idH.Sign(msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := idPH.Verify(msg, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	s1, hs, err := pkh.InitiateSession(SessionAESSHA256)
	if err != nil {
		t.Fatalf("InitiateSession: %v", err)
	}
	defer s1.Close()
	s2, err := skh.AcceptSession(hs)
	if err != nil {
		t.Fatalf("AcceptSession: %v", err)
	}
	defer s2.Close()

	wire, err := s1.Send(msg)
	if err != nil {
		t.Fatalf("Send: %v", err)
	}
	got, err := s2.Recv(wire)
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("session mismatch: got %q want %q", got, msg)
	}
}
