package keys

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

const secretA = "0123456789abcdef0123456789abcdef"
const secretB = "fedcba9876543210fedcba9876543210"

func TestNewSecretPendek(t *testing.T) {
	if _, err := New(nil, "pendek"); err == nil {
		t.Fatal("secret pendek harus ditolak")
	}
}

func TestSealOpen(t *testing.T) {
	m, _ := New(nil, secretA)
	blob, err := m.seal([]byte("seed-rahasia"), "kid1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := m.open(blob, "kid1")
	if err != nil || string(got) != "seed-rahasia" {
		t.Fatalf("roundtrip gagal: %q %v", got, err)
	}
	if _, err := m.open(blob, "kid-lain"); err == nil {
		t.Fatal("AAD kid berbeda harus gagal")
	}
	other, _ := New(nil, secretB)
	if _, err := other.open(blob, "kid1"); err == nil {
		t.Fatal("secret berbeda harus gagal dekripsi")
	}
	if _, err := m.open([]byte("x"), "kid1"); err == nil {
		t.Fatal("blob pendek harus gagal")
	}
}

func TestSealNonceAcak(t *testing.T) {
	m, _ := New(nil, secretA)
	a, _ := m.seal([]byte("sama"), "k")
	b, _ := m.seal([]byte("sama"), "k")
	if string(a) == string(b) {
		t.Fatal("nonce harus acak")
	}
}

func TestKeyID(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	a, b := KeyID(pub), KeyID(pub)
	if a != b || len(a) != 16 {
		t.Fatalf("kid harus stabil dan 16 karakter: %q %q", a, b)
	}
}
