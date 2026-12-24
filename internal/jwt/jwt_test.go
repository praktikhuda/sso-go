package jwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, KeyFunc) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv, func(kid string) (ed25519.PublicKey, error) {
		if kid != "k1" {
			return nil, errors.New("kid asing")
		}
		return pub, nil
	}
}

func TestRoundTrip(t *testing.T) {
	_, priv, kf := keys(t)
	tok, err := Sign("k1", priv, map[string]any{"sub": "u1", "exp": time.Now().Add(time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(tok, kf)
	if err != nil || Str(c, "sub") != "u1" || Expired(c, time.Now()) {
		t.Fatalf("roundtrip gagal: %v %v", c, err)
	}
	if !Expired(c, time.Now().Add(2*time.Minute)) {
		t.Fatal("harus kedaluwarsa setelah exp")
	}
}

func TestTolak(t *testing.T) {
	_, priv, kf := keys(t)
	tok, _ := Sign("k1", priv, map[string]any{"sub": "u1"})
	p := strings.Split(tok, ".")
	forged := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin"}`))
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	hs := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","kid":"k1"}`))
	_, otherPriv, _ := keys(t)
	otherSigned, _ := Sign("k1", otherPriv, map[string]any{"sub": "u1"})
	unknownKid, _ := Sign("k2", priv, map[string]any{"sub": "u1"})
	cases := map[string]string{
		"payload diubah": p[0] + "." + forged + "." + p[2],
		"alg none":       none + "." + p[1] + ".",
		"alg HS256":      hs + "." + p[1] + "." + p[2],
		"key lain":       otherSigned,
		"kid asing":      unknownKid,
		"kosong":         "",
		"dua bagian":     p[0] + "." + p[1],
		"terlalu besar":  strings.Repeat("a", maxLen+1),
	}
	for name, tok := range cases {
		if _, err := Parse(tok, kf); err == nil {
			t.Errorf("%s: seharusnya ditolak", name)
		}
	}
}

func TestExpiredTanpaExp(t *testing.T) {
	if !Expired(map[string]any{}, time.Now()) {
		t.Fatal("tanpa exp harus dianggap kedaluwarsa")
	}
}
