package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"sso/internal/keys"
)

type fakeKeys struct {
	set []keys.JWK
	err error
}

func (f fakeKeys) JWKS(context.Context) ([]keys.JWK, error) { return f.set, f.err }

func get(h http.HandlerFunc) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	return rec
}

func TestDiscovery(t *testing.T) {
	rec := get(Discovery("https://sso.example"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["issuer"] != "https://sso.example" || doc["jwks_uri"] != "https://sso.example/jwks" ||
		doc["token_endpoint"] != "https://sso.example/token" {
		t.Fatalf("endpoint tidak sesuai: %v", doc)
	}
	pk := doc["code_challenge_methods_supported"].([]any)
	if len(pk) != 1 || pk[0] != "S256" {
		t.Fatalf("hanya S256 yang boleh: %v", pk)
	}
}

func TestJWKS(t *testing.T) {
	set := []keys.JWK{{Kty: "OKP", Crv: "Ed25519", X: "abc", Kid: "k1", Alg: "EdDSA", Use: "sig"}}
	rec := get(JWKS(fakeKeys{set: set}))
	var out struct {
		Keys []keys.JWK `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Keys) != 1 || out.Keys[0].Kid != "k1" {
		t.Fatalf("keluaran tidak sesuai: %s", rec.Body.String())
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
}

func TestJWKSError(t *testing.T) {
	if rec := get(JWKS(fakeKeys{err: errors.New("db")})); rec.Code != http.StatusInternalServerError {
		t.Fatalf("harus 500, dapat %d", rec.Code)
	}
}
