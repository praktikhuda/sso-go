package jwt

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var ErrInvalid = errors.New("token tidak valid")

const maxLen = 8192

type KeyFunc func(kid string) (ed25519.PublicKey, error)

func enc(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Sign membuat JWT EdDSA (header: alg, typ, kid).
func Sign(kid string, priv ed25519.PrivateKey, claims map[string]any) (string, error) {
	hdr, err := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	if err != nil {
		return "", err
	}
	pl, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	in := enc(hdr) + "." + enc(pl)
	return in + "." + enc(ed25519.Sign(priv, []byte(in))), nil
}

// Parse memverifikasi tanda tangan saja. Pemanggil wajib memeriksa iss, exp, aud, dan jenis token.
// Hanya alg "EdDSA" yang diterima ("none" dan alg lain ditolak).
func Parse(token string, kf KeyFunc) (map[string]any, error) {
	if token == "" || len(token) > maxLen {
		return nil, ErrInvalid
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalid
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalid
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if json.Unmarshal(hb, &hdr) != nil || hdr.Alg != "EdDSA" || hdr.Kid == "" {
		return nil, ErrInvalid
	}
	pub, err := kf(hdr.Kid)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, ErrInvalid
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrInvalid
	}
	if !ed25519.Verify(pub, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrInvalid
	}
	pb, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalid
	}
	var claims map[string]any
	if json.Unmarshal(pb, &claims) != nil {
		return nil, ErrInvalid
	}
	return claims, nil
}

func Str(c map[string]any, k string) string { s, _ := c[k].(string); return s }

func Expired(c map[string]any, now time.Time) bool {
	exp, ok := c["exp"].(float64)
	return !ok || !now.Before(time.Unix(int64(exp), 0))
}
