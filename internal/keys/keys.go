package keys

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/hkdf"
)

// JWK adalah representasi publik key Ed25519 (RFC 8037) untuk endpoint /jwks.
type JWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
}

// Manager mengelola key penandatangan JWT. Private key disimpan terenkripsi
// (AES-256-GCM, kunci diturunkan dari SSO_KEY_ENC_SECRET lewat HKDF).
type Manager struct {
	DB   *pgxpool.Pool
	aead cipher.AEAD
}

func New(db *pgxpool.Pool, secret string) (*Manager, error) {
	if len(secret) < 32 {
		return nil, errors.New("SSO_KEY_ENC_SECRET minimal 32 karakter")
	}
	key := make([]byte, 32)
	r := hkdf.New(sha256.New, []byte(secret), nil, []byte("sso signing key encryption v1"))
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Manager{DB: db, aead: gcm}, nil
}

// KeyID menurunkan kid stabil dari public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return base64.RawURLEncoding.EncodeToString(sum[:])[:16]
}

// seal mengenkripsi dengan kid sebagai AAD agar blob tidak bisa ditukar antar-key.
func (m *Manager) seal(plain []byte, kid string) ([]byte, error) {
	nonce := make([]byte, m.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return m.aead.Seal(nonce, nonce, plain, []byte(kid)), nil
}

func (m *Manager) open(data []byte, kid string) ([]byte, error) {
	ns := m.aead.NonceSize()
	if len(data) <= ns {
		return nil, errors.New("blob key terlalu pendek")
	}
	return m.aead.Open(nil, data[:ns], data[ns:], []byte(kid))
}

// EnsureActive membuat key pertama jika belum ada key aktif.
// Advisory lock mencegah dua instance membuat key ganda bersamaan.
func (m *Manager) EnsureActive(ctx context.Context) (created bool, err error) {
	tx, err := m.DB.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727002)`); err != nil {
		return false, err
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM signing_keys WHERE status='active'`).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return false, err
	}
	kid := KeyID(pub)
	enc, err := m.seal(priv.Seed(), kid)
	if err != nil {
		return false, err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO signing_keys(kid, alg, public_key, private_key_enc, status) VALUES($1,'EdDSA',$2,$3,'active')`,
		kid, base64.RawURLEncoding.EncodeToString(pub), enc); err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// Signer mengembalikan kid dan private key aktif untuk menandatangani token.
func (m *Manager) Signer(ctx context.Context) (string, ed25519.PrivateKey, error) {
	var kid string
	var enc []byte
	err := m.DB.QueryRow(ctx,
		`SELECT kid, private_key_enc FROM signing_keys WHERE status='active' ORDER BY created_at DESC LIMIT 1`).Scan(&kid, &enc)
	if err != nil {
		return "", nil, fmt.Errorf("key aktif tidak ditemukan: %w", err)
	}
	seed, err := m.open(enc, kid)
	if err != nil {
		return "", nil, errors.New("dekripsi private key gagal (SSO_KEY_ENC_SECRET berubah?)")
	}
	if len(seed) != ed25519.SeedSize {
		return "", nil, errors.New("ukuran seed key tidak valid")
	}
	return kid, ed25519.NewKeyFromSeed(seed), nil
}

// PublicKey mengembalikan public key penandatangan (status active/retiring) untuk verifikasi token.
func (m *Manager) PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	var pub string
	err := m.DB.QueryRow(ctx,
		`SELECT public_key FROM signing_keys WHERE kid=$1 AND status IN ('active','retiring')`, kid).Scan(&pub)
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("public key tidak valid")
	}
	return ed25519.PublicKey(raw), nil
}

// JWKS mengembalikan public key berstatus active/retiring (untuk verifikasi token lama).
func (m *Manager) JWKS(ctx context.Context) ([]JWK, error) {
	rows, err := m.DB.Query(ctx,
		`SELECT kid, public_key FROM signing_keys WHERE status IN ('active','retiring') ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []JWK{}
	for rows.Next() {
		var kid, pub string
		if err := rows.Scan(&kid, &pub); err != nil {
			return nil, err
		}
		raw, err := base64.RawURLEncoding.DecodeString(pub)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			continue
		}
		out = append(out, JWK{Kty: "OKP", Crv: "Ed25519", X: pub, Kid: kid, Alg: "EdDSA", Use: "sig"})
	}
	return out, rows.Err()
}
