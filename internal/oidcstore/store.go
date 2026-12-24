package oidcstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrNotFound    = errors.New("tidak ditemukan")
	ErrCodeInvalid = errors.New("kode tidak valid, kedaluwarsa, atau sudah dipakai")
	ErrExists      = errors.New("sudah ada")
)

type Client struct {
	ID         string // UUID internal
	ClientID   string // client_id publik
	Name       string
	SecretHash string // kosong = public client (PKCE saja)
	Active     bool
}

type AuthRequest struct {
	ClientID    string // UUID internal client
	RedirectURI string
	Scope       string
	Nonce       string
	Challenge   string
	CodeHash    string
	UserID      string
	AuthTime    time.Time
	ExpiresAt   time.Time
}

type RefreshToken struct {
	Hash      string
	FamilyID  string
	UserID    string
	ClientID  string // UUID internal client
	Scope     string
	ExpiresAt time.Time
}

type RotateResult int

const (
	RotateOK RotateResult = iota
	RotateInvalid
	RotateReuse // token lama dipakai ulang; seluruh family sudah dicabut
)

type ClientInfo struct {
	ClientID     string
	Name         string
	Confidential bool
	Active       bool
	URIs         []string
}

// Hash menghasilkan SHA-256 heksadesimal. Dipakai untuk kode, refresh token, dan secret client
// (semuanya acak 256-bit, jadi hash cepat sudah cukup).
func Hash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type PG struct{ DB *pgxpool.Pool }

func (p PG) Client(ctx context.Context, clientID string) (*Client, error) {
	var c Client
	err := p.DB.QueryRow(ctx,
		`SELECT id::text, client_id, name, coalesce(secret_hash,''), is_active FROM clients WHERE client_id=$1`,
		clientID).Scan(&c.ID, &c.ClientID, &c.Name, &c.SecretHash, &c.Active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

func (p PG) RedirectAllowed(ctx context.Context, clientUUID, uri, kind string) (bool, error) {
	var ok bool
	err := p.DB.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM client_redirects WHERE client_id=$1 AND uri=$2 AND kind=$3)`,
		clientUUID, uri, kind).Scan(&ok)
	return ok, err
}

// Roles mengembalikan role user pada client; has=false berarti tidak punya akses.
func (p PG) Roles(ctx context.Context, userID, clientUUID string) ([]string, bool, error) {
	var roles []string
	err := p.DB.QueryRow(ctx, `SELECT roles FROM app_access WHERE user_id=$1 AND client_id=$2`, userID, clientUUID).Scan(&roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if roles == nil {
		roles = []string{}
	}
	return roles, true, nil
}

func (p PG) SaveCode(ctx context.Context, ar AuthRequest) error {
	_, err := p.DB.Exec(ctx, `
		INSERT INTO auth_requests(client_id, redirect_uri, scope, nonce, code_challenge, code_hash, user_id, auth_time, expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		ar.ClientID, ar.RedirectURI, ar.Scope, ar.Nonce, ar.Challenge, ar.CodeHash, ar.UserID, ar.AuthTime, ar.ExpiresAt)
	return err
}

// TakeCode menandai kode terpakai secara atomik. Kode tidak ada/kedaluwarsa/sudah dipakai -> ErrCodeInvalid.
func (p PG) TakeCode(ctx context.Context, codeHash string) (*AuthRequest, error) {
	var ar AuthRequest
	err := p.DB.QueryRow(ctx, `
		UPDATE auth_requests SET used_at=now()
		WHERE code_hash=$1 AND used_at IS NULL AND expires_at > now()
		RETURNING client_id::text, redirect_uri, scope, nonce, code_challenge, coalesce(user_id::text,''), coalesce(auth_time, now())`,
		codeHash).Scan(&ar.ClientID, &ar.RedirectURI, &ar.Scope, &ar.Nonce, &ar.Challenge, &ar.UserID, &ar.AuthTime)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrCodeInvalid
	}
	if err != nil {
		return nil, err
	}
	ar.CodeHash = codeHash
	return &ar, nil
}

func (p PG) SaveRefresh(ctx context.Context, rt RefreshToken) error {
	_, err := p.DB.Exec(ctx, `
		INSERT INTO refresh_tokens(token_hash, family_id, user_id, client_id, scope, expires_at)
		VALUES($1,$2,$3,$4,$5,$6)`,
		rt.Hash, rt.FamilyID, rt.UserID, rt.ClientID, rt.Scope, rt.ExpiresAt)
	return err
}

// RotateRefresh menandai token lama terpakai (atomik) dan mengembalikan datanya.
// Token hanya diproses bila milik clientUUID; token milik client lain dianggap tidak valid
// tanpa menyentuh state-nya (client lain tidak bisa menghabiskan atau mencabut token ini).
// Jika token sudah pernah dirotasi atau dicabut, seluruh family dicabut (deteksi pencurian).
func (p PG) RotateRefresh(ctx context.Context, hash, clientUUID string) (*RefreshToken, RotateResult, error) {
	var rt RefreshToken
	err := p.DB.QueryRow(ctx, `
		UPDATE refresh_tokens SET rotated_at=now()
		WHERE token_hash=$1 AND client_id=$2 AND rotated_at IS NULL AND revoked_at IS NULL AND expires_at > now()
		RETURNING family_id::text, user_id::text, client_id::text, scope, expires_at`,
		hash, clientUUID).Scan(&rt.FamilyID, &rt.UserID, &rt.ClientID, &rt.Scope, &rt.ExpiresAt)
	if err == nil {
		rt.Hash = hash
		return &rt, RotateOK, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, RotateInvalid, err
	}
	var fam string
	err = p.DB.QueryRow(ctx, `SELECT family_id::text FROM refresh_tokens WHERE token_hash=$1 AND client_id=$2`, hash, clientUUID).Scan(&fam)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, RotateInvalid, nil
	}
	if err != nil {
		return nil, RotateInvalid, err
	}
	if _, err := p.DB.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE family_id=$1 AND revoked_at IS NULL`, fam); err != nil {
		return nil, RotateInvalid, err
	}
	return nil, RotateReuse, nil
}

// RevokeRefreshFamily mencabut seluruh family dari satu token, hanya jika milik client tersebut.
func (p PG) RevokeRefreshFamily(ctx context.Context, tokenHash, clientUUID string) error {
	_, err := p.DB.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at=now()
		WHERE revoked_at IS NULL AND family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash=$1 AND client_id=$2)`,
		tokenHash, clientUUID)
	return err
}

func (p PG) RevokeUser(ctx context.Context, userID string) error {
	_, err := p.DB.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL`, userID)
	return err
}

// ---------- administrasi (CLI) ----------

// ValidateRedirect: absolut, https (http hanya untuk localhost), tanpa fragment/userinfo/wildcard.
func ValidateRedirect(raw string) error {
	if raw == "" || len(raw) > 512 || strings.ContainsAny(raw, "*\\ \t\r\n") {
		return errors.New("uri tidak valid")
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Host == "" || u.Fragment != "" || u.User != nil {
		return errors.New("uri harus absolut tanpa fragment dan userinfo")
	}
	host := u.Hostname()
	local := host == "localhost" || host == "127.0.0.1"
	if u.Scheme != "https" && !(u.Scheme == "http" && local) {
		return errors.New("uri harus https (http hanya untuk localhost)")
	}
	return nil
}

func (p PG) CreateClient(ctx context.Context, clientID, name, secretHash string) error {
	var sh any
	if secretHash != "" {
		sh = secretHash
	}
	_, err := p.DB.Exec(ctx, `INSERT INTO clients(client_id, name, secret_hash) VALUES($1,$2,$3)`, clientID, name, sh)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrExists
	}
	return err
}

func (p PG) AddRedirect(ctx context.Context, clientID, kind, uri string) error {
	if kind != "redirect" && kind != "post_logout" {
		return errors.New("jenis uri harus redirect atau post_logout")
	}
	if err := ValidateRedirect(uri); err != nil {
		return err
	}
	tag, err := p.DB.Exec(ctx, `
		INSERT INTO client_redirects(client_id, uri, kind)
		SELECT id, $2, $3 FROM clients WHERE client_id=$1
		ON CONFLICT DO NOTHING`, clientID, uri, kind)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if _, cerr := p.Client(ctx, clientID); errors.Is(cerr, ErrNotFound) {
			return ErrNotFound
		}
	}
	return nil
}

func (p PG) Grant(ctx context.Context, email, clientID string, roles []string) error {
	if roles == nil {
		roles = []string{}
	}
	tag, err := p.DB.Exec(ctx, `
		INSERT INTO app_access(user_id, client_id, roles)
		SELECT u.id, c.id, $3 FROM users u, clients c WHERE lower(u.email)=$1 AND c.client_id=$2
		ON CONFLICT (user_id, client_id) DO UPDATE SET roles=EXCLUDED.roles`,
		strings.ToLower(strings.TrimSpace(email)), clientID, roles)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p PG) ListClients(ctx context.Context) ([]ClientInfo, error) {
	rows, err := p.DB.Query(ctx, `
		SELECT c.client_id, c.name, c.secret_hash IS NOT NULL, c.is_active,
		       coalesce(array_agg(r.kind || ' ' || r.uri ORDER BY r.kind, r.uri) FILTER (WHERE r.id IS NOT NULL), '{}')
		FROM clients c LEFT JOIN client_redirects r ON r.client_id=c.id
		GROUP BY c.id ORDER BY c.client_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ClientInfo
	for rows.Next() {
		var ci ClientInfo
		if err := rows.Scan(&ci.ClientID, &ci.Name, &ci.Confidential, &ci.Active, &ci.URIs); err != nil {
			return nil, err
		}
		out = append(out, ci)
	}
	return out, rows.Err()
}

func (p PG) DeleteClient(ctx context.Context, clientID string) error {
	tag, err := p.DB.Exec(ctx, `DELETE FROM clients WHERE client_id=$1`, clientID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// SetSecret mengganti secret client confidential dan mencabut refresh token client itu.
func (p PG) SetSecret(ctx context.Context, clientID, secretHash string) error {
	tag, err := p.DB.Exec(ctx, `UPDATE clients SET secret_hash=$2, updated_at=now() WHERE client_id=$1 AND secret_hash IS NOT NULL`, clientID, secretHash)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	_, err = p.DB.Exec(ctx, `UPDATE refresh_tokens SET revoked_at=now() WHERE revoked_at IS NULL AND client_id=(SELECT id FROM clients WHERE client_id=$1)`, clientID)
	return err
}
