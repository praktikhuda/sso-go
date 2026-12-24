package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sso/internal/audit"
	"sso/internal/jwt"
	"sso/internal/oidcstore"
)

const (
	codeTTL    = 60 * time.Second
	accessTTL  = 15 * time.Minute
	refreshTTL = 7 * 24 * time.Hour
)

var allowedScopes = map[string]bool{"openid": true, "profile": true, "email": true, "offline_access": true}

type OIDCStore interface {
	Client(ctx context.Context, clientID string) (*oidcstore.Client, error)
	RedirectAllowed(ctx context.Context, clientUUID, uri, kind string) (bool, error)
	Roles(ctx context.Context, userID, clientUUID string) ([]string, bool, error)
	SaveCode(ctx context.Context, ar oidcstore.AuthRequest) error
	TakeCode(ctx context.Context, codeHash string) (*oidcstore.AuthRequest, error)
	SaveRefresh(ctx context.Context, rt oidcstore.RefreshToken) error
	RotateRefresh(ctx context.Context, hash, clientUUID string) (*oidcstore.RefreshToken, oidcstore.RotateResult, error)
	RevokeRefreshFamily(ctx context.Context, tokenHash, clientUUID string) error
	RevokeUser(ctx context.Context, userID string) error
}

type TokenSigner interface {
	Signer(ctx context.Context) (string, ed25519.PrivateKey, error)
	PublicKey(ctx context.Context, kid string) (ed25519.PublicKey, error)
}

// OIDC menampung endpoint /authorize, /token, /userinfo, /logout (end_session), dan /revoke.
type OIDC struct {
	Issuer       string
	Store        OIDCStore
	Keys         TokenSigner
	Auth         *Auth
	GlobalLogout func(ctx context.Context, userID string)
	Now          func() time.Time
}

func (o *OIDC) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func randToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b64(b)
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func (o *OIDC) audit(r *http.Request, name, uid, clientID string, detail map[string]any) {
	if o.Auth == nil || o.Auth.Audit == nil {
		return
	}
	o.Auth.Audit.Log(audit.Event{Name: name, UserID: uid, ClientID: clientID, IP: clientIP(r), UserAgent: r.UserAgent(), Detail: detail})
}

func oauthErr(w http.ResponseWriter, status int, code, desc string) {
	body := map[string]string{"error": code}
	if desc != "" {
		body["error_description"] = desc
	}
	writeJSON(w, status, body)
}

func redirectWith(w http.ResponseWriter, r *http.Request, base string, params map[string]string) {
	u, err := url.Parse(base)
	if err != nil {
		http.Error(w, "redirect tidak valid", http.StatusBadRequest)
		return
	}
	q := u.Query()
	for k, v := range params {
		if v != "" {
			q.Set(k, v)
		}
	}
	u.RawQuery = q.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusSeeOther)
}

func parseScopes(s string) ([]string, bool) {
	seen := map[string]bool{}
	var out []string
	for _, sc := range strings.Fields(s) {
		if !allowedScopes[sc] {
			return nil, false
		}
		if !seen[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	return out, seen["openid"]
}

func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for _, r := range c {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// Authorize: GET /authorize (Authorization Code + PKCE S256).
func (o *OIDC) Authorize(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	client, err := o.Store.Client(ctx, q.Get("client_id"))
	if errors.Is(err, oidcstore.ErrNotFound) || (err == nil && !client.Active) {
		o.Auth.errorPage(w, http.StatusBadRequest, "Aplikasi tidak dikenal.")
		return
	}
	if err != nil {
		o.Auth.errorPage(w, http.StatusInternalServerError, "Terjadi gangguan. Coba lagi nanti.")
		return
	}
	redir := q.Get("redirect_uri")
	ok, err := o.Store.RedirectAllowed(ctx, client.ID, redir, "redirect")
	if err != nil {
		o.Auth.errorPage(w, http.StatusInternalServerError, "Terjadi gangguan. Coba lagi nanti.")
		return
	}
	if !ok {
		// redirect_uri tidak terpercaya: JANGAN redirect, tampilkan halaman galat.
		o.audit(r, "authorize_bad_redirect", "", client.ClientID, nil)
		o.Auth.errorPage(w, http.StatusBadRequest, "Alamat kembali (redirect_uri) tidak terdaftar untuk aplikasi ini.")
		return
	}
	state := q.Get("state")
	fail := func(code, desc string) {
		redirectWith(w, r, redir, map[string]string{"error": code, "error_description": desc, "state": state, "iss": o.Issuer})
	}
	if len(state) > 512 {
		fail("invalid_request", "state terlalu panjang")
		return
	}
	if q.Get("response_type") != "code" {
		fail("unsupported_response_type", "hanya response_type=code")
		return
	}
	scopes, ok := parseScopes(q.Get("scope"))
	if !ok {
		fail("invalid_scope", "scope harus memuat openid dan hanya openid profile email offline_access")
		return
	}
	challenge := q.Get("code_challenge")
	if q.Get("code_challenge_method") != "S256" || !validChallenge(challenge) {
		fail("invalid_request", "PKCE S256 wajib")
		return
	}
	nonce := q.Get("nonce")
	if len(nonce) > 256 {
		fail("invalid_request", "nonce terlalu panjang")
		return
	}
	acc := o.Auth.current(r)
	if acc == nil {
		if q.Get("prompt") == "none" {
			fail("login_required", "belum login")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		loginTarget := "/login"
		if strings.Contains(o.Issuer, "praktik.web.id") {
			loginTarget = "https://akun.praktik.web.id/login"
		}
		http.Redirect(w, r, loginTarget+"?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
		return
	}
	if _, has, err := o.Store.Roles(ctx, acc.ID, client.ID); err != nil {
		fail("server_error", "gangguan")
		return
	} else if !has {
		o.audit(r, "access_denied", acc.ID, client.ClientID, nil)
		fail("access_denied", "akun tidak memiliki akses ke aplikasi ini")
		return
	}
	code := randToken(32)
	now := o.now()
	if err := o.Store.SaveCode(ctx, oidcstore.AuthRequest{
		ClientID: client.ID, RedirectURI: redir, Scope: strings.Join(scopes, " "), Nonce: nonce,
		Challenge: challenge, CodeHash: oidcstore.Hash(code), UserID: acc.ID, AuthTime: now, ExpiresAt: now.Add(codeTTL),
	}); err != nil {
		fail("server_error", "gangguan")
		return
	}
	o.audit(r, "code_issued", acc.ID, client.ClientID, nil)
	redirectWith(w, r, redir, map[string]string{"code": code, "state": state, "iss": o.Issuer})
}

// authenticate memverifikasi client (Basic atau body). Public client (tanpa secret) lolos hanya dengan client_id.
func (o *OIDC) authenticate(r *http.Request) (*oidcstore.Client, bool, bool) {
	id, secret, basic := "", "", false
	if u, p, ok := r.BasicAuth(); ok {
		basic = true
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(p)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id == "" {
		return nil, basic, false
	}
	c, err := o.Store.Client(r.Context(), id)
	if err != nil || !c.Active {
		_ = subtle.ConstantTimeCompare([]byte(oidcstore.Hash(secret)), []byte(oidcstore.Hash("dummy")))
		return nil, basic, false
	}
	if c.SecretHash != "" && subtle.ConstantTimeCompare([]byte(oidcstore.Hash(secret)), []byte(c.SecretHash)) != 1 {
		return nil, basic, false
	}
	return c, basic, true
}

func (o *OIDC) issue(ctx context.Context, c *oidcstore.Client, uid, email, name string, roles []string, scope, nonce, family string, refreshExp time.Time) (map[string]any, error) {
	kid, priv, err := o.Keys.Signer(ctx)
	if err != nil {
		return nil, err
	}
	now := o.now()
	has := func(s string) bool {
		for _, f := range strings.Fields(scope) {
			if f == s {
				return true
			}
		}
		return false
	}
	at, err := jwt.Sign(kid, priv, map[string]any{
		"iss": o.Issuer, "sub": uid, "aud": c.ClientID, "client_id": c.ClientID, "scope": scope, "roles": roles,
		"token_use": "access", "iat": now.Unix(), "exp": now.Add(accessTTL).Unix(), "jti": randToken(12),
	})
	if err != nil {
		return nil, err
	}
	resp := map[string]any{"access_token": at, "token_type": "Bearer", "expires_in": int(accessTTL.Seconds()), "scope": scope}
	if has("openid") {
		idc := map[string]any{
			"iss": o.Issuer, "sub": uid, "aud": c.ClientID, "roles": roles,
			"token_use": "id", "iat": now.Unix(), "exp": now.Add(accessTTL).Unix(),
		}
		if has("email") {
			idc["email"] = email
		}
		if has("profile") {
			idc["name"] = name
		}
		if nonce != "" {
			idc["nonce"] = nonce
		}
		idt, err := jwt.Sign(kid, priv, idc)
		if err != nil {
			return nil, err
		}
		resp["id_token"] = idt
	}
	rt := randToken(32)
	if err := o.Store.SaveRefresh(ctx, oidcstore.RefreshToken{
		Hash: oidcstore.Hash(rt), FamilyID: family, UserID: uid, ClientID: c.ID, Scope: scope, ExpiresAt: refreshExp,
	}); err != nil {
		return nil, err
	}
	resp["refresh_token"] = rt
	return resp, nil
}

// Token: POST /token (authorization_code dan refresh_token).
func (o *OIDC) Token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Pragma", "no-cache")
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	ctx := r.Context()
	if ok, err := o.Auth.Limit.Allow(ctx, "sso:rl:token:ip:"+clientIP(r), 60, time.Minute); err != nil || !ok {
		w.Header().Set("Retry-After", "60")
		oauthErr(w, http.StatusTooManyRequests, "too_many_requests", "")
		return
	}
	client, basic, ok := o.authenticate(r)
	if !ok {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="sso"`)
		}
		o.audit(r, "token_client_fail", "", "", nil)
		oauthErr(w, http.StatusUnauthorized, "invalid_client", "")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		o.grantCode(w, r, client)
	case "refresh_token":
		o.grantRefresh(w, r, client)
	case "":
		oauthErr(w, http.StatusBadRequest, "invalid_request", "grant_type wajib")
	default:
		oauthErr(w, http.StatusBadRequest, "unsupported_grant_type", "")
	}
}

func (o *OIDC) grantCode(w http.ResponseWriter, r *http.Request, c *oidcstore.Client) {
	ctx := r.Context()
	code, verifier, redir := r.PostForm.Get("code"), r.PostForm.Get("code_verifier"), r.PostForm.Get("redirect_uri")
	if code == "" || verifier == "" || redir == "" {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "code, code_verifier, dan redirect_uri wajib")
		return
	}
	ar, err := o.Store.TakeCode(ctx, oidcstore.Hash(code))
	if errors.Is(err, oidcstore.ErrCodeInvalid) {
		o.audit(r, "code_invalid", "", c.ClientID, nil)
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	if err != nil {
		oauthErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if ar.ClientID != c.ID || ar.RedirectURI != redir {
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	if l := len(verifier); l < 43 || l > 128 {
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	if subtle.ConstantTimeCompare([]byte(b64(sum[:])), []byte(ar.Challenge)) != 1 {
		o.audit(r, "pkce_fail", ar.UserID, c.ClientID, nil)
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	acc, err := o.Auth.Users.ByID(ctx, ar.UserID)
	if err != nil || !acc.Active {
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	roles, has, err := o.Store.Roles(ctx, acc.ID, c.ID)
	if err != nil {
		oauthErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if !has {
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	resp, err := o.issue(ctx, c, acc.ID, acc.Email, acc.Name, roles, ar.Scope, ar.Nonce, newUUID(), o.now().Add(refreshTTL))
	if err != nil {
		oauthErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	o.audit(r, "token_issued", acc.ID, c.ClientID, map[string]any{"grant": "authorization_code"})
	writeJSON(w, http.StatusOK, resp)
}

func (o *OIDC) grantRefresh(w http.ResponseWriter, r *http.Request, c *oidcstore.Client) {
	ctx := r.Context()
	tok := r.PostForm.Get("refresh_token")
	if tok == "" {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "refresh_token wajib")
		return
	}
	rt, res, err := o.Store.RotateRefresh(ctx, oidcstore.Hash(tok), c.ID)
	if err != nil {
		oauthErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	switch res {
	case oidcstore.RotateReuse:
		o.audit(r, "refresh_reuse", "", c.ClientID, nil)
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	case oidcstore.RotateInvalid:
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	acc, err := o.Auth.Users.ByID(ctx, rt.UserID)
	if err != nil || !acc.Active {
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	roles, has, err := o.Store.Roles(ctx, acc.ID, c.ID)
	if err != nil {
		oauthErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	if !has {
		oauthErr(w, http.StatusBadRequest, "invalid_grant", "")
		return
	}
	// Masa hidup absolut family tetap (tidak diperpanjang oleh rotasi).
	resp, err := o.issue(ctx, c, acc.ID, acc.Email, acc.Name, roles, rt.Scope, "", rt.FamilyID, rt.ExpiresAt)
	if err != nil {
		oauthErr(w, http.StatusInternalServerError, "server_error", "")
		return
	}
	o.audit(r, "token_issued", acc.ID, c.ClientID, map[string]any{"grant": "refresh_token"})
	writeJSON(w, http.StatusOK, resp)
}

func (o *OIDC) keyFunc(ctx context.Context) jwt.KeyFunc {
	return func(kid string) (ed25519.PublicKey, error) { return o.Keys.PublicKey(ctx, kid) }
}

// UserInfo: GET/POST /userinfo dengan access token Bearer.
func (o *OIDC) UserInfo(w http.ResponseWriter, r *http.Request) {
	deny := func() {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
	}
	const p = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		deny()
		return
	}
	ctx := r.Context()
	claims, err := jwt.Parse(strings.TrimSpace(h[len(p):]), o.keyFunc(ctx))
	if err != nil || jwt.Str(claims, "iss") != o.Issuer || jwt.Str(claims, "token_use") != "access" || jwt.Expired(claims, o.now()) {
		deny()
		return
	}
	client, err := o.Store.Client(ctx, jwt.Str(claims, "aud"))
	if err != nil || !client.Active {
		deny()
		return
	}
	acc, err := o.Auth.Users.ByID(ctx, jwt.Str(claims, "sub"))
	if err != nil || !acc.Active {
		deny()
		return
	}
	roles, has, err := o.Store.Roles(ctx, acc.ID, client.ID)
	if err != nil || !has {
		deny()
		return
	}
	out := map[string]any{"sub": acc.ID, "roles": roles}
	for _, sc := range strings.Fields(jwt.Str(claims, "scope")) {
		switch sc {
		case "email":
			out["email"] = acc.Email
		case "profile":
			out["name"] = acc.Name
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// EndSession: GET /logout bergaya OIDC. Tanpa id_token_hint yang sah tidak ada yang dihapus
// (mencegah logout paksa lewat link), cukup diarahkan ke beranda.
func (o *OIDC) EndSession(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	claims, err := jwt.Parse(q.Get("id_token_hint"), o.keyFunc(ctx))
	if err != nil || jwt.Str(claims, "iss") != o.Issuer || jwt.Str(claims, "token_use") != "id" {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	client, err := o.Store.Client(ctx, jwt.Str(claims, "aud"))
	if err != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	sub := jwt.Str(claims, "sub")
	if o.GlobalLogout != nil {
		o.GlobalLogout(ctx, sub)
	}
	o.Auth.clearSession(w)
	o.audit(r, "logout_global", sub, client.ClientID, nil)
	if p := q.Get("post_logout_redirect_uri"); p != "" {
		if ok, _ := o.Store.RedirectAllowed(ctx, client.ID, p, "post_logout"); ok {
			redirectWith(w, r, p, map[string]string{"state": q.Get("state")})
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// Revoke: POST /revoke (RFC 7009) untuk refresh token. Selalu 200 agar tidak membocorkan keberadaan token.
func (o *OIDC) Revoke(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	if err := r.ParseForm(); err != nil {
		oauthErr(w, http.StatusBadRequest, "invalid_request", "")
		return
	}
	client, basic, ok := o.authenticate(r)
	if !ok {
		if basic {
			w.Header().Set("WWW-Authenticate", `Basic realm="sso"`)
		}
		oauthErr(w, http.StatusUnauthorized, "invalid_client", "")
		return
	}
	if tok := r.PostForm.Get("token"); tok != "" {
		_ = o.Store.RevokeRefreshFamily(r.Context(), oidcstore.Hash(tok), client.ID)
		o.audit(r, "token_revoked", "", client.ClientID, nil)
	}
	writeJSON(w, http.StatusOK, map[string]string{})
}
