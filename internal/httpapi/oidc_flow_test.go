package httpapi

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"sso/internal/jwt"
	"sso/internal/oidcstore"
)

const (
	cbURL    = "https://app.example/auth/callback"
	verifier = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP0123456789"
)

type refreshRec struct {
	rt      oidcstore.RefreshToken
	rotated bool
	revoked bool
}

type fakeStore struct {
	client    *oidcstore.Client
	redirects map[string]bool
	roles     map[string][]string
	codes     map[string]*oidcstore.AuthRequest
	used      map[string]bool
	refresh   map[string]*refreshRec
	revokedU  []string
}

func newStore(secretHash string) *fakeStore {
	return &fakeStore{
		client:    &oidcstore.Client{ID: "cid-1", ClientID: "app", Name: "App", SecretHash: secretHash, Active: true},
		redirects: map[string]bool{"redirect|" + cbURL: true, "post_logout|https://app.example/bye": true},
		roles:     map[string][]string{"u1": {"admin"}},
		codes:     map[string]*oidcstore.AuthRequest{},
		used:      map[string]bool{},
		refresh:   map[string]*refreshRec{},
	}
}

func (f *fakeStore) Client(_ context.Context, id string) (*oidcstore.Client, error) {
	if id == f.client.ClientID {
		return f.client, nil
	}
	return nil, oidcstore.ErrNotFound
}
func (f *fakeStore) RedirectAllowed(_ context.Context, _, uri, kind string) (bool, error) {
	return f.redirects[kind+"|"+uri], nil
}
func (f *fakeStore) Roles(_ context.Context, uid, _ string) ([]string, bool, error) {
	r, ok := f.roles[uid]
	return r, ok, nil
}
func (f *fakeStore) SaveCode(_ context.Context, ar oidcstore.AuthRequest) error {
	c := ar
	f.codes[ar.CodeHash] = &c
	return nil
}
func (f *fakeStore) TakeCode(_ context.Context, h string) (*oidcstore.AuthRequest, error) {
	ar, ok := f.codes[h]
	if !ok || f.used[h] || time.Now().After(ar.ExpiresAt) {
		return nil, oidcstore.ErrCodeInvalid
	}
	f.used[h] = true
	c := *ar
	return &c, nil
}
func (f *fakeStore) SaveRefresh(_ context.Context, rt oidcstore.RefreshToken) error {
	f.refresh[rt.Hash] = &refreshRec{rt: rt}
	return nil
}
func (f *fakeStore) revokeFamily(fam string) {
	for _, r := range f.refresh {
		if r.rt.FamilyID == fam {
			r.revoked = true
		}
	}
}
func (f *fakeStore) RotateRefresh(_ context.Context, h, cid string) (*oidcstore.RefreshToken, oidcstore.RotateResult, error) {
	r, ok := f.refresh[h]
	if !ok || r.rt.ClientID != cid {
		return nil, oidcstore.RotateInvalid, nil
	}
	if r.rotated || r.revoked {
		f.revokeFamily(r.rt.FamilyID)
		return nil, oidcstore.RotateReuse, nil
	}
	if time.Now().After(r.rt.ExpiresAt) {
		return nil, oidcstore.RotateInvalid, nil
	}
	r.rotated = true
	c := r.rt
	return &c, oidcstore.RotateOK, nil
}
func (f *fakeStore) RevokeRefreshFamily(_ context.Context, h, cid string) error {
	if r, ok := f.refresh[h]; ok && r.rt.ClientID == cid {
		f.revokeFamily(r.rt.FamilyID)
	}
	return nil
}
func (f *fakeStore) RevokeUser(_ context.Context, uid string) error {
	f.revokedU = append(f.revokedU, uid)
	return nil
}

type fakeSigner struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func (s fakeSigner) Signer(context.Context) (string, ed25519.PrivateKey, error) {
	return "k1", s.priv, nil
}
func (s fakeSigner) PublicKey(_ context.Context, kid string) (ed25519.PublicKey, error) {
	if kid != "k1" {
		return nil, context.Canceled
	}
	return s.pub, nil
}

type oenv struct {
	o      *OIDC
	e      env
	st     *fakeStore
	logout []string
	sid    string
}

func newOIDC(t *testing.T, secretHash string) *oenv {
	t.Helper()
	e := newEnv(t, false)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := newStore(secretHash)
	oe := &oenv{e: e, st: st}
	oe.o = &OIDC{Issuer: "https://sso.example", Store: st, Keys: fakeSigner{pub, priv}, Auth: e.a,
		GlobalLogout: func(_ context.Context, uid string) { oe.logout = append(oe.logout, uid) }}
	sid, _ := e.s.Create(context.Background(), "u1")
	oe.sid = sid
	return oe
}

func challengeOf(v string) string {
	s := sha256.Sum256([]byte(v))
	return b64(s[:])
}

func authzURL(mod func(url.Values)) string {
	q := url.Values{
		"response_type": {"code"}, "client_id": {"app"}, "redirect_uri": {cbURL},
		"scope": {"openid profile email offline_access"}, "state": {"st1"}, "nonce": {"n1"},
		"code_challenge": {challengeOf(verifier)}, "code_challenge_method": {"S256"},
	}
	if mod != nil {
		mod(q)
	}
	return "/authorize?" + q.Encode()
}

func (oe *oenv) authorize(target string, withSession bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	if withSession {
		req.AddCookie(&http.Cookie{Name: cookieSession, Value: oe.sid})
	}
	rec := httptest.NewRecorder()
	oe.o.Authorize(rec, req)
	return rec
}

func loc(t *testing.T, rec *httptest.ResponseRecorder) *url.URL {
	t.Helper()
	u, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (oe *oenv) getCode(t *testing.T) string {
	t.Helper()
	rec := oe.authorize(authzURL(nil), true)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("authorize: %d %s", rec.Code, rec.Body.String())
	}
	u := loc(t, rec)
	if u.Query().Get("state") != "st1" || u.Query().Get("iss") != "https://sso.example" || u.Query().Get("code") == "" {
		t.Fatalf("redirect tidak lengkap: %s", u)
	}
	return u.Query().Get("code")
}

func (oe *oenv) token(form url.Values, user, pass string) (*httptest.ResponseRecorder, map[string]any) {
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	rec := httptest.NewRecorder()
	oe.o.Token(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec, out
}

func codeForm(code string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "client_id": {"app"}, "code": {code},
		"code_verifier": {verifier}, "redirect_uri": {cbURL}}
}

func TestAuthorizeClientAsing(t *testing.T) {
	oe := newOIDC(t, "")
	rec := oe.authorize(authzURL(func(q url.Values) { q.Set("client_id", "asing") }), true)
	if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
		t.Fatalf("client asing: halaman galat tanpa redirect, dapat %d", rec.Code)
	}
}

func TestAuthorizeRedirectTidakTerdaftar(t *testing.T) {
	oe := newOIDC(t, "")
	for _, bad := range []string{"https://evil.example/cb", cbURL + "/", "https://app.example/auth/callback?x=1", ""} {
		rec := oe.authorize(authzURL(func(q url.Values) { q.Set("redirect_uri", bad) }), true)
		if rec.Code != http.StatusBadRequest || rec.Header().Get("Location") != "" {
			t.Fatalf("%q: harus 400 tanpa redirect, dapat %d", bad, rec.Code)
		}
	}
	if len(oe.st.codes) != 0 {
		t.Fatal("tidak boleh ada kode terbit")
	}
}

func TestAuthorizeBelumLogin(t *testing.T) {
	oe := newOIDC(t, "")
	target := authzURL(nil)
	rec := oe.authorize(target, false)
	l := loc(t, rec)
	if rec.Code != http.StatusSeeOther || l.Path != "/login" {
		t.Fatalf("harus ke /login: %d %s", rec.Code, l)
	}
	if l.Query().Get("next") != target {
		t.Fatalf("next harus membawa permintaan authorize utuh: %q", l.Query().Get("next"))
	}
	rec = oe.authorize(authzURL(func(q url.Values) { q.Set("prompt", "none") }), false)
	if loc(t, rec).Query().Get("error") != "login_required" {
		t.Fatal("prompt=none harus login_required")
	}
}

func TestAuthorizeParameterBuruk(t *testing.T) {
	oe := newOIDC(t, "")
	cases := map[string]struct {
		mod  func(url.Values)
		want string
	}{
		"tanpa PKCE":      {func(q url.Values) { q.Del("code_challenge") }, "invalid_request"},
		"plain":           {func(q url.Values) { q.Set("code_challenge_method", "plain") }, "invalid_request"},
		"challenge rusak": {func(q url.Values) { q.Set("code_challenge", "pendek") }, "invalid_request"},
		"tipe implicit":   {func(q url.Values) { q.Set("response_type", "token") }, "unsupported_response_type"},
		"tanpa openid":    {func(q url.Values) { q.Set("scope", "profile") }, "invalid_scope"},
		"scope asing":     {func(q url.Values) { q.Set("scope", "openid admin") }, "invalid_scope"},
	}
	for name, c := range cases {
		rec := oe.authorize(authzURL(c.mod), true)
		l := loc(t, rec)
		if rec.Code != http.StatusSeeOther || l.Query().Get("error") != c.want || l.Query().Get("state") != "st1" || l.Query().Get("code") != "" {
			t.Errorf("%s: want %s, dapat %d %s", name, c.want, rec.Code, l)
		}
	}
	if len(oe.st.codes) != 0 {
		t.Fatal("tidak boleh ada kode terbit")
	}
}

func TestAuthorizeTanpaAkses(t *testing.T) {
	oe := newOIDC(t, "")
	delete(oe.st.roles, "u1")
	l := loc(t, oe.authorize(authzURL(nil), true))
	if l.Query().Get("error") != "access_denied" || l.Query().Get("code") != "" {
		t.Fatalf("tanpa app_access harus access_denied: %s", l)
	}
}

func TestAlurLengkap(t *testing.T) {
	oe := newOIDC(t, "")
	code := oe.getCode(t)
	rec, out := oe.token(codeForm(code), "", "")
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("token: %d %s", rec.Code, rec.Body.String())
	}
	for _, k := range []string{"access_token", "id_token", "refresh_token"} {
		if s, _ := out[k].(string); s == "" {
			t.Fatalf("%s hilang", k)
		}
	}
	if out["token_type"] != "Bearer" || out["expires_in"].(float64) != 900 {
		t.Fatalf("meta token salah: %v", out)
	}
	kf := oe.o.keyFunc(context.Background())
	idc, err := jwt.Parse(out["id_token"].(string), kf)
	if err != nil {
		t.Fatal(err)
	}
	if jwt.Str(idc, "iss") != "https://sso.example" || jwt.Str(idc, "aud") != "app" || jwt.Str(idc, "sub") != "u1" ||
		jwt.Str(idc, "nonce") != "n1" || jwt.Str(idc, "email") != "a@b.co" || jwt.Str(idc, "token_use") != "id" {
		t.Fatalf("klaim id_token salah: %v", idc)
	}
	// access token tidak boleh dipakai sebagai id_token_hint dan sebaliknya
	if _, ok := oe.st.refresh[oidcstore.Hash(out["refresh_token"].(string))]; !ok {
		t.Fatal("refresh token harus tersimpan sebagai hash")
	}
	// kode tidak bisa dipakai dua kali
	rec, out = oe.token(codeForm(code), "", "")
	if rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("kode kedua harus invalid_grant: %d %v", rec.Code, out)
	}
}

func TestTokenKodeSalah(t *testing.T) {
	oe := newOIDC(t, "")
	code := oe.getCode(t)
	bad := codeForm(code)
	bad.Set("code_verifier", strings.Repeat("x", 50))
	if rec, out := oe.token(bad, "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("PKCE salah: %d %v", rec.Code, out)
	}
	// kode sudah terbakar oleh percobaan gagal
	if rec, _ := oe.token(codeForm(code), "", ""); rec.Code != http.StatusBadRequest {
		t.Fatal("kode harus terbakar setelah percobaan, walau PKCE salah")
	}
	code = oe.getCode(t)
	bad = codeForm(code)
	bad.Set("redirect_uri", "https://app.example/lain")
	if rec, out := oe.token(bad, "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("redirect_uri beda: %d %v", rec.Code, out)
	}
	code = oe.getCode(t)
	bad = codeForm(code)
	bad.Del("code_verifier")
	if rec, out := oe.token(bad, "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_request" {
		t.Fatalf("tanpa verifier: %d %v", rec.Code, out)
	}
}

func TestTokenKodeKedaluwarsa(t *testing.T) {
	oe := newOIDC(t, "")
	code := oe.getCode(t)
	for _, ar := range oe.st.codes {
		ar.ExpiresAt = time.Now().Add(-time.Second)
	}
	if rec, out := oe.token(codeForm(code), "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("kode kedaluwarsa: %d %v", rec.Code, out)
	}
}

func TestTokenClientConfidential(t *testing.T) {
	oe := newOIDC(t, oidcstore.Hash("rahasia-benar"))
	code := oe.getCode(t)
	form := codeForm(code)
	form.Del("client_id")
	if rec, out := oe.token(form, "app", "salah"); rec.Code != http.StatusUnauthorized || out["error"] != "invalid_client" ||
		rec.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("secret salah: %d %v", rec.Code, out)
	}
	if rec, out := oe.token(codeForm(code), "", ""); rec.Code != http.StatusUnauthorized || out["error"] != "invalid_client" {
		t.Fatalf("tanpa secret: %d %v", rec.Code, out)
	}
	// percobaan gagal karena autentikasi client tidak membakar kode
	if rec, _ := oe.token(form, "app", "rahasia-benar"); rec.Code != http.StatusOK {
		t.Fatalf("secret benar harus lolos: %d", rec.Code)
	}
}

func TestTokenGrantAneh(t *testing.T) {
	oe := newOIDC(t, "")
	for gt, want := range map[string]string{"password": "unsupported_grant_type", "client_credentials": "unsupported_grant_type", "": "invalid_request"} {
		rec, out := oe.token(url.Values{"grant_type": {gt}, "client_id": {"app"}}, "", "")
		if rec.Code != http.StatusBadRequest || out["error"] != want {
			t.Errorf("grant %q: %d %v", gt, rec.Code, out)
		}
	}
}

func TestRefreshRotasiDanReuse(t *testing.T) {
	oe := newOIDC(t, "")
	_, first := oe.token(codeForm(oe.getCode(t)), "", "")
	rt1 := first["refresh_token"].(string)
	form := func(rt string) url.Values {
		return url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}
	}
	rec, second := oe.token(form(rt1), "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh: %d %v", rec.Code, second)
	}
	rt2 := second["refresh_token"].(string)
	if rt2 == rt1 {
		t.Fatal("refresh token harus dirotasi")
	}
	if _, has := second["id_token"]; !has {
		t.Fatal("scope openid harus tetap menghasilkan id_token")
	}
	idc, _ := jwt.Parse(second["id_token"].(string), oe.o.keyFunc(context.Background()))
	if _, has := idc["nonce"]; has {
		t.Fatal("id_token hasil refresh tidak boleh membawa nonce")
	}
	// pakai ulang token lama -> seluruh family dicabut, termasuk rt2
	if rec, out := oe.token(form(rt1), "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("reuse harus invalid_grant: %d %v", rec.Code, out)
	}
	if rec, _ := oe.token(form(rt2), "", ""); rec.Code != http.StatusBadRequest {
		t.Fatal("rt2 harus ikut tercabut setelah reuse terdeteksi")
	}
	if rec, _ := oe.token(form("acak-tidak-dikenal"), "", ""); rec.Code != http.StatusBadRequest {
		t.Fatal("token tak dikenal harus ditolak")
	}
}

// Client lain yang memegang refresh token ini ditolak tanpa menghabiskan atau mencabut token.
func TestRefreshClientLainTidakMenghabiskanToken(t *testing.T) {
	oe := newOIDC(t, "")
	_, first := oe.token(codeForm(oe.getCode(t)), "", "")
	rt := first["refresh_token"].(string)
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}
	oe.st.client.ID = "cid-2" // simulasi client berbeda dari pemilik token
	if rec, out := oe.token(form, "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("client lain harus invalid_grant: %d %v", rec.Code, out)
	}
	oe.st.client.ID = "cid-1"
	if rec, out := oe.token(form, "", ""); rec.Code != http.StatusOK {
		t.Fatalf("pemilik sah harus tetap bisa refresh: %d %v", rec.Code, out)
	}
}

func TestRefreshAksesDicabut(t *testing.T) {
	oe := newOIDC(t, "")
	_, first := oe.token(codeForm(oe.getCode(t)), "", "")
	delete(oe.st.roles, "u1")
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {first["refresh_token"].(string)}}
	if rec, out := oe.token(form, "", ""); rec.Code != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("akses dicabut harus menolak refresh: %d %v", rec.Code, out)
	}
}

func TestUserInfo(t *testing.T) {
	oe := newOIDC(t, "")
	_, tok := oe.token(codeForm(oe.getCode(t)), "", "")
	call := func(h string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
		if h != "" {
			req.Header.Set("Authorization", h)
		}
		rec := httptest.NewRecorder()
		oe.o.UserInfo(rec, req)
		return rec
	}
	rec := call("Bearer " + tok["access_token"].(string))
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if rec.Code != http.StatusOK || out["sub"] != "u1" || out["email"] != "a@b.co" {
		t.Fatalf("userinfo: %d %s", rec.Code, rec.Body.String())
	}
	for name, h := range map[string]string{
		"tanpa header": "", "bukan bearer": "Basic abc",
		"id_token": "Bearer " + tok["id_token"].(string),
		"sampah":   "Bearer abc.def.ghi",
	} {
		if r := call(h); r.Code != http.StatusUnauthorized || r.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: harus 401, dapat %d", name, r.Code)
		}
	}
	delete(oe.st.roles, "u1")
	if r := call("Bearer " + tok["access_token"].(string)); r.Code != http.StatusUnauthorized {
		t.Fatalf("akses dicabut harus 401, dapat %d", r.Code)
	}
}

func TestEndSession(t *testing.T) {
	oe := newOIDC(t, "")
	_, tok := oe.token(codeForm(oe.getCode(t)), "", "")
	do := func(q url.Values) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		oe.o.EndSession(rec, httptest.NewRequest(http.MethodGet, "/logout?"+q.Encode(), nil))
		return rec
	}
	// tanpa hint: tidak ada yang dimatikan
	if rec := do(url.Values{}); rec.Code != http.StatusSeeOther || len(oe.logout) != 0 {
		t.Fatalf("tanpa hint tidak boleh logout: %d %v", rec.Code, oe.logout)
	}
	// access_token bukan id_token_hint yang sah
	if do(url.Values{"id_token_hint": {tok["access_token"].(string)}}); len(oe.logout) != 0 {
		t.Fatal("access token tidak boleh dipakai sebagai hint")
	}
	rec := do(url.Values{"id_token_hint": {tok["id_token"].(string)}, "post_logout_redirect_uri": {"https://app.example/bye"}, "state": {"s9"}})
	l := loc(t, rec)
	if len(oe.logout) != 1 || oe.logout[0] != "u1" || l.Host != "app.example" || l.Query().Get("state") != "s9" {
		t.Fatalf("logout global gagal: %v %s", oe.logout, l)
	}
	// post_logout_redirect_uri tak terdaftar -> tidak diikuti
	rec = do(url.Values{"id_token_hint": {tok["id_token"].(string)}, "post_logout_redirect_uri": {"https://evil.example/x"}})
	if l := loc(t, rec); l.Host != "" || l.Path != "/login" {
		t.Fatalf("redirect tak terdaftar tidak boleh diikuti: %s", l)
	}
}

func TestRevoke(t *testing.T) {
	oe := newOIDC(t, "")
	_, tok := oe.token(codeForm(oe.getCode(t)), "", "")
	rt := tok["refresh_token"].(string)
	post := func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		oe.o.Revoke(rec, req)
		return rec
	}
	if rec := post(url.Values{"client_id": {"app"}, "token": {"tak-dikenal"}}); rec.Code != http.StatusOK {
		t.Fatalf("token tak dikenal tetap 200: %d", rec.Code)
	}
	if rec := post(url.Values{"client_id": {"app"}, "token": {rt}}); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d", rec.Code)
	}
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"app"}, "refresh_token": {rt}}
	if rec, _ := oe.token(form, "", ""); rec.Code != http.StatusBadRequest {
		t.Fatal("token yang dicabut tidak boleh bisa dipakai")
	}
	if rec := post(url.Values{"client_id": {"tidak-ada"}, "token": {rt}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("client asing: %d", rec.Code)
	}
}

func TestParseScopesDanChallenge(t *testing.T) {
	if _, ok := parseScopes("openid email email"); !ok {
		t.Fatal("scope valid")
	}
	if got, _ := parseScopes("openid email email"); len(got) != 2 {
		t.Fatalf("duplikat harus dibuang: %v", got)
	}
	if validChallenge(strings.Repeat("a", 42)) || validChallenge(strings.Repeat("a", 43)+"=") || !validChallenge(strings.Repeat("A", 43)) {
		t.Fatal("validChallenge salah")
	}
}
