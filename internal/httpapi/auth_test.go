package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"sso/internal/audit"
	"sso/internal/password"
	"sso/internal/session"
	"sso/internal/user"
)

var fastParams = password.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}

type fakeUsers struct {
	byEmail map[string]*user.Account
	fails   int
	ok      int
}

func (f *fakeUsers) ByEmail(_ context.Context, e string) (*user.Account, error) {
	if a, ok := f.byEmail[e]; ok {
		return a, nil
	}
	return nil, user.ErrNotFound
}
func (f *fakeUsers) ByID(_ context.Context, id string) (*user.Account, error) {
	for _, a := range f.byEmail {
		if a.ID == id {
			return a, nil
		}
	}
	return nil, user.ErrNotFound
}
func (f *fakeUsers) Fail(context.Context, string) (bool, error) { f.fails++; return false, nil }
func (f *fakeUsers) Succeed(context.Context, string) error      { f.ok++; return nil }

type fakeSessions struct{ m map[string]string }

func (f *fakeSessions) Create(_ context.Context, uid string) (string, error) {
	id := "sid-" + uid
	f.m[id] = uid
	return id, nil
}
func (f *fakeSessions) Get(_ context.Context, id string) (*session.Session, error) {
	if u, ok := f.m[id]; ok {
		return &session.Session{UserID: u}, nil
	}
	return nil, session.ErrNoSession
}
func (f *fakeSessions) Destroy(_ context.Context, id string) error { delete(f.m, id); return nil }

type fakeLimit struct{ deny bool }

func (f fakeLimit) Allow(context.Context, string, int64, time.Duration) (bool, error) {
	return !f.deny, nil
}

type fakeAudit struct{ events []string }

func (f *fakeAudit) Log(e audit.Event) { f.events = append(f.events, e.Name) }

type env struct {
	a  *Auth
	u  *fakeUsers
	s  *fakeSessions
	au *fakeAudit
}

func newEnv(t *testing.T, deny bool) env {
	t.Helper()
	hash, err := password.Hash("password-benar-123", fastParams)
	if err != nil {
		t.Fatal(err)
	}
	u := &fakeUsers{byEmail: map[string]*user.Account{
		"a@b.co": {ID: "u1", Email: "a@b.co", Hash: hash, Active: true},
	}}
	s := &fakeSessions{m: map[string]string{}}
	au := &fakeAudit{}
	a, err := NewAuth(Auth{Users: u, Sessions: s, Limit: fakeLimit{deny: deny}, Audit: au,
		Params: fastParams, Secret: []byte("0123456789abcdef0123456789abcdef"), Secure: true})
	if err != nil {
		t.Fatal(err)
	}
	return env{a, u, s, au}
}

// csrfPair mengambil cookie + token dari GET /login.
func csrfPair(t *testing.T, a *Auth) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	a.LoginForm(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	for _, c := range rec.Result().Cookies() {
		if c.Name == cookieCSRF {
			return c
		}
	}
	t.Fatal("cookie csrf tidak ada")
	return nil
}

func postLogin(a *Auth, c *http.Cookie, email, pw, csrf string) *httptest.ResponseRecorder {
	form := url.Values{"email": {email}, "password": {pw}, "csrf": {csrf}, "next": {"/"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if c != nil {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	a.LoginSubmit(rec, req)
	return rec
}

func TestLoginSukses(t *testing.T) {
	e := newEnv(t, false)
	c := csrfPair(t, e.a)
	rec := postLogin(e.a, c, "A@B.co", "password-benar-123", c.Value)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("want 303 got %d: %s", rec.Code, rec.Body.String())
	}
	var sc *http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == cookieSession {
			sc = ck
		}
	}
	if sc == nil || !sc.HttpOnly || !sc.Secure || sc.SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie sesi harus HttpOnly+Secure+Lax: %+v", sc)
	}
	if e.u.ok != 1 || len(e.au.events) == 0 || e.au.events[len(e.au.events)-1] != "login_ok" {
		t.Fatalf("Succeed/audit tidak tercatat: %d %v", e.u.ok, e.au.events)
	}
}

func TestLoginGagalPesanSama(t *testing.T) {
	e := newEnv(t, false)
	c := csrfPair(t, e.a)
	salah := postLogin(e.a, c, "a@b.co", "salah-salah-123", c.Value)
	asing := postLogin(e.a, c, "tidak@ada.co", "salah-salah-123", c.Value)
	if salah.Code != http.StatusUnauthorized || asing.Code != http.StatusUnauthorized {
		t.Fatalf("harus 401: %d %d", salah.Code, asing.Code)
	}
	if !strings.Contains(salah.Body.String(), genericLoginError) || !strings.Contains(asing.Body.String(), genericLoginError) {
		t.Fatal("pesan error harus generik dan sama")
	}
	if e.u.fails != 1 {
		t.Fatalf("hanya akun nyata yang dihitung gagal, dapat %d", e.u.fails)
	}
}

func TestLoginCSRF(t *testing.T) {
	e := newEnv(t, false)
	c := csrfPair(t, e.a)
	if rec := postLogin(e.a, nil, "a@b.co", "password-benar-123", c.Value); rec.Code != http.StatusBadRequest {
		t.Fatalf("tanpa cookie csrf harus 400, dapat %d", rec.Code)
	}
	if rec := postLogin(e.a, c, "a@b.co", "password-benar-123", "palsu"); rec.Code != http.StatusBadRequest {
		t.Fatalf("token palsu harus 400, dapat %d", rec.Code)
	}
	forged := &http.Cookie{Name: cookieCSRF, Value: "abc.def"}
	if rec := postLogin(e.a, forged, "a@b.co", "password-benar-123", "abc.def"); rec.Code != http.StatusBadRequest {
		t.Fatalf("token tanpa HMAC valid harus 400, dapat %d", rec.Code)
	}
	if len(e.s.m) != 0 {
		t.Fatal("tidak boleh ada sesi terbentuk")
	}
}

func TestLoginTerkunciDanNonaktif(t *testing.T) {
	e := newEnv(t, false)
	future := time.Now().Add(time.Hour)
	e.u.byEmail["a@b.co"].LockedUntil = &future
	c := csrfPair(t, e.a)
	if rec := postLogin(e.a, c, "a@b.co", "password-benar-123", c.Value); rec.Code != http.StatusUnauthorized {
		t.Fatalf("akun terkunci harus 401, dapat %d", rec.Code)
	}
	e.u.byEmail["a@b.co"].LockedUntil = nil
	e.u.byEmail["a@b.co"].Active = false
	if rec := postLogin(e.a, c, "a@b.co", "password-benar-123", c.Value); rec.Code != http.StatusUnauthorized {
		t.Fatalf("akun nonaktif harus 401, dapat %d", rec.Code)
	}
	if len(e.s.m) != 0 {
		t.Fatal("tidak boleh ada sesi terbentuk")
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t, true)
	c := csrfPair(t, e.a)
	rec := postLogin(e.a, c, "a@b.co", "password-benar-123", c.Value)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("harus 429 + Retry-After, dapat %d", rec.Code)
	}
}

func TestHomeDanLogout(t *testing.T) {
	e := newEnv(t, false)
	rec := httptest.NewRecorder()
	e.a.Home(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("tanpa sesi harus redirect ke /login: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	c := csrfPair(t, e.a)
	login := postLogin(e.a, c, "a@b.co", "password-benar-123", c.Value)
	var sc *http.Cookie
	for _, ck := range login.Result().Cookies() {
		if ck.Name == cookieSession {
			sc = ck
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(sc)
	rec = httptest.NewRecorder()
	e.a.Home(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "a@b.co") {
		t.Fatalf("dengan sesi harus 200 berisi email: %d", rec.Code)
	}
	// logout tanpa CSRF ditolak
	form := url.Values{}
	bad := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form.Encode()))
	bad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	bad.AddCookie(sc)
	rec = httptest.NewRecorder()
	e.a.Logout(rec, bad)
	if rec.Code != http.StatusBadRequest || len(e.s.m) != 1 {
		t.Fatalf("logout tanpa csrf harus ditolak: %d", rec.Code)
	}
	// logout dengan CSRF menghapus sesi
	form = url.Values{"csrf": {c.Value}}
	ok := httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader(form.Encode()))
	ok.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	ok.AddCookie(sc)
	ok.AddCookie(c)
	rec = httptest.NewRecorder()
	e.a.Logout(rec, ok)
	if rec.Code != http.StatusSeeOther || len(e.s.m) != 0 {
		t.Fatalf("logout harus menghapus sesi: %d sesi=%d", rec.Code, len(e.s.m))
	}
}

func TestSafeNext(t *testing.T) {
	cases := map[string]string{
		"":                     "/",
		"/dashboard":           "/dashboard",
		"/authorize?a=1&b=2":   "/authorize?a=1&b=2",
		"//evil.com":           "/",
		"/\\evil.com":          "/",
		"https://evil.com":     "/",
		"javascript:alert(1)":  "/",
		"/ok\nSet-Cookie: x=1": "/",
	}
	for in, want := range cases {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q)=%q want %q", in, got, want)
		}
	}
}

func TestSecureHeaders(t *testing.T) {
	h := SecureHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	for _, k := range []string{"Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options"} {
		if rec.Header().Get(k) == "" {
			t.Errorf("header %s hilang", k)
		}
	}
}
