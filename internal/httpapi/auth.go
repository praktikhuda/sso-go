package httpapi

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"html/template"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"sso/internal/audit"
	"sso/internal/password"
	"sso/internal/session"
	"sso/internal/user"
)

//go:embed web/templates/*.html web/static/*
var webFS embed.FS

const (
	cookieSession     = "sso_session"
	cookieCSRF        = "sso_csrf"
	genericLoginError = "Email atau password salah, atau akun sedang dikunci sementara."
)

type Accounts interface {
	ByEmail(ctx context.Context, email string) (*user.Account, error)
	ByID(ctx context.Context, id string) (*user.Account, error)
	Fail(ctx context.Context, id string) (bool, error)
	Succeed(ctx context.Context, id string) error
}

type Sessions interface {
	Create(ctx context.Context, userID string) (string, error)
	Get(ctx context.Context, id string) (*session.Session, error)
	Destroy(ctx context.Context, id string) error
}

type Limiter interface {
	Allow(ctx context.Context, key string, max int64, window time.Duration) (bool, error)
}

// Auth menampung dependensi halaman login, beranda, dan logout.
type Auth struct {
	Users    Accounts
	Sessions Sessions
	Limit    Limiter
	Audit    audit.Logger
	Params   password.Params
	Secret   []byte // untuk HMAC token CSRF
	Secure   bool   // flag Secure pada cookie (issuer https)
	MaxAge   time.Duration
	// CookieDomain dipakai hanya untuk menghapus cookie sesi yang dipasang dengan Domain (portal akun).
	CookieDomain string
	// OnLogout dipanggil saat user keluar (logout global: matikan semua sesi dan refresh token).
	OnLogout func(ctx context.Context, userID string)
	tpl      *template.Template
}

func NewAuth(a Auth) (*Auth, error) {
	t, err := template.ParseFS(webFS, "web/templates/*.html")
	if err != nil {
		return nil, err
	}
	a.tpl = t
	if a.MaxAge == 0 {
		a.MaxAge = 7 * 24 * time.Hour
	}
	return &a, nil
}

// StaticHandler melayani CSS lokal (tanpa CDN).
func StaticHandler() http.Handler {
	sub, _ := fs.Sub(webFS, "web/static")
	return http.StripPrefix("/static/", http.FileServerFS(sub))
}

// SecureHeaders memasang header keamanan dasar untuk semua respons.
func SecureHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

type page struct {
	Error string
	CSRF  string
	Next  string
	Email string
	User  *user.Account
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (a *Auth) sign(s string) string {
	m := hmac.New(sha256.New, a.Secret)
	m.Write([]byte("csrf:" + s))
	return b64(m.Sum(nil))
}

func (a *Auth) newCSRF() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	n := b64(b)
	return n + "." + a.sign(n)
}

func (a *Auth) csrfValid(r *http.Request) bool {
	c, err := r.Cookie(cookieCSRF)
	if err != nil {
		return false
	}
	f := r.PostFormValue("csrf")
	if f == "" || subtle.ConstantTimeCompare([]byte(c.Value), []byte(f)) != 1 {
		return false
	}
	parts := strings.SplitN(f, ".", 2)
	return len(parts) == 2 && hmac.Equal([]byte(a.sign(parts[0])), []byte(parts[1]))
}

func (a *Auth) setCookie(w http.ResponseWriter, name, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: val, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: a.Secure, SameSite: http.SameSiteLaxMode,
	})
}

// clearSession menghapus cookie sesi host-only dan, bila ada, varian ber-Domain.
func (a *Auth) clearSession(w http.ResponseWriter) {
	a.setCookie(w, cookieSession, "", -1)
	if a.CookieDomain != "" {
		http.SetCookie(w, &http.Cookie{
			Name: cookieSession, Value: "", Path: "/", Domain: a.CookieDomain, MaxAge: -1,
			HttpOnly: true, Secure: a.Secure, SameSite: http.SameSiteLaxMode,
		})
	}
}

func (a *Auth) render(w http.ResponseWriter, code int, name string, p page) {
	p.CSRF = a.newCSRF()
	a.setCookie(w, cookieCSRF, p.CSRF, 3600)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = a.tpl.ExecuteTemplate(w, name, p)
}

// clientIP memakai CF-Connecting-IP (origin hanya terjangkau lewat tunnel Cloudflare).
func clientIP(r *http.Request) string {
	if v := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); v != "" {
		if ip := net.ParseIP(v); ip != nil {
			return ip.String()
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return ""
}

// safeNext hanya menerima path lokal; selain itu kembali ke "/".
func safeNext(n string) string {
	if n == "" || len(n) > 2048 || n[0] != '/' {
		return "/"
	}
	if len(n) > 1 && (n[1] == '/' || n[1] == 92) {
		return "/"
	}
	for _, r := range n {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	u, err := url.Parse(n)
	if err != nil || u.IsAbs() || u.Host != "" {
		return "/"
	}
	return n
}

// current mengembalikan akun dari cookie sesi, atau nil.
func (a *Auth) current(r *http.Request) *user.Account {
	c, err := r.Cookie(cookieSession)
	if err != nil {
		return nil
	}
	s, err := a.Sessions.Get(r.Context(), c.Value)
	if err != nil {
		return nil
	}
	acc, err := a.Users.ByID(r.Context(), s.UserID)
	if err != nil || !acc.Active {
		return nil
	}
	return acc
}

func (a *Auth) event(r *http.Request, name, uid string, detail map[string]any) {
	if a.Audit == nil {
		return
	}
	a.Audit.Log(audit.Event{Name: name, UserID: uid, IP: clientIP(r), UserAgent: r.UserAgent(), Detail: detail})
}

func (a *Auth) errorPage(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = a.tpl.ExecuteTemplate(w, "error.html", page{Error: msg})
}

func (a *Auth) LoginForm(w http.ResponseWriter, r *http.Request) {
	next := safeNext(r.URL.Query().Get("next"))
	if a.current(r) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, "login.html", page{Next: next})
}

func (a *Auth) LoginSubmit(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		a.render(w, http.StatusBadRequest, "login.html", page{Error: "Permintaan tidak valid."})
		return
	}
	next := safeNext(r.PostFormValue("next"))
	rawEmail := r.PostFormValue("email")
	if !a.csrfValid(r) {
		a.event(r, "login_csrf_fail", "", nil)
		a.render(w, http.StatusBadRequest, "login.html", page{Error: "Sesi formulir kedaluwarsa. Coba lagi.", Next: next, Email: rawEmail})
		return
	}
	ctx := r.Context()
	email, emailErr := user.NormalizeEmail(rawEmail)
	pw := r.PostFormValue("password")

	// Rate limit per IP dan per email (hash, agar tidak menyimpan PII di Redis).
	ipKey := "sso:rl:login:ip:" + clientIP(r)
	emKey := "sso:rl:login:em:" + hex.EncodeToString(sha256Sum(email))
	okIP, err1 := a.Limit.Allow(ctx, ipKey, 20, 5*time.Minute)
	okEm, err2 := a.Limit.Allow(ctx, emKey, 10, 15*time.Minute)
	if err1 != nil || err2 != nil {
		a.render(w, http.StatusServiceUnavailable, "login.html", page{Error: "Layanan sedang bermasalah. Coba beberapa saat lagi.", Next: next})
		return
	}
	if !okIP || !okEm {
		a.event(r, "login_rate_limited", "", nil)
		w.Header().Set("Retry-After", "300")
		a.render(w, http.StatusTooManyRequests, "login.html", page{Error: "Terlalu banyak percobaan. Tunggu beberapa menit.", Next: next})
		return
	}

	fail := func(uid, reason string) {
		a.event(r, "login_fail", uid, map[string]any{"reason": reason})
		a.render(w, http.StatusUnauthorized, "login.html", page{Error: genericLoginError, Next: next, Email: rawEmail})
	}

	if emailErr != nil || pw == "" {
		password.DummyVerify(pw, a.Params)
		fail("", "input")
		return
	}
	acc, err := a.Users.ByEmail(ctx, email)
	if err != nil || acc.Hash == "" {
		password.DummyVerify(pw, a.Params)
		fail("", "unknown")
		return
	}
	if acc.LockedUntil != nil && acc.LockedUntil.After(time.Now()) {
		password.DummyVerify(pw, a.Params) // samakan waktu respons
		fail(acc.ID, "locked")
		return
	}
	match, verr := password.Verify(pw, acc.Hash)
	if verr != nil || !match {
		locked, _ := a.Users.Fail(ctx, acc.ID)
		if locked {
			a.event(r, "lockout", acc.ID, nil)
		}
		fail(acc.ID, "password")
		return
	}
	if !acc.Active {
		fail(acc.ID, "disabled")
		return
	}
	if err := a.Users.Succeed(ctx, acc.ID); err != nil {
		a.render(w, http.StatusServiceUnavailable, "login.html", page{Error: "Layanan sedang bermasalah. Coba beberapa saat lagi.", Next: next})
		return
	}
	sid, err := a.Sessions.Create(ctx, acc.ID)
	if err != nil {
		a.render(w, http.StatusServiceUnavailable, "login.html", page{Error: "Layanan sedang bermasalah. Coba beberapa saat lagi.", Next: next})
		return
	}
	a.setCookie(w, cookieSession, sid, int(a.MaxAge.Seconds()))
	a.event(r, "login_ok", acc.ID, nil)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (a *Auth) Home(w http.ResponseWriter, r *http.Request) {
	acc := a.current(r)
	if acc == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	a.render(w, http.StatusOK, "home.html", page{User: acc})
}

func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = r.ParseForm()
	if !a.csrfValid(r) {
		http.Error(w, "permintaan tidak valid", http.StatusBadRequest)
		return
	}
	uid := ""
	if c, err := r.Cookie(cookieSession); err == nil {
		if s, err := a.Sessions.Get(r.Context(), c.Value); err == nil {
			uid = s.UserID
		}
		_ = a.Sessions.Destroy(r.Context(), c.Value)
	}
	if uid != "" && a.OnLogout != nil {
		a.OnLogout(r.Context(), uid)
	}
	a.clearSession(w)
	a.event(r, "logout", uid, nil)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func sha256Sum(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}
