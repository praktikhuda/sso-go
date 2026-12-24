package httpapi

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"sso/internal/audit"
	"sso/internal/jwt"
	"sso/internal/oidcstore"
	"sso/internal/password"
	"sso/internal/session"
	"sso/internal/user"
)

type AccountAPI struct {
	Auth         *Auth
	OIDC         *OIDC
	AuditReader  audit.Reader
	SessionStore *session.Store
	Store        oidcstore.PG
	CORSOrigins  []string
	CookieDomain string
}

// cors menangani preflight dan menyetel header CORS. Mengembalikan true jika request adalah OPTIONS.
func (a *AccountAPI) cors(w http.ResponseWriter, r *http.Request) bool {
	w.Header().Add("Vary", "Origin")
	origin := r.Header.Get("Origin")
	if origin == "" {
		return false
	}
	allowed := false
	for _, o := range a.CORSOrigins {
		if o != "*" && o == origin {
			allowed = true
			break
		}
	}
	if !allowed {
		if r.Method == http.MethodPost {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden_origin"})
			return true
		}
		return false
	}

	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, X-Requested-With")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return true
	}
	if r.Method == http.MethodPost && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "unsupported_media_type"})
		return true
	}
	return false
}

// authenticate memeriksa autentikasi dari cookie sso_session atau Bearer access_token.
func (a *AccountAPI) authenticate(r *http.Request) (*user.Account, string, error) {
	ctx := r.Context()

	// 1. Coba dari Cookie Sesi SSO
	if acc := a.Auth.current(r); acc != nil {
		c, _ := r.Cookie(cookieSession)
		sid := ""
		if c != nil {
			sid = c.Value
		}
		return acc, sid, nil
	}

	// 2. Coba dari Bearer Access Token
	authHdr := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(authHdr) > len(p) && strings.EqualFold(authHdr[:len(p)], p) {
		tok := strings.TrimSpace(authHdr[len(p):])
		if a.OIDC != nil {
			claims, err := jwt.Parse(tok, a.OIDC.keyFunc(ctx))
			if err == nil && jwt.Str(claims, "iss") == a.OIDC.Issuer && jwt.Str(claims, "token_use") == "access" && !jwt.Expired(claims, time.Now()) {
				acc, err := a.Auth.Users.ByID(ctx, jwt.Str(claims, "sub"))
				if err == nil && acc.Active {
					return acc, "", nil
				}
			}
		}
	}

	return nil, "", ErrUnauthenticated
}

var ErrUnauthenticated = errUnauthorized("unauthenticated")

type errUnauthorized string

func (e errUnauthorized) Error() string { return string(e) }

// Login: POST /api/auth/login
// Menerima JSON {email, password} dari Frontend Nuxt akun.praktik.web.id
func (a *AccountAPI) Login(w http.ResponseWriter, r *http.Request) {
	if a.cors(w, r) {
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "Format data tidak valid"})
		return
	}

	ctx := r.Context()
	email, emailErr := user.NormalizeEmail(req.Email)
	pw := req.Password

	// Rate limiting
	ipKey := "sso:rl:login:ip:" + clientIP(r)
	emKey := "sso:rl:login:em:" + hex.EncodeToString(sha256Sum(email))
	okIP, err1 := a.Auth.Limit.Allow(ctx, ipKey, 20, 5*time.Minute)
	okEm, err2 := a.Auth.Limit.Allow(ctx, emKey, 10, 15*time.Minute)
	if err1 != nil || err2 != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable", "message": "Layanan sedang bermasalah. Coba sebentar lagi."})
		return
	}
	if !okIP || !okEm {
		a.Auth.event(r, "login_rate_limited", "", nil)
		w.Header().Set("Retry-After", "300")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "rate_limited", "message": "Terlalu banyak percobaan masuk. Tunggu beberapa menit."})
		return
	}

	fail := func(uid, reason string) {
		a.Auth.event(r, "login_fail", uid, map[string]any{"reason": reason})
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": genericLoginError})
	}

	if emailErr != nil || pw == "" {
		password.DummyVerify(pw, a.Auth.Params)
		fail("", "input")
		return
	}
	acc, err := a.Auth.Users.ByEmail(ctx, email)
	if err != nil || acc.Hash == "" {
		password.DummyVerify(pw, a.Auth.Params)
		fail("", "unknown")
		return
	}
	if acc.LockedUntil != nil && acc.LockedUntil.After(time.Now()) {
		password.DummyVerify(pw, a.Auth.Params)
		fail(acc.ID, "locked")
		return
	}
	match, verr := password.Verify(pw, acc.Hash)
	if verr != nil || !match {
		locked, _ := a.Auth.Users.Fail(ctx, acc.ID)
		if locked {
			a.Auth.event(r, "lockout", acc.ID, nil)
		}
		fail(acc.ID, "password")
		return
	}
	if !acc.Active {
		fail(acc.ID, "disabled")
		return
	}
	if err := a.Auth.Users.Succeed(ctx, acc.ID); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable", "message": "Gangguan server"})
		return
	}
	sid, err := a.Auth.Sessions.Create(ctx, acc.ID)
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "service_unavailable", "message": "Gagal membuat sesi"})
		return
	}

	// Pasang cookie sso_session dengan domain parent (.praktik.web.id)
	cookieDomain := a.CookieDomain
	http.SetCookie(w, &http.Cookie{
		Name:     cookieSession,
		Value:    sid,
		Path:     "/",
		Domain:   cookieDomain,
		MaxAge:   int(a.Auth.MaxAge.Seconds()),
		HttpOnly: true,
		Secure:   a.Auth.Secure,
		SameSite: http.SameSiteLaxMode,
	})

	a.Auth.event(r, "login_ok", acc.ID, nil)

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "success",
		"message": "Login berhasil",
		"data": map[string]any{
			"id":           acc.ID,
			"email":        acc.Email,
			"display_name": acc.Name,
		},
	})
}

// Profile: GET /api/account/profile
func (a *AccountAPI) Profile(w http.ResponseWriter, r *http.Request) {
	if a.cors(w, r) {
		return
	}
	acc, _, err := a.authenticate(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Sesi tidak valid atau telah berakhir"})
		return
	}

	// Ambil daftar client / apps yang terhubung
	clients, _ := a.Store.ListClients(r.Context())
	var apps []map[string]any
	for _, c := range clients {
		roles, has, err := a.Store.Roles(r.Context(), acc.ID, c.ClientID)
		if err == nil && has {
			apps = append(apps, map[string]any{
				"client_id": c.ClientID,
				"name":      c.Name,
				"roles":     roles,
			})
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data": map[string]any{
			"id":           acc.ID,
			"email":        acc.Email,
			"display_name": acc.Name,
			"apps":         apps,
		},
	})
}

// AuditLogs: GET /api/account/audit-logs?limit=20&page=1
func (a *AccountAPI) AuditLogs(w http.ResponseWriter, r *http.Request) {
	if a.cors(w, r) {
		return
	}
	acc, _, err := a.authenticate(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Sesi tidak valid atau telah berakhir"})
		return
	}

	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page <= 0 {
		page = 1
	}
	offset := (page - 1) * limit

	records, total, err := a.AuditReader.ListByUser(r.Context(), acc.ID, limit, offset)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "message": "Terjadi gangguan pada server"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   records,
		"meta": map[string]any{
			"page":  page,
			"limit": limit,
			"total": total,
		},
	})
}

// Sessions: GET /api/account/sessions
func (a *AccountAPI) Sessions(w http.ResponseWriter, r *http.Request) {
	if a.cors(w, r) {
		return
	}
	acc, sid, err := a.authenticate(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Sesi tidak valid atau telah berakhir"})
		return
	}

	active, err := a.SessionStore.ListByUser(r.Context(), acc.ID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "message": "Terjadi gangguan pada server"})
		return
	}

	var currentHash string
	if sid != "" {
		currentHash = sessionKeyOf(sid)
	}

	var results []map[string]any
	for _, s := range active {
		isCurrent := (currentHash != "" && s.KeyHash == currentHash)
		masked := s.KeyHash
		if len(masked) > 16 {
			masked = masked[:8] + "..." + masked[len(masked)-8:]
		}
		results = append(results, map[string]any{
			"key_hash":   s.KeyHash,
			"display_id": masked,
			"created_at": s.CreatedAt,
			"expires_in": s.ExpiresIn,
			"is_current": isCurrent,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status": "success",
		"data":   results,
	})
}

// RevokeSession: POST /api/account/sessions/revoke
func (a *AccountAPI) RevokeSession(w http.ResponseWriter, r *http.Request) {
	if a.cors(w, r) {
		return
	}
	acc, _, err := a.authenticate(r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized", "message": "Sesi tidak valid atau telah berakhir"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var body struct {
		KeyHash string `json:"key_hash"`
		All     bool   `json:"all"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	ctx := r.Context()
	if body.All {
		if a.OIDC != nil && a.OIDC.GlobalLogout != nil {
			a.OIDC.GlobalLogout(ctx, acc.ID)
		} else {
			_ = a.SessionStore.DestroyAll(ctx, acc.ID)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":  "success",
			"message": "Seluruh sesi berhasil dicabut",
		})
		return
	}

	if body.KeyHash == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad_request", "message": "key_hash wajib dikirim"})
		return
	}

	if err := a.SessionStore.DestroyKey(ctx, acc.ID, body.KeyHash); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error", "message": "Terjadi gangguan pada server"})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "success",
		"message": "Sesi berhasil dicabut",
	})
}

func sessionKeyOf(id string) string {
	return session.KeyOf(id)
}
