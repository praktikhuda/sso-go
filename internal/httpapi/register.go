package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"sync"
	"time"

	"sso/internal/user"
)

// Creator dipenuhi oleh user.Service.
type Creator interface {
	CreateFirst(ctx context.Context, email, plain, name string) (string, error)
}

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

// limiter membatasi total percobaan register per jendela waktu.
// Global (bukan per IP) karena header IP di belakang proxy bisa dipalsukan.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   []time.Time
}

func (l *limiter) allow(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := now.Add(-l.window)
	kept := l.hits[:0]
	for _, t := range l.hits {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	l.hits = kept
	if len(l.hits) >= l.max {
		return false
	}
	l.hits = append(l.hits, now)
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Register membuat akun PERTAMA saja (403 jika sudah ada user). Saat enabled=false, balasannya 404 seperti rute yang tidak ada.
func Register(enabled bool, c Creator) http.HandlerFunc {
	lim := &limiter{max: 10, window: time.Minute}
	return func(w http.ResponseWriter, r *http.Request) {
		if !enabled {
			http.NotFound(w, r)
			return
		}
		if !lim.allow(time.Now()) {
			w.Header().Set("Retry-After", "60")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "terlalu_banyak_percobaan"})
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req registerRequest
		if err := dec.Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "body_tidak_valid"})
			return
		}
		id, err := c.CreateFirst(r.Context(), req.Email, req.Password, req.Name)
		switch {
		case err == nil:
			log.Printf("register: akun dibuat id=%s", id)
			writeJSON(w, http.StatusCreated, map[string]string{"id": id})
		case errors.Is(err, user.ErrEmailInvalid), errors.Is(err, user.ErrPasswordShort):
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "input_tidak_valid", "error_description": err.Error()})
		case errors.Is(err, user.ErrRegClosed):
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "registrasi_ditutup"})
		case errors.Is(err, user.ErrEmailTaken):
			writeJSON(w, http.StatusConflict, map[string]string{"error": "email_terdaftar"})
		default:
			log.Printf("register: gagal: %v", err)
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "server_error"})
		}
	}
}
