package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"sso/internal/user"
)

type fakeCreator struct {
	id  string
	err error
	n   int
}

func (f *fakeCreator) CreateFirst(_ context.Context, _, _, _ string) (string, error) {
	f.n++
	return f.id, f.err
}

func post(h http.HandlerFunc, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/register", strings.NewReader(body)))
	return rec
}

func TestRegisterMati404(t *testing.T) {
	f := &fakeCreator{id: "x"}
	rec := post(Register(false, f), `{"email":"a@b.co","password":"panjang-sekali-123"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("flag mati harus 404, dapat %d", rec.Code)
	}
	if f.n != 0 {
		t.Fatal("Create tidak boleh dipanggil saat flag mati")
	}
}

func TestRegisterStatus(t *testing.T) {
	cases := []struct {
		name string
		err  error
		body string
		want int
	}{
		{"sukses", nil, `{"email":"a@b.co","password":"panjang-sekali-123"}`, http.StatusCreated},
		{"email salah", user.ErrEmailInvalid, `{"email":"x","password":"y"}`, http.StatusBadRequest},
		{"password pendek", user.ErrPasswordShort, `{"email":"a@b.co","password":"y"}`, http.StatusBadRequest},
		{"sudah ada user", user.ErrRegClosed, `{"email":"a@b.co","password":"panjang-sekali-123"}`, http.StatusForbidden},
		{"email dipakai", user.ErrEmailTaken, `{"email":"a@b.co","password":"panjang-sekali-123"}`, http.StatusConflict},
		{"body rusak", nil, `{bukan json`, http.StatusBadRequest},
		{"field asing", nil, `{"email":"a@b.co","password":"p","is_admin":true}`, http.StatusBadRequest},
	}
	for _, c := range cases {
		rec := post(Register(true, &fakeCreator{id: "u1", err: c.err}), c.body)
		if rec.Code != c.want {
			t.Errorf("%s: want %d got %d", c.name, c.want, rec.Code)
		}
	}
}

func TestRegisterBodyBesar(t *testing.T) {
	big := `{"email":"a@b.co","password":"` + strings.Repeat("x", 5000) + `"}`
	if rec := post(Register(true, &fakeCreator{id: "u"}), big); rec.Code != http.StatusBadRequest {
		t.Fatalf("body > 4KB harus ditolak, dapat %d", rec.Code)
	}
}

func TestRegisterRateLimit(t *testing.T) {
	h := Register(true, &fakeCreator{id: "u"})
	var last int
	for i := 0; i < 11; i++ {
		last = post(h, `{"email":"a@b.co","password":"panjang-sekali-123"}`).Code
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("percobaan ke-11 harus 429, dapat %d", last)
	}
}

func TestLimiterJendelaGeser(t *testing.T) {
	l := &limiter{max: 1, window: time.Minute}
	now := time.Now()
	if !l.allow(now) || l.allow(now) {
		t.Fatal("hit kedua dalam jendela harus ditolak")
	}
	if !l.allow(now.Add(2 * time.Minute)) {
		t.Fatal("setelah jendela lewat harus diizinkan lagi")
	}
}
