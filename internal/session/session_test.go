package session

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func setup(t *testing.T) (*Store, *miniredis.Miniredis) {
	t.Helper()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	return &Store{R: rdb, Idle: 12 * time.Hour, Max: 7 * 24 * time.Hour}, mr
}

func TestCreateGet(t *testing.T) {
	s, mr := setup(t)
	ctx := context.Background()
	id, err := s.Create(ctx, "u1")
	if err != nil || len(id) != idLen {
		t.Fatalf("create: %q %v", id, err)
	}
	got, err := s.Get(ctx, id)
	if err != nil || got.UserID != "u1" {
		t.Fatalf("get: %+v %v", got, err)
	}
	for _, k := range mr.Keys() {
		if strings.Contains(k, id) {
			t.Fatal("ID mentah tidak boleh muncul di key Redis")
		}
	}
}

func TestGetInvalid(t *testing.T) {
	s, _ := setup(t)
	for _, bad := range []string{"", "pendek", strings.Repeat("a", idLen)} {
		if _, err := s.Get(context.Background(), bad); err != ErrNoSession {
			t.Errorf("%q: want ErrNoSession, got %v", bad, err)
		}
	}
}

func TestIdleExpiry(t *testing.T) {
	s, mr := setup(t)
	ctx := context.Background()
	id, _ := s.Create(ctx, "u1")
	mr.FastForward(13 * time.Hour)
	if _, err := s.Get(ctx, id); err != ErrNoSession {
		t.Fatalf("sesi idle harus habis: %v", err)
	}
}

func TestSlidingTTL(t *testing.T) {
	s, mr := setup(t)
	ctx := context.Background()
	id, _ := s.Create(ctx, "u1")
	mr.FastForward(8 * time.Hour)
	if _, err := s.Get(ctx, id); err != nil {
		t.Fatal(err)
	}
	mr.FastForward(8 * time.Hour) // total 16 jam, tapi TTL digeser di jam ke-8
	if _, err := s.Get(ctx, id); err != nil {
		t.Fatalf("TTL harus bergeser: %v", err)
	}
}

func TestAbsoluteMax(t *testing.T) {
	s, _ := setup(t)
	ctx := context.Background()
	base := time.Now()
	s.Now = func() time.Time { return base }
	id, _ := s.Create(ctx, "u1")
	s.Now = func() time.Time { return base.Add(8 * 24 * time.Hour) }
	if _, err := s.Get(ctx, id); err != ErrNoSession {
		t.Fatalf("batas mutlak 7 hari harus berlaku: %v", err)
	}
}

func TestDestroy(t *testing.T) {
	s, _ := setup(t)
	ctx := context.Background()
	id, _ := s.Create(ctx, "u1")
	if err := s.Destroy(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, id); err != ErrNoSession {
		t.Fatal("sesi harus hilang")
	}
}

func TestDestroyAll(t *testing.T) {
	s, _ := setup(t)
	ctx := context.Background()
	a, _ := s.Create(ctx, "u1")
	b, _ := s.Create(ctx, "u1")
	c, _ := s.Create(ctx, "u2")
	if err := s.DestroyAll(ctx, "u1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, a); err != ErrNoSession {
		t.Fatal("a harus hilang")
	}
	if _, err := s.Get(ctx, b); err != ErrNoSession {
		t.Fatal("b harus hilang")
	}
	if _, err := s.Get(ctx, c); err != nil {
		t.Fatalf("sesi user lain harus utuh: %v", err)
	}
}
