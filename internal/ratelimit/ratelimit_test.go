package ratelimit

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestAllowAndWindow(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	l := &Limiter{R: rdb}
	ctx := context.Background()
	for i := 1; i <= 3; i++ {
		ok, err := l.Allow(ctx, "k", 3, time.Minute)
		if err != nil || !ok {
			t.Fatalf("hit %d harus lolos: %v %v", i, ok, err)
		}
	}
	if ok, _ := l.Allow(ctx, "k", 3, time.Minute); ok {
		t.Fatal("hit ke-4 harus ditolak")
	}
	mr.FastForward(2 * time.Minute)
	if ok, _ := l.Allow(ctx, "k", 3, time.Minute); !ok {
		t.Fatal("setelah jendela lewat harus lolos lagi")
	}
}

func TestResetDanKeyTerpisah(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	l := &Limiter{R: rdb}
	ctx := context.Background()
	l.Allow(ctx, "a", 1, time.Minute)
	if ok, _ := l.Allow(ctx, "a", 1, time.Minute); ok {
		t.Fatal("a harus penuh")
	}
	if ok, _ := l.Allow(ctx, "b", 1, time.Minute); !ok {
		t.Fatal("key b independen")
	}
	_ = l.Reset(ctx, "a")
	if ok, _ := l.Allow(ctx, "a", 1, time.Minute); !ok {
		t.Fatal("setelah reset harus lolos")
	}
}

func TestTTLDiperbaiki(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	l := &Limiter{R: rdb}
	ctx := context.Background()
	mr.Set("orphan", "5") // tanpa TTL
	if _, err := l.Allow(ctx, "orphan", 10, time.Minute); err != nil {
		t.Fatal(err)
	}
	if mr.TTL("orphan") <= 0 {
		t.Fatal("key tanpa TTL harus diberi TTL")
	}
}
