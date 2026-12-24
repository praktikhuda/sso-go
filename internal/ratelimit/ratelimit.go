package ratelimit

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// Limiter adalah penghitung jendela tetap di Redis.
type Limiter struct {
	R *redis.Client
}

// Allow menaikkan counter dan melapor apakah masih dalam batas.
// Key tanpa TTL (misal proses mati di antara INCR dan EXPIRE) diperbaiki pada hit berikutnya.
func (l *Limiter) Allow(ctx context.Context, key string, max int64, window time.Duration) (bool, error) {
	n, err := l.R.Incr(ctx, key).Result()
	if err != nil {
		return false, err
	}
	if n == 1 || l.R.TTL(ctx, key).Val() < 0 {
		if err := l.R.Expire(ctx, key, window).Err(); err != nil {
			return false, err
		}
	}
	return n <= max, nil
}

func (l *Limiter) Reset(ctx context.Context, key string) error {
	return l.R.Del(ctx, key).Err()
}
