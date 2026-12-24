package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

var ErrNoSession = errors.New("sesi tidak ada atau kedaluwarsa")

// idLen adalah panjang ID sesi (32 byte, base64url tanpa padding).
const idLen = 43

type Session struct {
	UserID    string    `json:"u"`
	CreatedAt time.Time `json:"c"`
}

type ActiveSession struct {
	KeyHash   string    `json:"key_hash"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresIn int64     `json:"expires_in_seconds"`
}

// Store menyimpan sesi SSO di Redis. Yang disimpan hanya hash ID, jadi
// isi Redis yang bocor tidak bisa dipakai sebagai cookie.
// TTL geser (Idle) diperbarui tiap akses, tapi tidak melewati batas mutlak (Max).
type Store struct {
	R    *redis.Client
	Idle time.Duration
	Max  time.Duration
	Now  func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func KeyOf(id string) string {
	sum := sha256.Sum256([]byte(id))
	return "sso:sess:" + hex.EncodeToString(sum[:])
}

func keyOf(id string) string { return KeyOf(id) }

func userKey(uid string) string { return "sso:usess:" + uid }

func (s *Store) Create(ctx context.Context, userID string) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	id := base64.RawURLEncoding.EncodeToString(b)
	val, err := json.Marshal(Session{UserID: userID, CreatedAt: s.now()})
	if err != nil {
		return "", err
	}
	k := keyOf(id)
	pipe := s.R.TxPipeline()
	pipe.Set(ctx, k, val, s.Idle)
	pipe.SAdd(ctx, userKey(userID), k)
	pipe.Expire(ctx, userKey(userID), s.Max)
	if _, err := pipe.Exec(ctx); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Store) Get(ctx context.Context, id string) (*Session, error) {
	if len(id) != idLen {
		return nil, ErrNoSession
	}
	k := keyOf(id)
	raw, err := s.R.Get(ctx, k).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	var sess Session
	if json.Unmarshal(raw, &sess) != nil {
		return nil, ErrNoSession
	}
	age := s.now().Sub(sess.CreatedAt)
	if age >= s.Max {
		s.R.Del(ctx, k)
		return nil, ErrNoSession
	}
	ttl := s.Idle
	if rem := s.Max - age; rem < ttl {
		ttl = rem
	}
	if err := s.R.Expire(ctx, k, ttl).Err(); err != nil {
		return nil, err
	}
	return &sess, nil
}

func (s *Store) Destroy(ctx context.Context, id string) error {
	if len(id) != idLen {
		return nil
	}
	k := keyOf(id)
	raw, err := s.R.Get(ctx, k).Bytes()
	if err != nil && !errors.Is(err, redis.Nil) {
		return err
	}
	pipe := s.R.TxPipeline()
	pipe.Del(ctx, k)
	if err == nil {
		var sess Session
		if json.Unmarshal(raw, &sess) == nil && sess.UserID != "" {
			pipe.SRem(ctx, userKey(sess.UserID), k)
		}
	}
	_, err = pipe.Exec(ctx)
	return err
}

// DestroyKey menghapus sesi berdasarkan keyHash (misal: dari daftar sesi aktif).
func (s *Store) DestroyKey(ctx context.Context, userID, keyHash string) error {
	pipe := s.R.TxPipeline()
	pipe.Del(ctx, keyHash)
	pipe.SRem(ctx, userKey(userID), keyHash)
	_, err := pipe.Exec(ctx)
	return err
}

// ListByUser mengembalikan daftar sesi yang aktif di Redis untuk satu user.
func (s *Store) ListByUser(ctx context.Context, userID string) ([]ActiveSession, error) {
	keys, err := s.R.SMembers(ctx, userKey(userID)).Result()
	if err != nil {
		return nil, err
	}
	var active []ActiveSession
	var stale []any
	for _, k := range keys {
		raw, err := s.R.Get(ctx, k).Bytes()
		if errors.Is(err, redis.Nil) {
			stale = append(stale, k)
			continue
		}
		if err != nil {
			continue
		}
		var sess Session
		if json.Unmarshal(raw, &sess) != nil {
			stale = append(stale, k)
			continue
		}
		ttl, _ := s.R.TTL(ctx, k).Result()
		active = append(active, ActiveSession{
			KeyHash:   k,
			CreatedAt: sess.CreatedAt,
			ExpiresIn: int64(ttl.Seconds()),
		})
	}
	if len(stale) > 0 {
		_ = s.R.SRem(ctx, userKey(userID), stale...).Err()
	}
	return active, nil
}

// DestroyAll mematikan semua sesi milik satu user (logout global).
func (s *Store) DestroyAll(ctx context.Context, userID string) error {
	keys, err := s.R.SMembers(ctx, userKey(userID)).Result()
	if err != nil {
		return err
	}
	if len(keys) > 0 {
		if err := s.R.Del(ctx, keys...).Err(); err != nil {
			return err
		}
	}
	return s.R.Del(ctx, userKey(userID)).Err()
}
