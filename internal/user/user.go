package user

import (
	"context"
	"errors"
	"net/mail"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"sso/internal/password"
)

var (
	ErrEmailInvalid  = errors.New("email tidak valid")
	ErrPasswordShort = errors.New("password minimal 12 karakter")
	ErrEmailTaken    = errors.New("email sudah terdaftar")
	ErrNotFound      = errors.New("user tidak ditemukan")
	ErrRegClosed     = errors.New("registrasi ditutup: akun pertama sudah ada")
)

const MinPasswordLen = 12

type Service struct {
	DB     *pgxpool.Pool
	Params password.Params
}

// NormalizeEmail memvalidasi dan menyeragamkan email (lowercase).
func NormalizeEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || !strings.Contains(s, "@") {
		return "", ErrEmailInvalid
	}
	return s, nil
}

// Create membuat user baru. Dipakai CLI dan (jika flag aktif) endpoint register.
func (s *Service) Create(ctx context.Context, email, plain, name string) (string, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	if len([]rune(plain)) < MinPasswordLen {
		return "", ErrPasswordShort
	}
	hash, err := password.Hash(plain, s.Params)
	if err != nil {
		return "", err
	}
	var id string
	err = s.DB.QueryRow(ctx,
		`INSERT INTO users(email, password_hash, display_name) VALUES($1,$2,$3) RETURNING id`,
		email, hash, strings.TrimSpace(name)).Scan(&id)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return "", ErrEmailTaken
	}
	return id, err
}

// CreateFirst seperti Create, tapi hanya berhasil jika tabel users masih kosong.
// Advisory lock mencegah dua request bersamaan sama-sama lolos.
func (s *Service) CreateFirst(ctx context.Context, email, plain, name string) (string, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return "", err
	}
	if len([]rune(plain)) < MinPasswordLen {
		return "", ErrPasswordShort
	}
	hash, err := password.Hash(plain, s.Params)
	if err != nil {
		return "", err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727001)`); err != nil {
		return "", err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users)`).Scan(&exists); err != nil {
		return "", err
	}
	if exists {
		return "", ErrRegClosed
	}
	var id string
	if err := tx.QueryRow(ctx,
		`INSERT INTO users(email, password_hash, display_name) VALUES($1,$2,$3) RETURNING id`,
		email, hash, strings.TrimSpace(name)).Scan(&id); err != nil {
		return "", err
	}
	return id, tx.Commit(ctx)
}

// SetActive menonaktifkan/mengaktifkan user.
func (s *Service) SetActive(ctx context.Context, email string, active bool) error {
	email, err := NormalizeEmail(email)
	if err != nil {
		return err
	}
	tag, err := s.DB.Exec(ctx, `UPDATE users SET is_active=$2, updated_at=now() WHERE lower(email)=$1`, email, active)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

var _ = pgx.ErrNoRows
