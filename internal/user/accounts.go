package user

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Account adalah data user yang dibutuhkan alur login.
type Account struct {
	ID          string
	Email       string
	Name        string
	Hash        string
	Active      bool
	LockedUntil *time.Time
}

const accountCols = `id, email, display_name, coalesce(password_hash,''), is_active, locked_until`

func (s *Service) scan(row pgx.Row) (*Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Email, &a.Name, &a.Hash, &a.Active, &a.LockedUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (s *Service) ByEmail(ctx context.Context, email string) (*Account, error) {
	return s.scan(s.DB.QueryRow(ctx, `SELECT `+accountCols+` FROM users WHERE lower(email)=$1`, email))
}

func (s *Service) ByID(ctx context.Context, id string) (*Account, error) {
	return s.scan(s.DB.QueryRow(ctx, `SELECT `+accountCols+` FROM users WHERE id=$1`, id))
}

// LockThreshold adalah jumlah gagal berturut-turut sebelum akun dikunci.
// Kunci bertahap: 1, 2, 4, ... menit, maksimal 60 menit.
const LockThreshold = 5

// Fail mencatat satu kegagalan login dan melapor apakah akun kini terkunci.
func (s *Service) Fail(ctx context.Context, id string) (bool, error) {
	var locked bool
	err := s.DB.QueryRow(ctx, `
		UPDATE users SET
			failed_attempts = failed_attempts + 1,
			locked_until = CASE WHEN failed_attempts + 1 >= $2
				THEN now() + make_interval(mins => LEAST(power(2, failed_attempts + 1 - $2)::int, 60))
				ELSE locked_until END,
			updated_at = now()
		WHERE id = $1
		RETURNING locked_until IS NOT NULL AND locked_until > now()`, id, LockThreshold).Scan(&locked)
	return locked, err
}

func (s *Service) Succeed(ctx context.Context, id string) error {
	_, err := s.DB.Exec(ctx,
		`UPDATE users SET failed_attempts=0, locked_until=NULL, last_login_at=now(), updated_at=now() WHERE id=$1`, id)
	return err
}
