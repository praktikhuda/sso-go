package audit

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Event struct {
	Name      string
	UserID    string
	ClientID  string
	IP        string
	UserAgent string
	Detail    map[string]any
}

type Record struct {
	ID         int64          `json:"id"`
	Event      string         `json:"event"`
	ClientID   string         `json:"client_id"`
	ClientName string         `json:"client_name"`
	IP         string         `json:"ip"`
	UserAgent  string         `json:"user_agent"`
	Detail     map[string]any `json:"detail"`
	CreatedAt  time.Time      `json:"created_at"`
}

type Logger interface {
	Log(e Event)
}

type Reader interface {
	ListByUser(ctx context.Context, userID string, limit, offset int) ([]Record, int64, error)
}

// PG menulis dan membaca audit_log.
type PG struct{ DB *pgxpool.Pool }

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func (p PG) Log(e Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	detail := []byte("{}")
	if e.Detail != nil {
		if b, err := json.Marshal(e.Detail); err == nil {
			detail = b
		}
	}
	ua := e.UserAgent
	if len(ua) > 255 {
		ua = ua[:255]
	}
	_, err := p.DB.Exec(ctx,
		`INSERT INTO audit_log(user_id, client_id, event, ip, user_agent, detail)
		 VALUES($1, $2, $3, $4::inet, $5, $6::jsonb)`,
		nilIfEmpty(e.UserID), nilIfEmpty(e.ClientID), e.Name, nilIfEmpty(e.IP), ua, string(detail))
	if err != nil {
		log.Printf("audit: gagal menulis event %s: %v", e.Name, err)
	}
}

func (p PG) ListByUser(ctx context.Context, userID string, limit, offset int) ([]Record, int64, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	var total int64
	err := p.DB.QueryRow(ctx, `SELECT COUNT(*) FROM audit_log WHERE user_id = $1`, userID).Scan(&total)
	if err != nil {
		return nil, 0, err
	}

	rows, err := p.DB.Query(ctx, `
		SELECT 
			a.id, 
			a.event, 
			coalesce(a.client_id, ''), 
			coalesce(c.name, ''),
			coalesce(host(a.ip), ''), 
			coalesce(a.user_agent, ''), 
			a.detail, 
			a.created_at
		FROM audit_log a
		LEFT JOIN clients c ON c.client_id = a.client_id
		WHERE a.user_id = $1
		ORDER BY a.created_at DESC
		LIMIT $2 OFFSET $3
	`, userID, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()

	var records []Record
	for rows.Next() {
		var r Record
		var detailJSON []byte
		if err := rows.Scan(&r.ID, &r.Event, &r.ClientID, &r.ClientName, &r.IP, &r.UserAgent, &detailJSON, &r.CreatedAt); err != nil {
			return nil, 0, err
		}
		if len(detailJSON) > 0 {
			_ = json.Unmarshal(detailJSON, &r.Detail)
		}
		records = append(records, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	return records, total, nil
}
