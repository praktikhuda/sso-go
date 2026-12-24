package config

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

// Config memuat seluruh pengaturan SSO dari environment (prefix SSO_).
type Config struct {
	Port           string
	DBURL          string
	RedisURL       string
	Issuer         string
	AllowRegister  bool
	KeyEncSecret   string
	SessionSecret  string
	ArgonMemoryKiB uint32
	ArgonTime      uint32
	ArgonThreads   uint8
}

func getenv(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func atoiDef(k string, def int) int {
	n, err := strconv.Atoi(getenv(k, ""))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// Load membaca env. Nilai rahasia tidak pernah dicetak.
func Load() Config {
	return Config{
		Port:           getenv("SSO_PORT", "3000"),
		DBURL:          getenv("SSO_DB_URL", ""),
		RedisURL:       getenv("SSO_REDIS_URL", ""),
		Issuer:         strings.TrimRight(getenv("SSO_ISSUER", ""), "/"),
		AllowRegister:  getenv("SSO_ALLOW_REGISTER", "false") == "true",
		KeyEncSecret:   getenv("SSO_KEY_ENC_SECRET", ""),
		SessionSecret:  getenv("SSO_SESSION_SECRET", ""),
		ArgonMemoryKiB: uint32(atoiDef("SSO_ARGON_MEMORY_KIB", 32*1024)),
		ArgonTime:      uint32(atoiDef("SSO_ARGON_TIME", 3)),
		ArgonThreads:   uint8(atoiDef("SSO_ARGON_THREADS", 2)),
	}
}

// ValidateServe memastikan variabel wajib untuk mode server terisi.
// Error hanya menyebut NAMA variabel, bukan nilainya.
func (c Config) ValidateServe() error {
	var missing []string
	for k, v := range map[string]string{
		"SSO_DB_URL":         c.DBURL,
		"SSO_REDIS_URL":      c.RedisURL,
		"SSO_ISSUER":         c.Issuer,
		"SSO_KEY_ENC_SECRET": c.KeyEncSecret,
		"SSO_SESSION_SECRET": c.SessionSecret,
	} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return errors.New("variabel wajib kosong: " + strings.Join(missing, ", "))
	}
	if !strings.HasPrefix(c.Issuer, "https://") && !strings.HasPrefix(c.Issuer, "http://localhost") {
		return errors.New("SSO_ISSUER harus https:// (kecuali localhost)")
	}
	if len(c.KeyEncSecret) < 32 || len(c.SessionSecret) < 32 {
		return errors.New("SSO_KEY_ENC_SECRET dan SSO_SESSION_SECRET minimal 32 karakter")
	}
	return nil
}
