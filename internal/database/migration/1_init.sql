-- 1_init.sql : skema awal SSO (Postgres 16)
-- Catatan: gen_random_uuid() bawaan PG13+, tanpa ekstensi.

CREATE TABLE IF NOT EXISTS users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL,
    password_hash   TEXT,                       -- Argon2id; NULL jika hanya login via provider eksternal
    display_name    TEXT NOT NULL DEFAULT '',
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    failed_attempts INT NOT NULL DEFAULT 0,
    locked_until    TIMESTAMPTZ,
    last_login_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS users_email_lower_uq ON users (lower(email));

-- Untuk login Google/provider lain di Fase 5
CREATE TABLE IF NOT EXISTS identities (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider   TEXT NOT NULL,                   -- 'google', dst.
    subject    TEXT NOT NULL,                   -- sub dari provider
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider, subject)
);
CREATE INDEX IF NOT EXISTS identities_user_idx ON identities (user_id);

CREATE TABLE IF NOT EXISTS clients (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id   TEXT NOT NULL UNIQUE,           -- mis. 'clip'
    name        TEXT NOT NULL,
    secret_hash TEXT,                           -- NULL = public client (PKCE saja)
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS client_redirects (
    id         BIGSERIAL PRIMARY KEY,
    client_id  UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    uri        TEXT NOT NULL,                   -- cocok persis, tanpa wildcard
    kind       TEXT NOT NULL CHECK (kind IN ('redirect', 'post_logout')),
    UNIQUE (client_id, uri, kind)
);

-- Hak akses user per aplikasi; tanpa baris = ditolak
CREATE TABLE IF NOT EXISTS app_access (
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id  UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    roles      TEXT[] NOT NULL DEFAULT '{}',
    granted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, client_id)
);

-- Permintaan authorize + authorization code (code disimpan sebagai hash)
CREATE TABLE IF NOT EXISTS auth_requests (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id      UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    scope          TEXT NOT NULL DEFAULT 'openid',
    state          TEXT NOT NULL DEFAULT '',
    nonce          TEXT NOT NULL DEFAULT '',
    code_challenge TEXT NOT NULL,
    code_hash      TEXT UNIQUE,                 -- diisi setelah user login
    user_id        UUID REFERENCES users(id) ON DELETE CASCADE,
    auth_time      TIMESTAMPTZ,
    expires_at     TIMESTAMPTZ NOT NULL,        -- TTL kode ~60 detik
    used_at        TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS auth_requests_expires_idx ON auth_requests (expires_at);

-- Refresh token dirotasi; reuse mencabut seluruh family
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash  TEXT NOT NULL UNIQUE,
    family_id   UUID NOT NULL,
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id   UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    scope       TEXT NOT NULL DEFAULT 'openid',
    expires_at  TIMESTAMPTZ NOT NULL,
    rotated_at  TIMESTAMPTZ,
    revoked_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_idx ON refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_idx ON refresh_tokens (user_id);

CREATE TABLE IF NOT EXISTS signing_keys (
    kid             TEXT PRIMARY KEY,
    alg             TEXT NOT NULL DEFAULT 'EdDSA',
    public_key      TEXT NOT NULL,              -- PEM / JWK
    private_key_enc BYTEA NOT NULL,             -- terenkripsi dengan SSO_KEY_ENC_SECRET
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'retiring', 'retired')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    rotate_at       TIMESTAMPTZ,
    retired_at      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS audit_log (
    id         BIGSERIAL PRIMARY KEY,
    user_id    UUID,                            -- tanpa FK agar log tetap ada jika user dihapus
    client_id  TEXT,
    event      TEXT NOT NULL,                   -- login_ok, login_fail, token_issued, logout, lockout, ...
    ip         INET,
    user_agent TEXT,
    detail     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_log_user_idx ON audit_log (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS audit_log_event_idx ON audit_log (event, created_at DESC);
