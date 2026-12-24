# KONSEP SSO - Fase 0

Status: DRAFT untuk review. Belum ada kode. Domain `sso.praktik.web.id`, repo `/workspaces/sso`.

## 1. Keputusan
- OIDC Authorization Code + PKCE (S256). Token tidak pernah lewat URL, hanya `code` sekali pakai (TTL 60 dtk).
- Login UI: HTML server-render dari Go (satu container, hemat RAM).
- Registrasi: CLI default; endpoint `POST /register` hanya aktif jika `SSO_ALLOW_REGISTER=true` (selain itu 404).
- Password Argon2id. JWT EdDSA, JWKS dengan rotasi. Sesi SSO di Redis, data di Postgres.
- Google ditunda; tabel `identities` sudah disiapkan.

## 2. Alur login (sequence)
1. Browser buka `clip.praktik.web.id`; app cek cookie sesinya sendiri.
2. Belum ada -> `GET /auth/login` (server app) membuat `state`, `nonce`, `code_verifier`, simpan di cookie HttpOnly sementara, lalu redirect ke
   `sso/authorize?response_type=code&client_id=clip&redirect_uri=https://clip.praktik.web.id/auth/callback&scope=openid profile&state=..&nonce=..&code_challenge=..&code_challenge_method=S256`.
3. SSO validasi `client_id` dan `redirect_uri` (cocok persis dengan `client_redirects`). Cek cookie sesi SSO (Redis).
   - Belum login: tampil form login, POST `/login` (CSRF token, rate limit, lockout).
   - Sudah login dan punya `app_access`: langsung lanjut tanpa form.
4. Redirect ke `redirect_uri?code=..&state=..`.
5. Server app `POST sso/token` (grant_type=authorization_code, code, code_verifier, client_id[, secret]) -> `id_token`, `access_token`, `refresh_token`.
6. Server app verifikasi `id_token` (JWKS, iss, aud, nonce, exp), pasang cookie HttpOnly + Secure + SameSite=Lax host-only, redirect ke dashboard.
7. Logout: app hapus cookie, redirect ke `sso/logout?id_token_hint=..&post_logout_redirect_uri=..`; SSO hapus sesi Redis dan cabut refresh token.

## 3. Endpoint
Publik (OIDC):
- GET `/.well-known/openid-configuration`
- GET `/authorize`
- POST `/token`
- GET `/userinfo` (Bearer)
- GET `/jwks`
- GET `/logout`
- POST `/revoke`

Publik (UI):
- GET/POST `/login`, GET `/healthz`
- POST `/register` (flag, default 404)

Terproteksi (Fase 4, sesi SSO + role admin):
- `/admin/*`: kelola client, user, app_access, audit log, sesi aktif.

Error: JSON `{"error":"kode","error_description":".."}` untuk endpoint OIDC (sesuai RFC 6749); UI menampilkan pesan generik ("email atau password salah") agar tidak membocorkan keberadaan akun.

## 4. Threat model singkat
- Brute force: rate limit per IP + per akun di Redis, lockout bertahap (`failed_attempts`, `locked_until`), semua kegagalan masuk `audit_log`.
- Open redirect: `redirect_uri` dan `post_logout_redirect_uri` match persis dengan whitelist; tanpa wildcard.
- Token leak: tidak ada token di URL; code sekali pakai, disimpan sebagai hash; refresh token dirotasi per pemakaian, reuse mencabut seluruh `family_id`.
- CSRF login: token CSRF di form + SameSite=Lax cookie sesi SSO; `state` wajib di sisi client.
- Code interception: PKCE S256 wajib untuk semua client.
- Key compromise: private key signing dienkripsi dengan master key dari env (`SSO_KEY_ENC_SECRET`, diisi Samsul); rotasi terjadwal, key lama tetap di JWKS sampai token terakhirnya kedaluwarsa.
- Enumerasi user: pesan error generik, waktu respons disamakan (hash dummy saat user tidak ada).
- Cookie sesi SSO: HttpOnly, Secure, host-only `sso.praktik.web.id`, TTL geser 12 jam, maks 7 hari.
- Registrasi: mati secara default.

## 4b. Token dan umur
- access_token: JWT EdDSA, umur 15 menit. Dipakai ke API/`/userinfo`.
- id_token: JWT, umur 15 menit. Dipakai sekali di callback (verifikasi sub, aud, nonce).
- refresh_token: opaque acak, umur 7 hari (sejalan dengan batas maksimum sesi SSO). Disimpan sebagai hash, dirotasi tiap pemakaian, reuse mencabut seluruh `family_id`.
- Sisi app (mulai dari opsi cookie): access_token di cookie HttpOnly 15 menit; refresh_token di cookie HttpOnly terpisah dengan `Path=/auth/refresh`. Token tidak pernah dibaca JavaScript. Opsi sesi server (session ID + Redis app) bisa dipakai nanti tanpa mengubah SSO.

## 5. Konfigurasi (nama variabel, nilai diisi Samsul)
`SSO_DB_URL`, `SSO_REDIS_URL`, `SSO_ISSUER` (https://sso.praktik.web.id), `SSO_ALLOW_REGISTER`, `SSO_KEY_ENC_SECRET`, `SSO_SESSION_SECRET`.
Wajib prefix `SSO_` agar konsisten dengan pola interpolasi stack.

## 6. Lingkup yang BELUM diputuskan
- Role global admin SSO: disimpan sebagai `app_access` pada client khusus `sso-admin`.
- Backup db `sso` (pg_dump terjadwal) dibahas di Fase 2.
