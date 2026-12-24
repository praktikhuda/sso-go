# FASE 3 - Integrasi clip-hub ke SSO (KONSEP, belum ada kode)

Status: DRAFT, menunggu persetujuan Samsul. Aturan repo clip-hub: konsep dan DDL disetujui dulu, baru kode.

## 1. Temuan kondisi sekarang
- FE (`clip-hub-fe`) dibangun dengan `nuxt generate` dan disajikan nginx. Tidak ada server route Nuxt, jadi FE tidak bisa menukar `code` dengan `client_secret` dan tidak bisa memasang cookie HttpOnly sendiri.
- BE (`clip-hub`, Go Fiber) sudah memasang cookie HttpOnly `auth_token` (JWT HS256, 24 jam). FE memanggilnya same-origin lewat `https://clip.praktik.web.id/api` (Traefik stripprefix).
- `middleware.Auth` memverifikasi HS256 dengan `APP_SECRET` dan memeriksa tabel `revoked_tokens`.
- BE masih punya alur SSO lama: `POST /auth/login?redirect=` menambah `?token=<jwt>` ke URL (tabel `allowed_apps`). Ini alur token-di-URL yang sudah kita putuskan tidak dipakai lagi.
- Redirect yang terdaftar di SSO sekarang, `https://clip.praktik.web.id/auth/callback`, jatuh ke nginx statis (tidak ada handler). Callback harus berada di jalur `/api/...` agar sampai ke BE.
- `users` clip-hub punya UUID sendiri; `sub` di SSO adalah UUID lain. Pemetaan lewat email.

## 2. Pilihan arsitektur
1. BFF di BE Go clip-hub (DISARANKAN)
   - BE menjadi client OIDC confidential: `/api/auth/sso/login` dan `/api/auth/sso/callback`.
   - Kelebihan: hosting FE tetap statis di nginx, secret hanya di server, cookie HttpOnly tetap, sesuai pola same-origin.
   - Kekurangan: kode baru di modul auth BE dan satu middleware verifikasi token SSO.
2. Ubah FE jadi Nuxt SSR (server route di Node)
   - Kelebihan: seluruh alur ada di Nuxt.
   - Kekurangan: butuh container Node permanen di STB (RAM terbatas), mengubah build dan deploy FE.
3. Public client, tukar code langsung dari browser
   - Kelebihan: tanpa kode server.
   - Kekurangan: token harus disimpan JavaScript (tidak bisa HttpOnly). Bertentangan dengan keputusan cookie HttpOnly.

## 3. Alur (opsi 1)
1. FE: tombol "Masuk dengan SSO" menavigasi ke `/api/auth/sso/login` (top-level navigation).
2. BE membuat `state`, `nonce`, `code_verifier`, disimpan di cookie `sso_flow` (HttpOnly, Secure, Lax, Path=/api/auth/sso, 10 menit, ditandatangani HMAC). Redirect ke `sso/authorize` (PKCE S256).
3. SSO meminta login, atau langsung lanjut jika sesi SSO masih hidup, lalu redirect ke `/api/auth/sso/callback?code&state&iss`.
4. BE mencocokkan `state` dan `iss`, menukar code ke `sso/token` (Basic auth + `code_verifier`), lalu memverifikasi `id_token` (EdDSA lewat JWKS, `iss`, `aud=clip-hub-fe`, `nonce`, `exp`).
5. Pemetaan user: cari `users.email` yang sama dengan klaim `email`. Jika tidak ada, tolak (clip-hub privat, tidak membuat akun otomatis). Simpan `sso_sub` pada kunjungan pertama.
6. Cookie HttpOnly (Secure, Lax):
   - `auth_token` = access_token SSO (15 menit), Path=/
   - `sso_refresh` = refresh_token, Path=/api/auth/refresh (hanya terkirim ke endpoint itu)
   - `sso_idt` = id_token, Path=/api/auth/logout (untuk `id_token_hint`)
   Lalu redirect ke `/dashboard`.
7. `middleware.Auth` memverifikasi token EdDSA dengan JWKS (cache di memori, dimuat ulang saat `kid` tidak dikenal).
8. Access token habis: FE menerima 401, memanggil `POST /api/auth/refresh` satu kali, lalu mengulang request. Refresh gagal: arahkan ke `/api/auth/sso/login`.
9. Logout: `GET /api/auth/logout` menghapus cookie lalu redirect ke `sso/logout?id_token_hint=...&post_logout_redirect_uri=https://clip.praktik.web.id/`. Ini mematikan sesi SSO dan semua refresh token (logout global).

## 4. Perubahan yang dibutuhkan
Backend (clip-hub):
- Modul baru `modules/sso/`: handler login dan callback, klien OIDC kecil (tukar code, refresh), verifikasi JWT EdDSA + cache JWKS. Tanpa dependensi baru (stdlib `crypto/ed25519`).
- `middleware.Auth`: terima token SSO (EdDSA). Selama masa transisi token HS256 lama tetap diterima, dikendalikan flag.
- Migrasi `10_sso_sub.sql`: `ALTER TABLE users ADD COLUMN sso_sub uuid NULL;` plus unique index parsial pada `sso_sub`.
- Nonaktifkan `?redirect=...&token=` pada `POST /auth/login` setelah SSO stabil.
- Berkas terlindungi yang kemungkinan tersentuh: `main.go` (registrasi rute) dan `go.mod` jika perlu. Perlu izin eksplisit.

Frontend (clip-hub-fe):
- `login.vue`: tombol "Masuk dengan SSO" (form email+password lama disembunyikan setelah transisi).
- `useApi.js`: interceptor 401 -> panggil `/auth/refresh` sekali -> ulangi request.
- `useAuth.logout`: navigasi ke `/api/auth/logout` (bukan POST XHR) agar redirect ke SSO jalan.
- Menu tetap hanya di `utils/Menus.js`. Layout tidak berubah.

SSO:
- Daftarkan redirect baru `https://clip.praktik.web.id/api/auth/sso/callback` (CLI `client redirect`). Redirect lama `/auth/callback` tidak terpakai; tambah perintah hapus redirect di CLI pada tahap ini.

Env/stack (diisi Samsul):
- `CLIP_SSO_ISSUER`, `CLIP_SSO_CLIENT_ID=clip-hub-fe`, `CLIP_SSO_CLIENT_SECRET`, `CLIP_SSO_REDIRECT_URI`, `CLIP_SSO_ENABLED`.
- Secret client sekarang ada di `~/stacks/clip-hub-fe-sso.secret` (STB 200). Pindahkan ke `clip-hub.env`, lalu hapus berkas itu.
- `05-clip-hub.yml` perlu memetakan variabel baru (wajib prefix `CLIP_`).

## 5. Rollout dan rollback
1. Deploy BE dengan `CLIP_SSO_ENABLED=false` (perilaku lama utuh).
2. Aktifkan flag, uji login SSO di browser. Login lama tetap tersedia sebagai cadangan.
3. Setelah stabil: matikan login password lokal dan alur token-di-URL.
Rollback: set flag `false` dan redeploy stack. Cookie `auth_token` lama (HS256) tetap diterima selama masa transisi.

## 6. Risiko dan hal yang belum terbukti
- Jika SSO mati, clip-hub tidak bisa login baru (sesi yang masih berlaku jalan sampai 15 menit). Itu harga dari satu titik login.
- Rotasi key SSO harus menyisakan key lama di JWKS (sudah dirancang: status `retiring`).
- Belum diuji: refresh otomatis di FE saat banyak request paralel. Perlu satu "single-flight" agar refresh token tidak dipakai dua kali dan dianggap reuse.
- Belum diuji: cookie `Path=/api/auth/refresh` lewat stripprefix Traefik (browser melihat `/api/...`, BE melihat path tanpa `/api`).

## 7. Keputusan yang diminta
1. Setuju opsi 1 (BFF di BE Go)?
2. Pemetaan user lewat email + kolom `sso_sub`, tanpa membuat akun otomatis?
3. Masa transisi: login lama tetap hidup sampai SSO terbukti, lalu dimatikan?
4. Izin menyentuh `main.go` (hanya mendaftarkan rute) dan, jika perlu, `go.mod`?
