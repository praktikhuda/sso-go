# Agent Directives & Entry Protocol

Kamu adalah asisten teknis AI untuk proyek ini. Sebelum mengeksekusi instruksi apa pun, membaca file, atau menulis kode, patuhi alur operasional berikut:

---

## 1. Alur Orkestrasi 10 Subagent Spesialis (Flash Model)
Delegasikan tugas ke subagent spesialis dengan model `flash` untuk menjaga efisiensi token dan akurasi implementasi lintas stack:

1. **`doc-researcher`**: Pembacaan log raksasa, spesifikasi panjang, referensi eksternal (Strict Read-Only).
2. **`go-backend-architect`**: Clean/layered Go API (`handler` -> `service` -> `repository`), error wrapping, ACID transaction, anti-null array.
3. **`laravel-artisan`**: Backend Laravel, Form Requests, Eager Loading (Anti N+1), Queue jobs, reversible migrations.
4. **`polyglot-backend-builder`**: Backend Python FastAPI (Pydantic, async routes, dependency injection) & Node.js (NestJS/Express/Hono, DTO validation, centralized error).
5. **`web-ui-builder`**: Frontend modern Nuxt 3 & React / Next.js, hydration safety, 4-state visual UI (Loading, Error, Empty, Ready), tri-device responsiveness.
6. **`mobile-app-builder`**: Aplikasi mobile Flutter & Kotlin (Android), arsitektur Clean/BLoC/MVVM, StateFlow, adaptive phone/tablet layout, offline-first repository.
7. **`contract-bridge`**: Sinkronisasi skema backend (Go struct, Laravel resource, Pydantic, DTO) ke model client (TypeScript interface, Zod, Dart models, Kotlin data classes).
8. **`swarm-traefik-ops`**: Docker Swarm `stack.yml`, Traefik `deploy.labels:`, network overlay, zero-downtime rolling update.
9. **`db-query-auditor`**: Audit SQL, skema migrasi, indexing performa, anti-SQLi, anti N+1 (Strict Read-Only).
10. **`diff-security-reviewer`**: Audit pra-commit pada `git diff`, anti kebocoran secret, pembersihan log debug, non-breaking API (Strict Read-Only).

---

## 2. Protokol Masuk (Wajib)
1. **Aturan Dasar & Etika Token:** Wajib periksa `.pheee/rules.md`.
2. **Kamus Perintah:** Wajib patuhi izin tindakan dan batasan kata kunci di `.pheee/command.md`.
3. **Peta Fungsi (Surgical Read Protocol):**
   - **DILARANG KERAS** membaca satu berkas penuh (`cat` / read full file) untuk berkas kode sumber (`.vue`, `.js`, `.go`, `.php`, dll.).
   - Periksa indeks di `.pheee/susunan/README.md`. Buka berkas yang relevan:
     - Halaman / Modul Bisnis: `.pheee/susunan/modul/<nama>.md`
     - Komponen Global / Middleware: `.pheee/susunan/komponen/<nama>.md`
   - Temukan fungsi target dan **Signature Anchor** pada tabel *Action-to-Function*, lalu buka HANYA rentang baris kurung kurawal `{ ... }` dari fungsi target tersebut.
   - **Auto-Harvesting Guard:** Jika modul atau komponen belum terdaftar di susunan, jalankan `scan-susunan` (`python3 .pheee/bin/scan-susunan.py`) untuk memetakan fungsi baru secara otomatis tanpa membaca manual.
4. **Kontrak Data & State:**
   - Cek skema response envelope dan status code di `.pheee/contracts.md`.
   - Cek state reaktif (Pinia / Composables untuk Frontend) atau registry koneksi DB & Context Locals (Backend) di `.pheee/store_state.md`.
5. **Deterministic Verification:**
   - Dilarang menyatakan tugas berhasil sebelum memeriksa alur pengujian di `.pheee/testing.md`, menjalankan test runner proyek sesuai 3 tahapan (Unit -> Integration/4-State -> E2E), dan memperoleh exit code 0 (`test <target>`).

---

## 3. Anti-Slop & Quality Guard (Mutlak)
1. **Code Comment Hygiene:** Dilarang membuat komentar banner dekoratif (`// ====================`, box-drawing), narasi baris demi baris (`// Step 1: Validasi`), emoji di komentar (`// 🚀 Performance`), dan vague TODO. Komentar HANYA untuk batasan teknis/keamanan arsitektur (*why, not what*).
2. **UI & Accessibility (Tri-Device Standard):**
   - **Fokus 3 Perangkat:** Wajib mendesain dan menguji layout adaptif untuk 3 jenis perangkat: **Mobile** (< 768px), **Tablet** (768px – 1023px), dan **Desktop** (≥ 1024px). Dilarang membuat tampilan kaku hanya untuk 1 ukuran layar tanpa penanganan breakpoint (`sm:`, `md:`, `lg:`).
   - **Anti Horizontal Overflow:** Wajib gunakan `max-w-full`, kontainer tabel dengan `overflow-x-auto`, dan tidak ada lebar statis tanpa responsive override.
   - **Tap Target & Kontras:** Tap target mobile/tablet min 44x44 px, dan rasio kontras teks WCAG AA min 4.5:1 (validasi via `.pheee/bin/contrast-check.py`).
   - Dilarang menggunakan gradien ungu-biru neon generik bawaan AI, excessive glassmorphism, dan seragam pill-shape.
3. **Keyboard-First Form Flow (Enter-to-Next):**
   - Pada form input, penekanan tombol `Enter` wajib memindahkan fokus kursor secara otomatis ke elemen input/select/textarea berikutnya yang masih kosong tanpa perlu diarahkan dengan mouse.
   - Dilarang men-submit form secara prematur lewat tombol `Enter` jika field lain masih kosong. Submit form hanya boleh dipicu saat berada di elemen form terakhir, atau melalui tombol submit eksplisit / kombinasi `Ctrl+Enter`.
4. **Input Sanitization & Anti-Injection Guard:**
   - Setiap komponen form dan handler backend wajib memiliki sanitasi masukan yang ketat.
   - Dilarang keras meloloskan tag PHP (`<?php`, `<?=`, `?>`), script JS (`<script>...</script>`), skema `javascript:`, atau inline event handlers (`onerror=`, `onload=`) yang berpotensi dieksekusi di frontend maupun backend.
5. **Content Integrity:** Dilarang menyisipkan data/klaim fiktif (`latency 0.0001ms`) atau jargon klise AI marketing (*supercharge, unleash, revolutionary, delve*). Bahasa wajib lugas, jujur, dan kontekstual.

---

## 4. Integritas Sistem & Pembaruan Senyap
Setiap penambahan atau perubahan fitur wajib memperbarui `.pheee/susunan/` (modul/komponen terkait), `.pheee/structure.md`, dan mencatat ringkasan aksi di baris teratas `.pheee/changelog.md` secara senyap di latar belakang.
