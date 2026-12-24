# [Nama Layanan Backend]

Layanan backend RESTful API berkinerja tinggi yang dibangun menggunakan Golang Fiber, arsitektur Clean Layering (Handler $\rightarrow$ Service $\rightarrow$ Repository), transaksi ACID aman, dan respon envelope standar.

---

## ⚙️ Prasyarat Sistem

Sebelum menjalankan server di lingkungan lokal, pastikan perangkat Anda telah terinstal:
- **Golang:** Versi 1.22 atau lebih baru (`go version`)
- **Database Engine:** PostgreSQL / MySQL (sesuai konfigurasi database)
- **Database GUI / CLI:** psql, DBeaver, atau sejenisnya (opsional)

---

## 🚀 Panduan Setup & Menjalankan Lokal

### 1. Kloning Repositori
```bash
git clone <url-repositori>
cd <nama-folder-proyek>
```

### 2. Konfigurasi Lingkungan (`.env`)
Salin berkas template environment:
```bash
cp .env.example .env
```
> Sesuaikan kredensial koneksi database (`DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, `DB_NAME`) serta `JWT_SECRET` pada file `.env`.

### 3. Unduh Dependensi Modul Go
```bash
go mod download
go mod tidy
```

### 4. Eksekusi Migrasi Database (Jika Tersedia)
```bash
# Jalankan migrasi skema tabel
go run cmd/migration/main.go up
```

### 5. Jalankan Server API Lokal
```bash
go run main.go
```
Server REST API akan aktif di: **`http://localhost:8080`**

### 6. Menjalankan Pengujian (Testing)
```bash
go test -v ./...
```

---

## 🤖 Standar Pengembangan & AI Agent

Proyek ini terintegrasi dengan sistem kontrol **Google Antigravity & .pheee Brain**:
- **Panduan Agen AI:** [**`AGENTS.md`**](./AGENTS.md)
- **Aturan Rekayasa Backend:** [**`.pheee/rules.md`**](./.pheee/rules.md)
- **Kontrak Data & API Envelope:** [**`.pheee/contracts.md`**](./.pheee/contracts.md)
- **Alur Pengujian (3 Tahapan):** [**`.pheee/testing.md`**](./.pheee/testing.md)
- **Peta Modul & Endpoint:** [**`.pheee/susunan/README.md`**](./.pheee/susunan/README.md)
