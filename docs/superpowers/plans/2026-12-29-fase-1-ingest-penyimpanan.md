# Fase 1 — Ingest + Penyimpanan Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Log nginx, BunkerWeb, Laravel, dan auth dari Wazuh agent asli masuk ke VictoriaLogs dengan field terparse, tanpa baris yang hilang diam-diam, dan status tiap agent tersimpan serta benar.

**Architecture:** `gosentra-ingest` menerima pesan agent dan menaruhnya di antrean yang dibatasi **byte**. Satu pipeline di `gosentra-server` mengambil dari antrean itu, memecah baris lewat `gosentra-decode` (decoder, IP asli, GeoIP), lalu mengirim batch ke VictoriaLogs lewat `gosentra-store`. Jatah antrean baru dikembalikan sesudah VictoriaLogs menerima barisnya, sehingga gangguan di hilir menahan pembacaan socket, bukan membuang data. State (agent, key terenkripsi, token, counter, status) ada di satu file SQLite.

**Tech Stack:** Rust 1.101.0 di container `dev`; tokio, `sqlx` 0.9 (SQLite ter-bundle), `chacha20poly1305` 0.11, `reqwest` 0.13 (tanpa TLS), `metrics` 0.25 + `metrics-exporter-prometheus` 0.19, `maxminddb` 0.35 (mmap), `globset`, `ipnet`, `regex`, `time`; VictoriaLogs v1.57.0; Docker Compose untuk e2e dan uji beban.

**Spec:** `docs/DESIGN.md` bagian 6 baris 1 (juga 5.1, 5.2, 5.3, 5.8, 5.9), `docs/fase-0-gate.md` (daftar "Hal yang harus ditangani" dan "Pekerjaan kecil yang ditunda / Fase 1"), fakta protokol di `docs/protocol/wazuh-4.14.md`.

## Global Constraints

- Semua aturan di `AGENTS.md` berlaku: 100% Rust, cargo hanya lewat `.\scripts\dev.ps1`, git lewat GitHub Desktop, tidak ada secret di repo, tidak menyalin kode Wazuh (GPLv2), hanya TCP + AES.
- Kerja di branch `fase-1`. Tidak ada push dan tidak ada merge tanpa pilihan pemilik repo. Pesan commit diakhiri `Co-Authored-By: Claude Opus 5.6 <noreply@anthropic.com>`.
- Kode, komentar, dan commit berbahasa Inggris; dokumen berbahasa Indonesia.
- Dependensi harus bisa di-build statis ke `x86_64-unknown-linux-musl`, tanpa OpenSSL dan tanpa aws-lc. Fitur crate yang sudah terbukti lolos: `sqlx` (`default-features = false`, `runtime-tokio`, `sqlite`, `migrate`, `macros`), `metrics-exporter-prometheus` (`default-features = false`), `reqwest` (`default-features = false`), `maxminddb` (`mmap`).
- Batas memori: container `gosentra` 256 MB, VictoriaLogs 512 MB. Tidak ada antrean, cache, atau label metrik yang bisa tumbuh mengikuti masukan dari agent.
- **Tidak ada baris yang hilang diam-diam.** Baris yang dibuang karena alasan apa pun menaikkan `gosentra_events_dropped_total{reason}`.
- Token, key agent, dan master key tidak pernah muncul di log, pesan error, atau `Debug`. Teks dari peer hanya dicatat dalam bentuk ter-escape (`?value`).
- Waktu di SQLite: milidetik unix UTC (`INTEGER`). Di API Rust: `time::OffsetDateTime`. Fungsi store yang bergantung waktu menerima `now` sebagai argumen.
- Fixture sintetis: IP `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; host `*.example.internal`. Pengecualian: IP yang memang ada di database uji MaxMind, dan range publik Cloudflare.
- Tiap task ditutup dengan `.\scripts\dev.ps1 bash scripts/check.sh` keluar 0 sebelum commit.

## Review Focus

Lima keadaan yang tersirat di spec dan paling mungkin merugikan pemakai. Tiap baris punya test di task pemiliknya.

1. **`gosentra` macet, di-restart, atau koneksi agent tergantikan** → baris yang sudah diterima kernel tetap diproses. Kode sekarang membuangnya: 419 dari 900 baris hilang pada uji macet 90 detik. (Task 5, Task 12)
2. **Server aplikasi mati listrik, lalu counter agent mundur** → agent tersambung lagi sendiri, tanpa tindakan operator. (Task 3, 4, 12)
3. **Baris log dengan isi yang dikendalikan penyerang** (handshake TLS ke port 80, username berisi `from 192.0.2.1`, path berisi `, client: `) → tidak pernah menghasilkan `src_ip` palsu. (Task 7, 8)
4. **Log datang terlambat atau jam server salah** → waktu kejadian dipakai bila masuk akal, kalau tidak waktu terima. VictoriaLogs membuang waktu di luar retensi sambil membalas 200, jadi batasnya dijaga di sisi kita. (Task 11)
5. **BunkerWeb belum mencatat IP asli** → `src_ip` berisi IP Cloudflare; ini harus terlihat sebagai masalah (metrik + peringatan), bukan tampak normal. (Task 9, 11)

---

## Keputusan untuk diperiksa pemilik repo

Keputusan yang mengubah cara pakai atau menyimpang sedikit dari spec. Kalau ada yang tidak cocok, koreksi sebelum implementasi dimulai.

| # | Keputusan | Alasan dan akibat |
|---|---|---|
| 1 | Password enrollment statis dihapus; mendaftar hanya bisa dengan **token sekali pakai**, berlaku 1 jam, dari `gosentra token create`. | Sesuai spec 5.1. Tombol "Tambah Agent" menyusul di fase 2. Agent yang key-nya hilang tidak bisa mendaftar ulang sendiri; perlu token baru. |
| 2 | Token biasa hanya untuk nama baru. Mengganti agent yang sudah ada butuh token khusus nama itu (`--agent-name web01`). | Menutup pengambilalihan nama (laporan gerbang butir 7). |
| 3 | Master key dibaca dari **file** (`--master-key-file`), bukan langsung dari isi environment variable. | Spec 5.8 menulis "dari environment". File lebih aman karena isi environment mudah terbaca lewat `/proc` dan alat systemd. Kehilangan file ini berarti semua agent harus didaftarkan ulang, jadi simpan salinannya terpisah dari backup database. |
| 4 | Counter pesan masuk diperiksa dengan **toleransi mundur 20.000 pesan** bila agent sedang tidak tersambung. | Agent menyimpan counternya tanpa memastikan tertulis ke disk, jadi pemeriksaan kaku bisa mengunci banyak agent sekaligus sesudah host Proxmox mati listrik. Sisa risikonya: penyerang yang merekam jaringan server bisa memutar ulang rekaman terbaru saat agent offline. Mundur lebih jauh (misalnya snapshot VM lama) ditolak sampai operator menjalankan `gosentra agent reset-counter web01`. |
| 5 | Agent dianggap `disconnected` sesudah **120 detik** tanpa pesan (keepalive datang tiap 20 detik). | Bisa diubah lewat `--agent-idle-timeout`. |
| 6 | Waktu log dipakai hanya bila menyebut zona waktu. Laravel bawaan, nginx error, dan syslog lama tidak menyebutnya, jadi memakai **waktu terima**. | Menebak zona bisa menggeser semua data 7 jam tanpa terlihat. |
| 7 | Isi pesan disimpan sekali, di `_msg`. Field `message` di form rule nanti dipetakan ke `_msg`. | Menyimpan dua kali kira-kira menggandakan data mentah. Tambahan dari daftar field spec: `agent_id`, `location`, `peer_ip`, `program`, `user`. |
| 8 | Fase 1 hanya menyimpan event log (`mq` 1). FIM, inventory, SCA, dan rootcheck dihitung di metrik, tidak disimpan. | Penyimpanannya adalah fase 6 di spec. |
| 9 | Bila VictoriaLogs mati, data ditahan di memori (32 MB), lalu agent ditahan. Tidak ada spool ke disk. | Sesuai spec 9. Bila `gosentra` ikut dihentikan selagi VictoriaLogs mati, isi antrean itu hilang dan tercatat di metrik serta log. **Koreksi 30 Desember 2026:** selagi ditahan, agent bawaan hanya menyimpan 1024 baris dan membuang selebihnya sendiri, tanpa terlihat oleh GoSentra. Antrean 32 MB (4 MB per agent) adalah penahan utamanya; menahan lebih banyak di server adalah pilihan pemilik. Menaikkan `logcollector.queue_size` saja tidak cukup: dari 100000 baris yang ditahan hanya sekitar 5300 sampai, karena `client_buffer` agent (bawaan 5000 event) membuang selebihnya saat tersambung lagi. Keduanya harus diubah bersama; lihat bagian 7 di `docs/protocol/wazuh-4.14.md`. **Tambahan 30 Desember 2026:** antrean 1024 baris itu juga penuh pada lonjakan singkat selagi agent tersambung dan tidak ada gangguan; untuk lonjakan sampai sekitar 5000 baris, menaikkan `logcollector.queue_size` saja sudah cukup. Hanya yang dibuang antrean itu yang tidak terlihat; `client_buffer` yang penuh dilaporkan agent sebagai pesan `Agent buffer`. |
| 10 | Dua file uji GeoIP diunduh ke repo saat Task 9: `GeoIP2-City-Test.mmdb` (18.035 byte) dan `GeoLite2-ASN-Test.mmdb` (11.958 byte) dari `github.com/maxmind/MaxMind-DB` (lisensi Apache-2.0 atau MIT). | Menyetujui plan ini berarti mengizinkan unduhan itu. Database GeoIP sungguhan kamu unduh sendiri, karena butuh akun atau persetujuan lisensi. |
| 11 | Proxy tepercaya, pemetaan lokasi, alamat VictoriaLogs, dan file GeoIP diatur lewat opsi atau environment `serve`. | Halaman Settings yang disebut spec belum ada di fase 1. |

## Fakta baru (diuji 29 Desember 2026)

Agent asli 4.14.12-1 dan VictoriaLogs v1.57.0 di Docker, kecuali yang bertanda "sumber" (dibaca dari kode Wazuh `v4.14.12`, belum diuji).

| Fakta | Akibat |
|---|---|
| Server **dimatikan** 80 detik: 800 dari 800 baris sampai. Agent mengunci logcollector saat offline dan melanjutkan dari posisi file terakhir. | Menahan agent tetap offline adalah cara aman menahan data. **Koreksi 30 Desember 2026:** hanya sampai 1024 baris (`logcollector.queue_size` bawaan). logcollector tetap membaca file selagi agent offline dan membuang selebihnya; 800 baris kebetulan di bawah batas itu. Lihat bagian 7 di `docs/protocol/wazuh-4.14.md`. |
| Server **dibekukan** 90 detik: 481 dari 900 baris sampai. Yang hilang adalah baris yang sudah terkirim ke koneksi lama. Agent memutus sesudah 60 detik tanpa ack, lalu menyambung lagi. | Koneksi lama harus dikuras sebelum ditutup (Task 5). |
| Di Linux, data yang sudah diterima tetap bisa dibaca utuh sesudah peer menutup atau me-reset koneksi, juga sesudah `write` kita gagal (90.000 dari 90.000 byte di tiga skenario). | Kegagalan menulis tidak boleh menghentikan pembacaan. |
| `remoted.verify_msg_id=0` di konfigurasi bawaan agent: agent tidak memeriksa counter dari server. | Butir 1 laporan gerbang berisiko rendah, tetapi counter tetap dibuat selalu naik. |
| Sumber: agent menulis counter keluarnya tanpa fsync; dan beberapa thread bisa mengirim pesan N+1 sebelum N. | Perlu toleransi mundur dan jendela kecil untuk pesan yang tertukar. |
| `multi-line-regex` dengan `match="start" replace="no-replace"` mengirim stack trace sebagai satu event, newline dipertahankan. | Decoder Laravel menerima teks multi-baris. |
| Selain path file, `location` bisa berupa `last -n 20` atau `wazuh-agent`. | Lokasi tak dikenal masuk `raw`. |
| VictoriaLogs membalas **200** untuk baris > 262.144 byte, waktu di luar retensi, dan sebagian baris rusak; **400** bila seluruh isi gagal dibaca. gzip diterima. `_msg` kosong diganti teks peringatan. | Ukuran dan waktu dijaga sebelum dikirim; pesan kosong tidak dikirim. |
| BunkerWeb 1.6 (dokumentasi): `LOG_FORMAT` bawaan `$host $remote_addr - $request_id $bw_log_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`, dan `USE_REAL_IP` bawaannya `no`. | Decoder khusus, dan runbook IP asli (Task 9). |

## Struktur file

```
crates/gosentra-proto/src/
  replay.rs                 jendela counter pesan masuk                         (Task 3)
crates/gosentra-store/                                                          (baru)
  migrations/0001_agents.sql
  src/lib.rs, error.rs, db.rs        buka + migrasi SQLite                      (Task 1)
  src/seal.rs                        enkripsi key agent                         (Task 1)
  src/tokens.rs, src/agents.rs       token, enrollment, counter, status         (Task 1, 4, 11)
  src/vlogs.rs                       client + batcher VictoriaLogs              (Task 10)
crates/gosentra-ingest/src/
  directory.rs              agent di memori (pengganti keystore.rs)             (Task 2)
  fsutil.rs                 write_atomic (pindahan dari keystore.rs)            (Task 2)
  counter.rs                counter pesan keluar                                (Task 4)
  queue.rs                  antrean berbatas byte                               (Task 5)
  session.rs                satu koneksi agent: baca, tulis, kuras, idle        (Task 5)
  dump.rs                   FrameDump (pindahan dari remoted.rs)                (Task 5)
  limits.rs                 slot koneksi per IP, pembatas laju log              (Task 6)
  authd.rs, remoted.rs      listener
crates/gosentra-decode/                                                         (baru)
  src/lib.rs, event.rs, http.rs, json.rs, bunkerweb.rs                          (Task 7)
  src/nginx_error.rs, laravel.rs, syslog.rs, source.rs                          (Task 8)
  src/client_ip.rs, geoip.rs                                                    (Task 9)
  tests/fixtures/mmdb/                                                          (Task 9)
crates/gosentra-server/src/
  main.rs, cli.rs, serve.rs                                                     (Task 2)
  pipeline.rs, row.rs, status.rs, metrics.rs                                    (Task 11)
  spike.rs                  menyusut: /healthz, /metrics, /spike/agents, /spike/ar
tests/loadgen/              simulator agent (anggota workspace)                 (Task 13)
tests/load/compose.yml, scripts/load.ps1                                        (Task 13)
tests/e2e/, scripts/e2e.ps1 empat skenario paralel                              (Task 2, 12)
deploy/systemd/gosentra.service, victoria-logs.service                          (Task 2, 10)
deploy/nginx/gosentra-log-format.conf                                           (Task 7)
deploy/bunkerweb/README.md, deploy/geoip/README.md                              (Task 9)
docs/fase-1-laporan.md                                                          (Task 13)
```

Task 7–9 tidak bergantung pada Task 1–6.

---

### Task 1: `gosentra-store` — SQLite, enkripsi key, token, enrollment

**Files:**
- Create: `crates/gosentra-store/Cargo.toml`, `migrations/0001_agents.sql`, `src/{lib,error,db,seal,tokens,agents}.rs`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: `gosentra_proto::keys::{AgentKey, generate_raw_key, validate_agent_name}`, `gosentra_proto::enroll::EnrollError`.
- Produces:
  ```rust
  pub enum StoreError { Sql(sqlx::Error), Migrate(sqlx::migrate::MigrateError), Io(io::Error),
                        InvalidMasterKey, WrongMasterKey, InvalidAgentName, Corrupt(&'static str) }
  pub struct KeySeal;                       // Debug: "KeySeal(<redacted>)"
  impl KeySeal { pub fn from_hex(text: &str) -> Result<KeySeal, StoreError>; }   // tepat 64 hex
  #[derive(Clone)] pub struct Store;
  impl Store {
      pub async fn open(path: &Path) -> Result<Store, StoreError>;               // buat file 0600, migrasi
      pub async fn check_seal(&self, seal: &KeySeal) -> Result<(), StoreError>;
      pub async fn close(&self);
      pub async fn create_token(&self, agent_name: Option<&str>, ttl: Duration, now: OffsetDateTime) -> Result<NewToken, StoreError>;
      pub async fn enroll(&self, seal: &KeySeal, token: Option<&str>, name: &str, now: OffsetDateTime) -> Result<AgentKey, EnrollError>;
      pub async fn load_agents(&self, seal: &KeySeal) -> Result<Vec<StoredAgent>, StoreError>;
  }
  pub struct NewToken { pub token: String, pub expires_at: OffsetDateTime }      // Debug menyensor token
  pub struct StoredAgent { pub key: AgentKey, pub rx_seq: u64 }
  ```

- [ ] **Step 1: Tulis migrasi.** Skema ini juga memuat kolom untuk Task 4 dan 11:

  ```sql
  CREATE TABLE meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
  CREATE TABLE agents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,      -- an id is never reused
    name TEXT NOT NULL UNIQUE,
    sealed_key BLOB NOT NULL,
    enrolled_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'never_connected'
      CHECK (status IN ('never_connected', 'active', 'disconnected')),
    connected_at INTEGER, disconnected_at INTEGER, last_seen_at INTEGER,
    version TEXT, uname TEXT, agent_ip TEXT, peer_ip TEXT, merged_sum TEXT,
    tx_global INTEGER NOT NULL DEFAULT 0,
    rx_seq INTEGER NOT NULL DEFAULT 0,
    rx_reset INTEGER NOT NULL DEFAULT 0
  ) STRICT;
  CREATE TABLE enrollment_tokens (
    id INTEGER PRIMARY KEY, token_hash BLOB NOT NULL UNIQUE, agent_name TEXT,
    created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, used_at INTEGER, used_by TEXT
  ) STRICT;
  ```
- [ ] **Step 2: Tulis test yang gagal** (`now` tetap `2026-12-29 10:00 UTC`, TTL 1 jam):
  - `token_enrolls_exactly_once`: enroll `web01` → id `001`, `ip == "any"`, key 64 hex; token yang sama untuk `web02` → `InvalidPassword`.
  - `token_expires`: pada `now + 3599s` diterima; pada `now + 3600s` → `InvalidPassword`.
  - `missing_or_unknown_token_is_refused`: `None` dan `Some("x")` → `InvalidPassword`.
  - `plain_token_cannot_take_over_a_name`: `web01` sudah ada → `DuplicateName("web01")`; token itu masih bisa dipakai untuk `web02`.
  - `named_token_replaces_only_its_agent`: token untuk `web01` dipakai `web02` → `InvalidPassword`; dipakai `web01` → id baru `002`, dan `load_agents` hanya berisi `002`.
  - `secrets_are_not_readable_on_disk`: gabungan isi `.db` dan `-wal` tidak memuat `raw_key` maupun teks token.
  - `wrong_master_key_is_reported`: `check_seal(a)` ok, dibuka ulang `check_seal(b)` → `WrongMasterKey`.
  - `sealed_key_is_bound_to_its_agent`: tukar `sealed_key` dua baris lewat SQL → `load_agents` error, bukan key yang salah.
  - `concurrent_enrollments_get_distinct_ids`: 16 task bersamaan → 16 id berbeda.
  - `second_process_can_create_tokens`: dua `Store` pada file yang sama; token dari yang satu dipakai lewat yang lain.
  - `database_file_is_private`: mode `0600`.
- [ ] **Step 3: Jalankan** `.\scripts\dev.ps1 cargo test -p gosentra-store`. Expected: gagal kompilasi.
- [ ] **Step 4: Implementasi `db.rs`.** Dua pool: penulis `max_connections(1)`, pembaca `max_connections(4)` read-only. WAL, `synchronous=FULL` (enrollment dan counter tidak boleh hilang saat mati listrik), `busy_timeout` 5 detik.
- [ ] **Step 5: Implementasi `seal.rs`.** XChaCha20-Poly1305, nonce acak 24 byte di depan ciphertext, AAD `gosentra/agent-key/v1/<nama>`. `check_seal` menyimpan nilai uji di `meta` (`master_key_check`) pada pemakaian pertama, lalu mencocokkannya.
- [ ] **Step 6: Implementasi `tokens.rs` dan `agents.rs`.** Token = 32 karakter alfanumerik acak; yang disimpan SHA-256-nya. `enroll` berjalan dalam satu transaksi `BEGIN IMMEDIATE`: cek token, cek nama, hapus baris lama bila token khusus nama itu, sisipkan, tandai token terpakai.
- [ ] **Step 7: Jalankan** test. Expected: semua lulus.
- [ ] **Step 8: CI.** Tambah job `musl` di `ci.yml`: pasang `musl-tools`, lalu `cargo build --locked --release --target x86_64-unknown-linux-musl -p gosentra-server`. SQLite membawa kode C, jadi build statis perlu dijaga.
- [ ] **Step 9: Commit** `feat(store): sqlite state, sealed agent keys, one-time enrollment tokens`.

---

### Task 2: Enrollment dengan token dan CLI

**Files:**
- Create: `crates/gosentra-ingest/src/{directory,fsutil}.rs`, `crates/gosentra-server/src/{cli,serve}.rs`
- Modify: `crates/gosentra-ingest/src/{authd,remoted,lib}.rs`, `tests/{authd,remoted}.rs`, `crates/gosentra-server/src/{main,spike}.rs`, `deploy/systemd/gosentra.service`, `scripts/e2e.ps1`, `tests/e2e/compose.yml`, `tests/e2e/agent/entrypoint.sh`
- Delete: `crates/gosentra-ingest/src/keystore.rs`

**Interfaces:**
- Consumes: Task 1.
- Produces:
  ```rust
  pub struct Agent { pub id: Arc<str>, pub name: Arc<str>, /* derived key, revoked token: private */ }
  pub struct AgentDirectory;
  impl AgentDirectory {
      pub async fn load(store: Store, seal: KeySeal) -> Result<AgentDirectory, StoreError>;  // termasuk check_seal
      pub async fn enroll(&self, token: Option<&str>, name: &str) -> Result<AgentKey, EnrollError>;
      pub fn get(&self, id: &str) -> Option<Arc<Agent>>;
      pub fn list(&self) -> Vec<Arc<Agent>>;                     // urut id
  }
  pub struct AuthdConfig { pub addr: SocketAddr, pub tls_dir: PathBuf }                     // tanpa password
  // Authd::bind dan Remoted::bind menerima Arc<AgentDirectory>
  ```
  CLI: `gosentra serve --data-dir D --master-key-file F ...`; `gosentra token create --data-dir D [--agent-name N] [--ttl-minutes 60]`; `gosentra agent list --data-dir D`. Database di `<data-dir>/gosentra.db`. Opsi `--enroll-password-file` dihapus.

- [ ] **Step 1: Tulis test yang gagal.**
  - `directory.rs`: `replacing_an_agent_revokes_the_old_one` (enroll ulang dengan token bernama → `get("001")` = `None`, `Agent` lama ter-revoke); `loads_agents_after_restart`.
  - `tests/authd.rs`: ganti test password menjadi token (`enrolls_with_token`, `refuses_without_token`, `refuses_used_token` → balasan `ERROR: Invalid password. Unable to add agent`); tambah `enrolls_over_tls_1_2` (client rustls dibatasi TLS 1.2), `keeps_serving_after_a_failed_connection`, `cancel_ends_an_accepted_connection`, `refuses_to_start_with_half_a_certificate` (hanya `authd.key` atau hanya `authd.crt` ada → error, file yang ada tidak berubah).
  - `cli.rs`: `token_create_prints_only_the_token` (stdout satu baris 32 karakter, sisanya di stderr); `master_key_file_accepts_bom_and_crlf`, `master_key_errors_do_not_quote_the_file` (kasus sama seperti test `read_password` sekarang); `data_dir_is_private` (mode `0700`).
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi `AgentDirectory`.** Key turunan dihitung sekali per agent. `enroll` memegang satu `tokio::sync::Mutex` dari penulisan store sampai cache diperbarui, supaya urutan keduanya sama. Sesi memegang `Arc<Agent>` dan berakhir saat agent itu di-revoke, menggantikan pencarian key per pesan.
- [ ] **Step 4: Sesuaikan `authd.rs`.** Hapus mode terbuka dan password statis. `write_atomic` pindah ke `fsutil.rs` dan mem-fsync direktori induk sesudah rename.
- [ ] **Step 5: Pecah `main.rs`** menjadi `cli.rs` (argumen, subcommand, pembaca file secret `read_secret_line(path, what)`) dan `serve.rs`. Log ke stderr.
- [ ] **Step 6: Unit systemd.** Ganti ke `--master-key-file /etc/gosentra/master.key`. Komentar persiapan: buat user, `openssl rand -hex 32` ke file mode `0640 root:gosentra`, simpan salinannya terpisah dari backup, dan token dibuat dengan `sudo -u gosentra gosentra token create --data-dir /var/lib/gosentra`. Jalankan `systemd-analyze verify`; expected exit 0.
- [ ] **Step 7: E2E.** `e2e.ps1` membuat master key acak dan token (`docker compose run --rm gosentra token create`) sebelum agent start; `entrypoint.sh` membaca token dari file yang di-mount dan gagal bila salah satu `sed` tidak mengubah apa pun. Jalankan `.\scripts\e2e.ps1`. Expected: empat `PASS`, exit 0.
- [ ] **Step 8: Commit** `feat: enroll agents with one-time tokens, add token and agent commands`.

---

### Task 3: Jendela counter dan sisa pekerjaan `gosentra-proto`

**Files:**
- Create: `crates/gosentra-proto/src/replay.rs`
- Modify: `crates/gosentra-proto/src/{lib,secure,frame,keys,control}.rs` dan pemanggil `write_frame`

**Interfaces:**
- Produces:
  ```rust
  pub const WINDOW: u64 = 64;
  pub const ROLLBACK: u64 = 20_000;
  pub fn sequence(global: u32, local: u16) -> u64;          // global * 10_000 + local
  #[derive(Debug, Clone, Copy)] pub struct ReplayWindow;
  impl ReplayWindow {
      pub fn starting_at(highest: u64) -> ReplayWindow;     // semua <= highest dianggap sudah terlihat
      pub fn highest(&self) -> u64;
      pub fn accept(&mut self, seq: u64) -> bool;           // pesan di tengah sesi
      pub fn accept_first(&mut self, seq: u64, agent_is_live: bool) -> First;
  }
  pub enum First { Accepted, RolledBack, Refused }
  pub fn write_frame(msg: &[u8], out: &mut BytesMut) -> Result<(), ProtoError>;   // dulu tanpa Result
  ```

- [ ] **Step 1: Tulis test yang gagal.**

  ```rust
  #[test] fn sequence_orders_counters() { assert!(sequence(0, 9997) < sequence(1, 1)); }
  #[test] fn accepts_swapped_messages_once() {
      let mut w = ReplayWindow::starting_at(100);
      assert!(w.accept(102) && w.accept(101));
      assert!(!w.accept(101) && !w.accept(102) && !w.accept(100));
  }
  #[test] fn window_has_64_places() {
      let mut w = ReplayWindow::starting_at(0);
      assert!(w.accept(1000));
      assert!(!w.accept(936));
      assert!(w.accept(937));
  }
  #[test] fn first_message_after_power_loss() {
      let mut w = ReplayWindow::starting_at(50_000);
      assert_eq!(w.accept_first(30_000, true), First::Refused);
      assert_eq!(w.accept_first(29_999, false), First::Refused);
      assert_eq!(w.accept_first(30_000, false), First::RolledBack);
      assert_eq!(w.highest(), 30_000);
      assert_eq!(w.accept_first(30_001, true), First::Accepted);
  }
  ```
  Ditambah untuk sisa daftar gerbang: `encode_rejects_local_above_9999`; `write_frame_rejects_empty_and_oversized`; `largest_incompressible_payload_fits_max_msg` (`MAX_PAYLOAD` byte acak → hasil `encode` + prefix id ≤ `MAX_MSG`, dan bisa di-`decode`); `checksum_mismatch_is_reported` dan `malformed_header_is_reported` (susun plaintext sendiri lewat `seal`); `control_edge_cases` (`#!-` saja, `#!-agent startupX`, `#!-req` tanpa isi, keepalive tanpa newline: tidak panic, hasil sesuai jenisnya).
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi.** `ReplayWindow` = `highest: u64` + bitmap `u64` (bit 0 = `highest`). `generate_raw_key` mewajibkan `rand::CryptoRng`. Bila `largest_incompressible_payload_fits_max_msg` gagal, turunkan `MAX_PAYLOAD` dan catat angkanya di `docs/protocol/wazuh-4.14.md` serta `AGENTS.md`.
- [ ] **Step 4: Jalankan** test. Expected: lulus.
- [ ] **Step 5: Commit** `feat(proto): replay window, stricter encoders`.

---

### Task 4: Counter persisten dua arah

**Files:**
- Create: `crates/gosentra-ingest/src/counter.rs`
- Modify: `crates/gosentra-store/src/agents.rs`, `crates/gosentra-ingest/src/{directory,remoted}.rs`, `tests/{common/mod,remoted}.rs`, `crates/gosentra-server/src/{cli,serve}.rs`

**Interfaces:**
- Consumes: Task 1–3.
- Produces:
  ```rust
  impl Store {
      pub async fn reserve_tx_global(&self, agent_id: &str, now: OffsetDateTime) -> Result<u32, StoreError>;
      pub async fn save_rx(&self, counters: &[(Arc<str>, u64)]) -> Result<(), StoreError>;   // satu transaksi
      pub async fn request_counter_reset(&self, name: &str) -> Result<bool, StoreError>;     // false: nama tak dikenal
      pub async fn take_counter_reset(&self, agent_id: &str) -> Result<bool, StoreError>;    // true sekali
  }
  impl AgentDirectory { pub async fn save_counters(&self) -> Result<(), StoreError>; }       // hanya yang berubah
  ```
  CLI: `gosentra agent reset-counter --data-dir D <nama>`.

- [ ] **Step 1: Sesuaikan `FakeAgent`.** Counter-nya dipegang `Server` test dan berlanjut di tiap sambungan, seperti agent asli. Tambah `send_raw_frame` untuk memutar ulang frame yang direkam.
- [ ] **Step 2: Tulis test yang gagal.**
  - `reserve_tx_global_always_rises`: dua panggilan dengan `now` sama → naik; `now` mundur satu jam → tetap naik; `now` maju → minimal detik unix `now`.
  - `replies_never_reuse_a_counter`: dua sesi dalam detik yang sama, lalu satu sesi sesudah direktori dimuat ulang dari file yang sama → semua `(global, local)` balasan naik tegas.
  - `counter_rolls_over_to_a_new_reservation`: sesudah 9997 pesan, `global` berikutnya berasal dari `reserve_tx_global`.
  - `replayed_startup_does_not_displace_a_live_agent`: frame startup yang direkam dikirim di koneksi baru → koneksi itu ditutup tanpa balasan; agent asli masih mendapat pong.
  - `replayed_message_in_a_session_is_dropped`: frame log yang sama dua kali → satu event, koneksi tetap terbuka.
  - `agent_with_rolled_back_counter_reconnects`: agent offline, counter mundur 500 → startup dibalas ack.
  - `far_rolled_back_counter_needs_a_reset`: mundur > `ROLLBACK` → ditolak; sesudah `request_counter_reset` → diterima; penolakan berlaku lagi sesudahnya.
- [ ] **Step 3: Jalankan** test. Expected: gagal.
- [ ] **Step 4: Implementasi counter keluar.** `UPDATE agents SET tx_global = MAX(tx_global + 1, ?unix_now) ... RETURNING tx_global`, dipanggil sebelum balasan pertama tiap sesi dan setiap `local` habis. Database yang dipulihkan dari backup lama tetap menghasilkan angka lebih tinggi karena memakai waktu. Bila store gagal, koneksi ditutup dengan log error.
- [ ] **Step 5: Implementasi counter masuk.** `Agent` memegang `Mutex<ReplayWindow>`, dimuat dari `rx_seq`. Pesan pertama memakai `accept_first`, sisanya `accept`. Bila `Refused`, panggil `take_counter_reset`; bila `true`, mulai jendela baru di counter itu. `RolledBack` dicatat sebagai peringatan. Pesan yang ditolak menaikkan `gosentra_messages_refused_total{reason="replayed"}` (crate `metrics`).
- [ ] **Step 6: `serve.rs`** memanggil `save_counters` tiap 10 detik dan sekali saat berhenti.
- [ ] **Step 7: Jalankan** test, lalu **commit** `feat(ingest): persistent message counters in both directions`.

---

### Task 5: Sesi yang tidak kehilangan baris, dan antrean berbatas byte

**Files:**
- Create: `crates/gosentra-ingest/src/{queue,session,dump}.rs`
- Modify: `crates/gosentra-ingest/src/{remoted,directory,lib}.rs`, `tests/remoted.rs`, `crates/gosentra-server/src/{cli,serve,spike}.rs`

**Interfaces:**
- Produces:
  ```rust
  pub struct QueueLimits { pub bytes: usize, pub bytes_per_agent: usize }     // default 32 MiB, 4 MiB
  pub struct QueueRoom;                                                       // mengembalikan jatah saat di-drop
  pub struct RemotedConfig { pub addr: SocketAddr, pub probe_rsync_no_data: bool, pub queue: QueueLimits,
                             pub idle_timeout: Duration, pub dump_frames_dir: Option<PathBuf> }
  pub struct LogEvent { pub agent_id: Arc<str>, pub agent_name: Arc<str>, pub mq: char, pub location: String,
                        pub message: Vec<u8>, pub received_at: OffsetDateTime, pub room: QueueRoom }
  pub enum IngestEvent { Log(LogEvent), RsyncState { agent_id: Arc<str>, component: String } }
  pub struct SessionInfo { pub agent_id: Arc<str>, pub peer: SocketAddr, pub connected_at: OffsetDateTime,
                           pub last_seen_at: OffsetDateTime, pub keepalive: Option<Keepalive> }
  impl RemotedHandle { pub fn sessions(&self) -> Vec<SessionInfo>; /* send() tetap; connected() dihapus */ }
  // Remoted::bind mengembalikan (Remoted, mpsc::UnboundedReceiver<IngestEvent>)
  ```
  CLI: `--agent-idle-timeout <detik>` (120), `--event-queue-bytes <n>` (33554432, paling kecil 131072; `bytes_per_agent` = seperdelapannya, paling kecil 131072).

Perilaku yang harus dipenuhi:

1. **Biaya** satu event = panjang lokasi + panjang pesan + 512, dipotong ke `bytes_per_agent` supaya pesan terbesar tidak menunggu selamanya. Jatah diambil per agent dulu, baru total. Channel-nya sendiri tak berbatas, karena jatah itulah batasnya.
2. **Status tidak lewat antrean.** `Connected`, `Disconnected`, dan `Keepalive` dihapus dari `IngestEvent`; keadaan sesi dibaca lewat `sessions()`. Jadi status tetap benar walau VictoriaLogs macet.
3. **Awal sesi:** pesan pertama sah → minta sesi lama agent itu berhenti dan **tunggu sampai selesai dikuras** → tunggu antrean punya ruang → daftarkan → baru balas ack. Selama belum di-ack, agent asli tetap offline dan menyimpan barisnya di file. Koneksi ketiga menggantikan koneksi kedua yang masih menunggu.
4. **Akhir sesi = kuras dulu.** Bila sesi digantikan, server berhenti, atau penulisan gagal: berhenti membalas, tutup sisi tulis (FIN) supaya agent berhenti mengirim dan menutup koneksinya, lalu terus membaca dan memproses sampai EOF atau error. Bila peer tidak menutup, berhenti sesudah 1 detik tanpa data atau 8 MiB. Saat server berhenti, batas totalnya 5 detik. Tanpa menguras: agent di-revoke, dan pesan yang tidak bisa dibuka.
5. **Idle:** sesi ditutup bila `idle_timeout` lewat **saat menunggu data dari socket**. Waktu menunggu antrean tidak dihitung.
6. **Keluar:** jatah kirim per agent 1 MiB; bila terlampaui, sesi ditutup (sama seperti antrean penuh sekarang).
7. Entri registry dihapus oleh guard `Drop`, sehingga panic tidak meninggalkan sesi basi. Tidak ada `tracing` selagi kunci registry dipegang.

- [ ] **Step 1: Tulis test yang gagal.**
  - `queue.rs`: `room_returns_when_dropped`, `one_agent_cannot_take_all_room` (jatah 1 KiB per agent dari total 8 KiB; agent A macet, agent B tetap dapat jatah).
  - `tests/remoted.rs`:
    - `lines_survive_a_reset_connection`: antrean kecil dan belum dibaca; agent mengirim 500 baris + 5 keepalive, lalu menutup dengan `SO_LINGER 0`; begitu antrean dibaca, ke-500 baris datang berurutan.
    - `lines_survive_replacement`: 500 baris di koneksi pertama, koneksi kedua menyambung → 500 baris itu datang sebelum baris pertama koneksi kedua, dan koneksi kedua mendapat ack.
    - `shutdown_loses_nothing_from_a_busy_agent`: agent mengirim satu baris tiap 10 ms sampai membaca EOF, lalu menutup; `shutdown.cancel()` di tengahnya → semua baris yang berhasil ditulis datang sebagai event, lalu channel tertutup.
    - `full_queue_withholds_the_startup_ack`: antrean penuh → tidak ada balasan selama 500 ms; antrean dibaca → ack.
    - `silent_agent_is_dropped` (`idle_timeout` 300 ms → `sessions()` kosong) dan `waiting_for_the_queue_is_not_idle`.
    - `sessions_report_keepalive_details` (versi `v4.14.12`, `agent_ip` `192.0.2.10`, `last_seen_at` bergerak).
    - `log_event_carries_agent_name_and_time`; `two_frames_in_one_write`; `zero_length_frame_closes`; `zlib_bomb_closes`.
    - `outbound_bytes_are_bounded`: agent yang tidak membaca, 1 MiB + 1 pesan → sesi ditutup.
  - `session.rs`: `dropping_the_guard_unregisters`.
  - Test lama yang memeriksa `Connected`/`Disconnected`/`Keepalive` atau "koneksi baru langsung menggantikan sesi yang macet" ditulis ulang ke `sessions()` dan perilaku nomor 3; sebutkan tiap penggantian di laporan task.
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi** `queue.rs` (dua `tokio::sync::Semaphore`; yang per agent disimpan di `Agent`), lalu `session.rs` dan `remoted.rs` sesuai perilaku di atas. `remoted.rs` hanya berisi listener, registry, dan handle.
- [ ] **Step 4: Sesuaikan server** supaya tetap jalan: `spike.rs` mengambil status dari `sessions()`; `/spike/events` masih ada sampai Task 11. Batas waktu berhenti di `serve.rs` naik dari 2 menjadi 8 detik (`docker stop` memberi 10): pengurasan sesi paling lama 5 detik, sisanya untuk pipeline.
- [ ] **Step 5: Jalankan** `check.sh` dan `.\scripts\e2e.ps1`. Expected: keduanya exit 0.
- [ ] **Step 6: Commit** `feat(ingest): bound the queue by bytes and keep every received line`.

---

### Task 6: Slot koneksi dan pembatas laju log

**Files:**
- Create: `crates/gosentra-ingest/src/limits.rs`
- Modify: `crates/gosentra-ingest/src/{authd,remoted,session}.rs`, `tests/{authd,remoted}.rs`

**Interfaces:**
- Produces:
  ```rust
  pub(crate) struct Slots;       impl Slots { fn new(total: usize, per_ip: usize) -> Slots; fn try_take(&self, ip: IpAddr) -> Option<Slot>; }
  pub(crate) struct LogLimiter;  impl LogLimiter { fn new(burst: u32, per: Duration) -> LogLimiter; fn allow(&self) -> Option<u64>; }  // jumlah yang ditekan sejak izin terakhir
  ```

| Listener | Belum terautentikasi, total | Per IP | Batas waktu |
|---|---|---|---|
| remoted 1514 | 256 | 16 | 10 detik (dulu 30) |
| authd 1515 | 64 | 8 | 10 detik (dulu 30) |

Slot dilepas begitu pesan pertama sah. Tanpa slot, koneksi langsung ditutup dan `gosentra_connections_refused_total{listener}` naik; loop accept tidak pernah menunggu. Sesi terautentikasi sudah dibatasi paling banyak dua per agent (aktif + menunggu).

- [ ] **Step 1: Tulis test yang gagal.** `slots_are_limited_per_ip_and_in_total`, `slot_returns_on_drop`; `log_limiter_counts_what_it_suppressed` (burst 2: tiga panggilan → `Some(0), Some(0), None`; sesudah jendela lewat → `Some(1)`). Di `tests/remoted.rs`: `idle_peers_cannot_block_an_agent` (16 koneksi diam dari `127.0.0.2`, koneksi ke-17 dari sana ditutup, agent dari `127.0.0.1` tetap mendapat ack) dan `unauthenticated_connection_is_closed_after_10_seconds` (waktu tokio dipause). Di `tests/authd.rs`: `silent_connection_times_out` dan `idle_peers_cannot_block_enrollment`.
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi.** `LogLimiter` 10 per 60 detik untuk tiap jenis: koneksi buruk, pesan buruk, enrollment ditolak, counter ditolak. Pesan yang lolos membawa field `suppressed`. Tiap kejadian tetap menaikkan metrik `gosentra_messages_refused_total{reason}` (`replayed`, `undecodable`, `unknown_agent`, `bad_frame`).
- [ ] **Step 4: Jalankan** `check.sh`, lalu **commit** `feat(ingest): per-address connection limits and rate-limited warnings`.

---

### Task 7: `gosentra-decode` — access log (nginx, BunkerWeb, JSON)

**Files:**
- Create: `crates/gosentra-decode/Cargo.toml`, `src/{lib,event,http,json,bunkerweb}.rs`, `deploy/nginx/gosentra-log-format.conf`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Debug, Clone, Default, PartialEq)]
  pub struct Event {
      pub source: &'static str, pub kind: &'static str,            // kind ditulis sebagai field "type"
      pub time: Option<OffsetDateTime>,                            // hanya bila log menyebut zona waktu
      pub peer_ip: Option<IpAddr>, pub forwarded_for: Option<String>, pub cf_connecting_ip: Option<String>,
      pub method: Option<String>, pub url: Option<String>, pub status_code: Option<u16>, pub bytes: Option<u64>,
      pub referer: Option<String>, pub user_agent: Option<String>, pub host: Option<String>,
      pub user: Option<String>, pub program: Option<String>, pub level: Option<String>, pub message: Option<String>,
  }
  pub struct Decoded { pub event: Event, pub parsed: bool }        // parsed = false: hanya source dan kind yang terisi
  pub enum Decoder { NginxAccess, NginxError, BunkerwebAccess, BunkerwebError, Laravel, Auth, Syslog, Json, Raw }
  impl Decoder { pub fn decode(self, line: &str) -> Decoded; }
  impl FromStr for Decoder;                                        // "nginx-access", "nginx-error", "bunkerweb-access", ...
  ```
  `Raw` selalu `parsed: true`, karena tidak ada yang perlu dipecah. Varian yang belum ditangani di task ini mengembalikan `parsed: false` sampai Task 8.

| Decoder | `source` | `type` |
|---|---|---|
| nginx-access / nginx-error | `nginx` | `access` / `error` |
| bunkerweb-access / bunkerweb-error | `bunkerweb` | `access` / `error` |
| laravel | `laravel` | `app` |
| auth | `auth` | `syslog` |
| syslog | `auth` bila programnya termasuk daftar auth, selain itu `raw` | `syslog` |
| json / raw | `json` / `raw` | `log` |

- [ ] **Step 1: Tulis test yang gagal.** Tiap baris: masukan → field yang diperiksa.

  ```
  combined          203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET /wp-login.php?a=1 HTTP/1.1" 404 153 "-" "curl/8"
                    → peer 203.0.113.7, time 2026-12-29T03:00:00Z, GET, /wp-login.php?a=1, 404, 153, referer None, ua curl/8
  main (nginx.org)  ... "curl/8" "198.51.100.9, 192.0.2.1"        → forwarded_for "198.51.100.9, 192.0.2.1"
  TLS ke port 80    203.0.113.7 - - [...] "\x16\x03\x01\x02" 400 157 "-" "-"   → 400, method None, url None, parsed true
  request kosong    203.0.113.7 - - [...] "" 400 0 "-" "-"        → 400, method None, parsed true
  escape nginx      ... "GET /?q=\x22x\x22 HTTP/1.1" ...          → url /?q="x"
  user berspasi     203.0.113.7 - a [b] c [29/Dec/2026:10:00:00 +0700] "GET / HTTP/1.1" 401 0 "-" "-"
                    → peer 203.0.113.7, user "a [b] c", time terisi, 401
  IPv6              2001:db8::7 - - [...] "GET / HTTP/1.1" 200 1 "-" "-"        → peer 2001:db8::7
  BunkerWeb 1.6     app.example.internal 203.0.113.7 - 0f1e2d3c - [...] "POST /login HTTP/2.0" 403 0 "-" "x"
                    → host app.example.internal, peer 203.0.113.7, POST, /login, 403, user None
  BunkerWeb lama    app.example.internal 203.0.113.7 - - [...] "GET / HTTP/1.1" 200 5 "-" "x"   → sama, tanpa request id
  bukan access log  "hello world"                                 → parsed false, source nginx, type access
  JSON GoSentra     satu baris dari deploy/nginx/gosentra-log-format.conf → semua field, termasuk cf_connecting_ip
  JSON angka/teks   {"status":404} dan {"status":"404"}           → keduanya 404
  ```
  Ditambah property test `decoders_never_panic`: string acak ke semua varian `Decoder`.
- [ ] **Step 2: Jalankan** `.\scripts\dev.ps1 cargo test -p gosentra-decode`. Expected: gagal.
- [ ] **Step 3: Implementasi `http.rs`.** Nginx meng-escape `"` di dalam field, jadi tanda kutip pertama di baris selalu awal `$request`. Pecah di sana: waktu = isi kurung siku terakhir sebelum kutip itu, user = teks antara ` - ` dan kurung siku itu. `-` berarti kosong. `\xHH` dikembalikan ke byte, lalu UTF-8 lossy. Method hanya diterima bila huruf besar semua dan request berbentuk tiga bagian. Field berkutip keempat dipakai sebagai `forwarded_for` hanya bila semua bagiannya IP. Untuk BunkerWeb: bila token pertama baris itu IP, baca sebagai combined; bila ada dua token atau lebih antara ` - ` dan waktu, yang pertama adalah request id dan sisanya user.
- [ ] **Step 4: Implementasi `json.rs`.** Satu tabel alias dipakai decoder `json` dan access log berformat JSON (baris berawalan `{`):

  | Field | Nama yang dikenali, urut prioritas |
  |---|---|
  | time | `time`, `timestamp`, `@timestamp`, `datetime` (RFC 3339 dengan zona) |
  | peer_ip | `remote_addr`, `client_ip`, `src_ip`, `ip` |
  | forwarded_for / cf_connecting_ip | `x_forwarded_for`, `http_x_forwarded_for` / `cf_connecting_ip`, `http_cf_connecting_ip` |
  | method / url | `method`, `request_method` / `url`, `uri`, `request_uri`, `path` |
  | status_code / bytes | `status`, `status_code` / `bytes`, `body_bytes_sent`, `size` |
  | host / user | `host`, `http_host` / `user`, `remote_user` |
  | referer / user_agent | `referer`, `http_referer` / `user_agent`, `http_user_agent` |
  | level / message | `level`, `severity`, `level_name` / `message`, `msg` |
- [ ] **Step 5: Tulis `gosentra-log-format.conf`**: `log_format gosentra escape=json` satu baris JSON berisi `time` (`$time_iso8601`), `remote_addr`, `x_forwarded_for`, `cf_connecting_ip`, `host`, `user`, `method`, `url` (`$request_uri`), `status`, `bytes`, `referer`, `user_agent`, `request_time`; komentar pemakaian; opsional. Periksa sintaksnya dengan `nginx -t` di container `nginx:stable`.
- [ ] **Step 6: Jalankan** `check.sh`, lalu **commit** `feat(decode): http access log decoders`.

---

### Task 8: Decoder lain dan pemetaan lokasi

**Files:**
- Create: `crates/gosentra-decode/src/{nginx_error,laravel,syslog,source}.rs`
- Modify: `crates/gosentra-decode/src/{lib,bunkerweb}.rs`

**Interfaces:**
- Produces: `pub struct SourceMap; impl SourceMap { pub fn new(custom: &[(String, Decoder)]) -> Result<SourceMap, globset::Error>; pub fn decoder_for(&self, location: &str) -> Decoder; }`

- [ ] **Step 1: Tulis test yang gagal.**

  ```
  nginx error   2026/12/29 10:00:00 [error] 12#12: *5 open() "/srv/x" failed (2: No such file or directory), client: 203.0.113.7,
                server: app.example.internal, request: "GET /x HTTP/1.1", host: "app.example.internal"      (satu baris)
                → level error, peer 203.0.113.7, GET, /x, host app.example.internal, message open() "/srv/x" failed (...), time None
  tanpa client  2026/12/29 10:00:00 [notice] 1#1: signal process started   → level notice, peer None
  client ganda  path berisi ", client: 192.0.2.1, server: x"               → peer None, parsed true
  bunkerweb err baris nginx error yang sama                                → source bunkerweb, type error
  laravel       [2026-12-29 10:00:00] production.ERROR: SQLSTATE[HY000] boom {"exception":"x\n[stacktrace]\n#0 a.php(1)\n"}
                → level error, message berawalan SQLSTATE[HY000] tanpa baris stacktrace, time None
  laravel zona  [2026-12-29T10:00:00.123456+07:00] local.INFO: hi          → time 03:00:00.123456Z, level info
  laravel lain  "#0 /app/a.php(1)"                                         → parsed false
  sshd gagal    Dec 29 10:00:00 web01 sshd[99]: Failed password for invalid user admin from 203.0.113.7 port 4242 ssh2
                → program sshd, user admin, peer 203.0.113.7, time None
  sshd 9.8+     2026-12-29T10:00:00.5+07:00 web01 sshd-session[99]: Accepted publickey for ops from 203.0.113.7 port 1 ssh2
                → program sshd-session, user ops, time 03:00:00.5Z
  user palsu    ... sshd[9]: Invalid user x from 192.0.2.1 port 1 from 203.0.113.7 port 4242   → peer 203.0.113.7
  sudo          Dec 29 10:00:00 web01 sudo:   ops : TTY=pts/0 ; ... COMMAND=/bin/ls            → program sudo, user ops
  journald lain Dec 29 10:00:00 web01 kernel: usb 1-1                      → decoder syslog: source raw, program kernel
  ```
  Pemetaan (`source_map_defaults`): `/var/log/nginx/app.access.log` → nginx-access; `/var/log/nginx/error.log.1` → nginx-error; `/srv/a/storage/logs/laravel-2026-12-29.log` → laravel; `/var/log/bunkerweb/access.log` → bunkerweb-access; `/var/log/auth.log` dan `/var/log/secure` → auth; `journald`, `/var/log/syslog`, dan `/var/log/messages` → syslog; `last -n 20`, `/var/log/odoo/odoo.log`, dan `/var/log/bunkerweb/modsec_audit.log` → raw. `custom_patterns_win`: `("/srv/app/*.log", Laravel)` mengalahkan bawaan.
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi.** `level` selalu huruf kecil. Nginx error: bila `, client: ` muncul lebih dari sekali, IP dan request dibiarkan kosong, karena sebagian teksnya dikendalikan pengirim. sshd: ambil ` from <ip> port <n>` **terakhir**. Program auth: `sshd`, `sshd-session`, `sudo`, `su`, `login`, `systemd-logind`. Pola bawaan diperiksa berurutan, pola khusus lebih dulu:

  ```
  *bunkerweb*access*  *bunkerweb*error*  *nginx*access*  *nginx*error*  *laravel*.log
  */auth.log  */secure  journald  */syslog  */messages  *.json  *(raw)
  ```
- [ ] **Step 4: Jalankan** `check.sh`, lalu **commit** `feat(decode): error, laravel and auth decoders, location mapping`.

---

### Task 9: IP asli client dan GeoIP

**Files:**
- Create: `crates/gosentra-decode/src/{client_ip,geoip}.rs`, `crates/gosentra-decode/tests/geoip.rs`, `tests/fixtures/mmdb/{GeoIP2-City-Test.mmdb,GeoLite2-ASN-Test.mmdb,README.md}`, `deploy/bunkerweb/README.md`, `deploy/geoip/README.md`

**Interfaces:**
- Produces:
  ```rust
  pub struct TrustedProxies;
  impl TrustedProxies {
      pub fn new(own: Vec<IpNet>) -> TrustedProxies;               // ditambah range Cloudflare
      pub fn client_ip(&self, event: &Event) -> Option<ClientIp>;
  }
  pub struct ClientIp { pub ip: IpAddr, pub is_proxy: bool }       // is_proxy: hasil akhirnya masih proxy tepercaya
  pub struct GeoIp;
  impl GeoIp {
      pub fn open(city: Option<PathBuf>, asn: Option<PathBuf>) -> Result<GeoIp, GeoIpError>;
      pub fn lookup(&self, ip: IpAddr) -> Geo;
      pub fn reload_if_changed(&self) -> Result<bool, GeoIpError>;
  }
  pub struct Geo { pub country: Option<String>, pub city: Option<String>, pub asn: Option<u32>,
                   pub as_org: Option<String>, pub lat: Option<f64>, pub lon: Option<f64> }      // country = kode ISO
  ```

Aturan `client_ip`: (1) peer bukan proxy tepercaya → peer, header diabaikan. (2) Peer adalah IP Cloudflare dan `cf_connecting_ip` valid → itu. (3) Selain itu telusuri `forwarded_for` dari **kanan**, lewati proxy tepercaya, ambil IP pertama yang bukan. (4) Tidak ada → peer dengan `is_proxy = true`. IPv4-mapped (`::ffff:a.b.c.d`) dinormalkan lebih dulu.

- [ ] **Step 1: Tulis test yang gagal** (`own` = `192.0.2.10/32`, `CF` = alamat pertama range Cloudflare pertama):
  - `direct_peer_ignores_headers`: peer `203.0.113.7`, XFF `198.51.100.1` → `203.0.113.7`.
  - `walks_forwarded_for_from_the_right`: peer `192.0.2.10`, XFF `10.9.9.9, 203.0.113.7, <CF>` → `203.0.113.7` (isian palsu di kiri diabaikan).
  - `cloudflare_header_only_counts_from_cloudflare`: peer `CF`, CF-IP `203.0.113.7` → `203.0.113.7`; peer `192.0.2.10` dengan CF-IP `203.0.113.7` tanpa XFF → `192.0.2.10`, `is_proxy`.
  - `proxy_without_headers_is_flagged`, `mapped_ipv4_is_normalised`, `garbage_header_is_ignored`.
  - `geoip.rs`: `81.2.69.142` → country `GB`, city `London`; `1.0.0.1` → ASN 15169; `192.0.2.1` → semua kosong; `without_databases_lookup_is_empty`; `reloads_a_replaced_file`; `broken_replacement_keeps_the_old_database`.
- [ ] **Step 2: Fixture.** Unduh dua file yang disebut di keputusan 10; `README.md`-nya mencatat sumber, commit, lisensi, dan SHA-256. Bila isi database berbeda dari angka di Step 1, pakai isi database dan catat di laporan task.
- [ ] **Step 3: Jalankan** test. Expected: gagal.
- [ ] **Step 4: Implementasi.** Range Cloudflare sebagai konstanta (15 IPv4, 7 IPv6) dengan tanggal dan URL sumber `https://www.cloudflare.com/ips-v4` dan `/ips-v6`:

  ```
  173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20
  188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22
  2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
  ```
  GeoIP dibuka dengan mmap; `reload_if_changed` membandingkan mtime + ukuran dan menukar pembaca secara atomik.
- [ ] **Step 5: Runbook.** `deploy/bunkerweb/README.md`: cara memastikan BunkerWeb mencatat IP asli (`USE_REAL_IP=yes`, `REAL_IP_HEADER=CF-Connecting-IP`, `REAL_IP_FROM` = range Cloudflare), cara mengeceknya di `access.log`, dan dua cara mengambil log (paket Linux, Docker). `deploy/geoip/README.md`: file yang dibutuhkan (GeoLite2 atau DB-IP), dan wajib diganti dengan `mv`, bukan ditimpa, karena filenya di-mmap.
- [ ] **Step 6: Jalankan** `check.sh`, lalu **commit** `feat(decode): client address behind proxies, geoip lookup`.

---

### Task 10: Client dan batcher VictoriaLogs

**Files:**
- Create: `crates/gosentra-store/src/vlogs.rs`, `crates/gosentra-store/tests/vlogs.rs`, `deploy/systemd/victoria-logs.service`
- Modify: `deploy/docker-compose.dev.yml`

**Interfaces:**
- Produces:
  ```rust
  #[derive(Clone)] pub struct VlogsClient;
  impl VlogsClient {
      pub fn new(base_url: &str) -> Result<VlogsClient, VlogsError>;
      pub async fn insert(&self, gzip: Vec<u8>) -> Result<(), InsertError>;
      pub async fn query(&self, logsql: &str) -> Result<Vec<serde_json::Map<String, Value>>, VlogsError>;
  }
  pub enum InsertError { Rejected { status: u16, body: String }, Unavailable(String) }
  pub struct Row<G> { pub json: Vec<u8>, pub source: &'static str, pub guard: G }   // guard di-drop sesudah baris tersimpan
  pub struct BatchLimits { pub rows: usize, pub bytes: usize, pub wait: Duration }  // 1000, 1 MiB, 1 s
  pub async fn run_batcher<G: Send + 'static>(rows: mpsc::Receiver<Row<G>>, client: VlogsClient,
      limits: BatchLimits, give_up: CancellationToken) -> BatchTotals;
  pub struct BatchTotals { pub stored: u64, pub dropped: u64 }
  ```

- [ ] **Step 1: Tulis test yang gagal** terhadap server HTTP tiruan (axum, dev-dependency) yang merekam isi yang sudah di-gunzip:
  - `sends_a_full_batch_at_once`: 1000 baris → satu request sebelum 1 detik; URL `/insert/jsonline?_stream_fields=agent_name,source,type&_time_field=_time&_msg_field=_msg`, `Content-Encoding: gzip`.
  - `sends_a_partial_batch_after_the_wait`; `splits_by_bytes`.
  - `retries_until_available`: 503 dua kali lalu 200 → semua baris tersimpan sekali, urutan tetap, `stored` benar.
  - `keeps_the_guard_until_stored`: selama 503, guard belum di-drop.
  - `rejected_batch_is_counted_and_skipped`: 400 → `dropped` naik sejumlah barisnya, batch berikutnya tetap terkirim.
  - `wrong_path_is_retried_not_dropped`: 404 diperlakukan `Unavailable`.
  - `closing_the_channel_flushes`; `give_up_reports_unsent_rows`.
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi.** Hanya 400 dan 413 yang `Rejected`; semua kegagalan lain dicoba lagi tanpa batas, jeda 0,5 detik berlipat sampai 5 detik, timeout request 30 detik. Metrik: `gosentra_events_stored_total{source}`, `gosentra_events_dropped_total{reason="rejected"|"shutdown"}`, `gosentra_vlogs_retries_total`, `gosentra_vlogs_up`.
- [ ] **Step 4: Unit `victoria-logs.service`** dengan flag `-storageDataPath=/var/lib/victoria-logs -httpListenAddr=127.0.0.1:9428 -retentionPeriod=30d -retention.maxDiskUsagePercent=70 -memory.allowedBytes=256MiB`, `MemoryMax=512M`, dan pengaman yang sama dengan `gosentra.service`. Komentarnya menyebut bahwa `-retentionPeriod` tidak boleh di bawah `8d`, karena log yang terlambat sampai 7 hari disimpan dengan waktu aslinya. Tambahkan `-retention.maxDiskUsagePercent=70` ke compose dev, dan `After=victoria-logs.service` ke `gosentra.service` supaya saat CT dimatikan `gosentra` berhenti lebih dulu. Buktikan: `systemd-analyze verify` exit 0, dan container v1.57.0 dengan flag yang sama menjawab `/health`.
- [ ] **Step 5: Jalankan** `check.sh`, lalu **commit** `feat(store): victorialogs client and batcher`.

---

### Task 11: Pipeline, status agent, dan metrik di `gosentra-server`

**Files:**
- Create: `crates/gosentra-server/src/{pipeline,row,status,metrics}.rs`
- Modify: `crates/gosentra-server/src/{cli,serve,spike}.rs`, `crates/gosentra-store/src/agents.rs`, `deploy/systemd/gosentra.service`, `tests/e2e/compose.yml`, `tests/e2e/agent/entrypoint.sh`, `tests/e2e/runner/run.sh`

**Interfaces:**
- Consumes: semua task sebelumnya.
- Produces:
  ```rust
  // store
  pub struct LiveAgent { pub id: Arc<str>, pub connected_at: OffsetDateTime, pub last_seen_at: OffsetDateTime, pub peer_ip: IpAddr,
                         pub version: Option<String>, pub uname: Option<String>, pub agent_ip: Option<String>, pub merged_sum: Option<String> }
  pub struct AgentRow { pub id: String, pub name: String, pub status: String, pub last_seen_at: Option<OffsetDateTime>,
                        pub version: Option<String>, pub uname: Option<String>, pub agent_ip: Option<String>, pub peer_ip: Option<String> }
  impl Store {
      pub async fn record_status(&self, live: &[LiveAgent], now: OffsetDateTime) -> Result<(), StoreError>;  // satu transaksi
      pub async fn list_agents(&self) -> Result<Vec<AgentRow>, StoreError>;
  }
  // row.rs
  pub fn event_time(logged: Option<OffsetDateTime>, received_at: OffsetDateTime) -> OffsetDateTime;
  pub fn build_row(agent_id: &str, agent_name: &str, location: &str, text: &str, received_at: OffsetDateTime,
                   event: &Event, client: Option<ClientIp>, geo: &Geo) -> Vec<u8>;       // satu baris JSON, tanpa newline
  ```
  CLI `serve`: `--victoria-logs-url` (`http://127.0.0.1:9428`), `--trusted-proxies <cidr,...>`, `--decoder-map <pola=decoder>` (boleh berulang), `--geoip-city-file`, `--geoip-asn-file`; semuanya juga lewat env `GOSENTRA_*`.
  HTTP: `/healthz`, `/metrics`, `/spike/agents`, `/spike/ar`. `/spike/events` dihapus; log dicari di VictoriaLogs.

Isi satu baris: `_time` (RFC 3339, milidetik, UTC), `_msg`, `agent_id`, `agent_name`, `source`, `type`, `location`, `src_ip`, `method`, `url`, `status_code`, `bytes`, `referer`, `user_agent`, `host`, `user`, `program`, `level`, `geo.country`, `geo.city`, `geo.asn`, `geo.as_org`, `geo.lat`, `geo.lon`. Field kosong tidak ditulis. `peer_ip` hanya bila berbeda dari `src_ip`; `received_at` hanya bila selisihnya dengan `_time` lebih dari 60 detik; `truncated` hanya bila dipotong.

- [ ] **Step 1: Tulis test yang gagal.**
  - `event_time_uses_plausible_log_time`: 6 hari lalu dan 4 menit ke depan → waktu log; 8 hari lalu, 6 menit ke depan, dan `None` → `received_at`.
  - `late_line_keeps_both_times`; `row_has_expected_fields` (baris combined dari Task 7, dibandingkan utuh dengan JSON yang diharapkan).
  - `row_never_exceeds_the_line_limit`: pesan 65.408 byte `\0`, URL dan user agent 60 KB → hasil < 262.144 byte, `truncated` = true, JSON valid.
  - `non_utf8_message_is_kept_lossy`; `empty_message_is_not_stored`.
  - `pipeline_stores_logs_and_ignores_other_queues`: `mq` `1` tersimpan; `8`, `p`, `9`, `d` hanya menaikkan `gosentra_events_ignored_total{mq}`; `mq` tak dikenal berlabel `other`.
  - `src_ip_from_proxy_is_counted`: `gosentra_src_ip_is_proxy_total{agent,source}` naik dan peringatan dibatasi lajunya.
  - `queue_room_is_held_until_stored`: VictoriaLogs tiruan membalas 503 → `gosentra_queue_bytes` tidak turun.
  - Store: `status_follows_live_sessions` (`never_connected` → `active` → `disconnected` dengan `disconnected_at`), `restart_marks_agents_disconnected`.
  - `metrics_include_memory`: `process_resident_memory_bytes` > 0; `gosentra_cgroup_memory_peak_bytes` ada bila file cgroup-nya ada.
- [ ] **Step 2: Jalankan** test. Expected: gagal.
- [ ] **Step 3: Implementasi `row.rs`.** `_msg` dipotong di 32 KiB dan field lain di 4 KiB, di batas karakter. Bila hasil serialisasi masih > 250.000 byte (banjir karakter kontrol), potong ulang ke 4 KiB dan 512 byte.
- [ ] **Step 4: Implementasi `pipeline.rs`** (satu task: decode → enrich → `Row` dengan `QueueRoom` sebagai guard → batcher) dan `status.rs` (tiap 10 detik `record_status` dari `sessions()`, `save_counters`, dan `reload_if_changed` GeoIP). Baris yang gagal dipecah tetap disimpan dan menaikkan `gosentra_decode_failures_total{decoder}`.
- [ ] **Step 5: Implementasi `metrics.rs`** di atas `PrometheusBuilder::install_recorder`; tambahkan `gosentra_queue_bytes`, `gosentra_agents{status}`, `gosentra_events_received_total{mq}`.
- [ ] **Step 6: Urutan berhenti di `serve.rs`:** hentikan listener dan kuras sesi → channel tertutup → pipeline dan batcher habis → simpan status dan counter → tutup database. Baris yang belum terkirim saat batas 8 detik habis dihitung `dropped{reason="shutdown"}` dan dicatat jumlahnya sebagai error.
- [ ] **Step 7: Sesuaikan** `gosentra.service` (`EnvironmentFile=-/etc/gosentra/gosentra.env` untuk opsi `GOSENTRA_*`), compose e2e (service `victoria-logs`, `mem_limit: 512m`), file log uji (menjadi `/var/log/test/nginx-access.log` supaya cocok dengan pemetaan bawaan), dan cek 2 di `run.sh` supaya mencari barisnya di VictoriaLogs. Jalankan `check.sh` dan `.\scripts\e2e.ps1`. Expected: exit 0.
- [ ] **Step 8: Commit** `feat(server): decode, enrich and store agent logs, track agent status`.

---

### Task 12: Skenario e2e dengan agent asli

**Files:**
- Modify: `scripts/e2e.ps1`, `tests/e2e/compose.yml`, `tests/e2e/agent/entrypoint.sh`, `docs/protocol/wazuh-4.14.md`
- Create: `tests/e2e/runner/lib.sh`, `tests/e2e/runner/{base,outage,freeze,offline}.sh` (menggantikan `run.sh`)

`e2e.ps1 [-Scenario base,outage,freeze,offline]` menjalankan tiap skenario sebagai project compose sendiri (`gosentra-e2e-<skenario>`), semuanya bersamaan, dan keluar 0 hanya bila semua lulus. Keluaran per skenario di `tests/e2e/.out/<skenario>/`.

| Skenario | Yang dilakukan | Lulus bila |
|---|---|---|
| base | enroll dengan token; tulis baris ke `/var/log/test/nginx-access.log` dan satu error Laravel multi-baris ke `/var/log/test/laravel.log` (`multi-line-regex`); probe `no_data`; active response | di VictoriaLogs baris nginx punya `source=nginx`, `src_ip`, `url`, `status_code=404`; Laravel satu event, `level=error`, `_msg` memuat stack trace; 3 baris FIM; `iptables` memuat aturan `DROP`; token kedua kali ditolak |
| outage | `--event-queue-bytes 131072`; VictoriaLogs dihentikan 75 detik sambil 50 baris/detik ditulis | semua baris ada di VictoriaLogs dalam 120 detik sesudah hidup lagi. **Koreksi 30 Desember 2026:** dengan antrean 131072 byte, agent harus menahan lebih dari 1024 baris, yang tidak bisa dilakukannya. `outage` kini memakai ukuran antrean bawaan, tanpa toleransi. Skenario kelima, `backpressure`, memakai 131072 byte dengan 10 baris/detik. Di `freeze` dan `backpressure`, yang boleh hilang hanya baris yang dibuang agent saat memutus koneksi: satu per putus, atau dua bila pesannya terpotong |
| freeze | `docker pause gosentra` 75 detik, 10 baris/detik; lalu `docker compose restart gosentra` sambil menulis | semua baris dari kedua bagian ada (kode fase 0 kehilangan 419 dari 900) |
| offline | `--agent-idle-timeout 30`; `docker pause agent`; lalu agent dihentikan paksa dan `queue/rids` dikembalikan ke salinan lama | status `disconnected` ≤ 60 detik dan `active` lagi sesudah `unpause`; agent dengan counter mundur tersambung sendiri ≤ 120 detik |

- [ ] **Step 1: Tulis `lib.sh`** (`wait_for`, `pass`, `write_lines <prefix> <jumlah> <per detik>`, `vlogs_unique <prefix>`): tiap kegagalan, termasuk `curl` yang gagal, mencetak baris `FAIL`.
- [ ] **Step 2: Tulis empat skenario.** Aksi Docker (`pause`, `stop`, `restart`) dilakukan `e2e.ps1`; runner hanya menulis baris dan memeriksa hasil.
- [ ] **Step 3: Buktikan test-nya bisa gagal.** Matikan sementara pengurasan di Task 5 → `freeze` harus gagal; kembalikan.
- [ ] **Step 4: Jalankan** `.\scripts\e2e.ps1`. Expected: empat skenario lulus, exit 0.
- [ ] **Step 5: Perbarui `docs/protocol/wazuh-4.14.md`** dengan tabel "Fakta baru" di atas, hasil skenario ini, dan catatan `#!-execd` satu baris; rapikan kalimat `begin`/`end`/`id`.
- [ ] **Step 6: Commit** `test(e2e): outage, freeze and offline scenarios with a real agent`.

---

### Task 13: Uji beban dan laporan

**Files:**
- Create: `tests/loadgen/Cargo.toml`, `tests/loadgen/src/main.rs`, `tests/load/compose.yml`, `scripts/load.ps1`, `docs/fase-1-laporan.md`
- Modify: `Cargo.toml` (anggota workspace `tests/loadgen`), `README.md`, `AGENTS.md`, `docs/fase-0-gate.md` (tandai butir yang selesai)

**Interfaces:**
- `loadgen --authd H:1515 --remoted H:1514 --tokens-file F --agents 50 --rate 500 --seconds 600`: mendaftarkan 50 agent dengan token (`gosentra token create` dijalankan 50 kali oleh `load.ps1`), membagi laju rata, mengirim keepalive tiap 20 detik, mencampur 70% nginx, 20% BunkerWeb, 10% Laravel multi-baris, tiap baris bernomor unik. Saat ack tertahan atau socket penuh, ia menunggu seperti agent asli. Baris terakhir keluarannya `sent=<n>`.
- `load.ps1 [-Minutes 10] [-Outage]`: compose dengan `gosentra` (`mem_limit: 256m`) dan `victoria-logs` (512m) berbagi dua CPU (`cpuset: "0,1"`); `-Outage` menghentikan VictoriaLogs 60 detik di tengah jalan.

- [ ] **Step 1: Tulis `loadgen`** memakai `gosentra-proto`, dengan test `mix_is_deterministic` (nomor yang sama → baris yang sama).
- [ ] **Step 2: Tulis `load.ps1`.** Exit 0 hanya bila: jumlah unik di VictoriaLogs = `sent`; jumlah semua `gosentra_events_dropped_total` = 0; container tidak `OOMKilled`; `gosentra_cgroup_memory_peak_bytes` < 268.435.456.
- [ ] **Step 3: Jalankan** `-Minutes 1`, perbaiki sampai lulus, lalu kriteria sebenarnya: `.\scripts\load.ps1 -Minutes 10` dan `.\scripts\load.ps1 -Minutes 3 -Outage`. Expected: exit 0 keduanya.
- [ ] **Step 4: Tulis `docs/fase-1-laporan.md`:** hasil tiap kriteria fase 1 dengan keluaran perintahnya, tabel memori dan CPU, hasil empat skenario, yang belum terverifikasi, dan sisa pekerjaan per fase.
- [ ] **Step 5: Perbarui** `README.md` (status fase, cara mencari log), `AGENTS.md` (perintah e2e dan uji beban; hapus aturan yang sudah tidak berlaku).
- [ ] **Step 6: Jalankan** `check.sh`, lalu **commit** `test: load test with 50 simulated agents, phase 1 report`.

---

## Kriteria selesai fase 1

| Kriteria di spec | Bukti |
|---|---|
| Log nginx/Laravel dari agent bisa dicari di VictoriaLogs dengan field terparse | e2e `base` |
| Agent mati terdeteksi `disconnected` | e2e `offline` |
| 500 event/detik selama 10 menit dalam 256 MB tanpa event terbuang | `load.ps1 -Minutes 10` |

## Cakupan daftar laporan gerbang

| Butir "Hal yang harus ditangani" | Task |
|---|---|
| 1, 10 counter keluar dan masuk | 3, 4 |
| 2, 4 antrean berbatas byte, jatah per agent | 5 |
| 3 batas waktu diam | 5 |
| 5, 7 enrollment terbuka, pengambilalihan nama | 1, 2 |
| 6 batas komponen inventory | tetap dibatasi di `spike.rs`; penyimpanannya fase 6 |
| 8 perilaku agent untuk FIM | fase 6 |
| 9 belum diuji ke agent asli | counter dari server: terjawab (tidak diperiksa); TLS 1.2: test di Task 2 dengan client uji; `ar.conf`, `merged.mg`, `checksum_fail`: fase 6; `#ping`: agent tidak terlihat mengirimnya |
| 11 penulisan gagal menghentikan pembacaan | 5 |
| 12 slot koneksi, banjir peringatan | 6 |
| 13 enkripsi key | 1 |

Dari "Pekerjaan kecil yang ditunda / Fase 1", yang **sengaja tidak dikerjakan** di fase 1:

- `IngestEvent::RsyncState` membawa isi pesan → fase 6, karena pemakainya baru ada di sana.
- Validasi `ip`, `groups`, `version`, `key_hash` saat enrollment → saat field itu mulai dipakai (`groups` di fase 6). Fase 1 tidak memakai satu pun.
- Riwayat event di API spike → hilang bersama `/spike/events` (Task 11).

Sisanya ada di Task 2 (cache key di memori, sertifikat setengah, fsync direktori, test authd, `create_private_dir`, `sed`), Task 3 (`CryptoRng`, `encode`, `write_frame`, test `secure` dan `control`), Task 5 (key per sesi, waktu terima, antrean keluar, panic, `tracing` di bawah kunci, sesi terbaru, urutan event, test tingkat koneksi), Task 6 (laju peringatan, batas waktu dan jumlah koneksi authd), dan Task 12 (`curl`, kalimat dokumen protokol).

## Di luar fase 1

Dashboard, login, live tail, dan alur "Tambah Agent" (fase 2); rule dan alert (fase 3); CrowdSec dan `install.sh` (fase 4); blokir (fase 5); FIM, inventory, dan push konfigurasi agent (fase 6); TLS untuk UI, backup, dan uji di CT Proxmox sungguhan (fase 7). Sampai fase 6, `localfile` di server ber-agent diatur langsung di `ossec.conf` masing-masing.
