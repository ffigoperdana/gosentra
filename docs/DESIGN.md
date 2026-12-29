# GoSentra — plan SIEM ringan berbasis Rust (kompatibel Wazuh agent 4.14 + CrowdSec)

## 1. Context

Alur keamanan sekarang: Cloudflare (DNS, sebagian proxied) → FortiGate (NGFW) → BunkerWeb / SafeLine (WAF) → aplikasi (nginx, Laravel, dll). SafeLine cukup aman, tapi aplikasi di belakang BunkerWeb masih sering ditembus bot scan, dan tidak ada tempat untuk melihat apa yang dilakukan traffic yang sudah lolos WAF, apalagi memblokirnya.

GoSentra mengisi celah itu di sisi aplikasi:

1. Mengumpulkan log dari tiap server lewat **Wazuh agent 4.14** (stock, tidak dimodifikasi) dan **CrowdSec** yang dipasang di server.
2. Mendeteksi aktivitas berbahaya lewat rule sendiri (model seperti screenshot "Alert Rules") dan scenario CrowdSec.
3. Menampilkan semuanya di dashboard seperti screenshot "Log Monitor" (Dashboard, Servers, NGINX Logs, Laravel Logs, Rules).
4. Memberi tombol **blokir manual** yang dieksekusi di Cloudflare (untuk domain proxied, yaitu hampir semua aplikasi publik dan yang paling sering kena scan) dan di FortiGate (untuk domain DNS only).

GoSentra **bukan** port penuh Wazuh. Yang ditulis ulang di Rust hanya sisi manager dari protokol agent 4.14 (pengganti `wazuh-authd` + `wazuh-remoted` + bagian kecil `analysisd`/`wazuh-db`), ditulis dari fakta protokol, bukan terjemahan kode C-nya (Wazuh berlisensi GPLv2).

**GoSentra sendiri 100% Rust.** Di server GoSentra tidak ada PHP, Node, atau JVM yang berjalan. UI-nya React yang di-build menjadi file statis lalu di-embed ke binary Rust; Node hanya dipakai saat build di mesin dev/CI. Kata "Laravel" dan "nginx" di plan ini selalu berarti **log aplikasi milikmu yang dipantau** (decoder log), bukan bagian dari GoSentra.

**Batas keras: seluruh sisi pusat harus jalan di satu CT Proxmox (LXC) 2 vCPU / 2 GB RAM.** Ini alasan utama memilih Rust dan tidak memakai stack Wazuh asli (manager + indexer + dashboard). Konsekuensinya: sesedikit mungkin proses, tidak ada JVM/Node di server, setiap komponen punya batas memori, dan "muat di 2 GB" diukur sebagai syarat lulus, bukan asumsi. Desain yang butuh lebih dari itu dianggap gagal walau fiturnya jalan.

## 2. Keputusan

**Pilihanmu**

| Topik | Keputusan |
|---|---|
| Nama | GoSentra — folder `C:\Github\gosentra`, binary `gosentra`, crate `gosentra-*` |
| Skala | Di bawah 50 server/aplikasi, bisa bertambah |
| Bahasa | Rust untuk seluruh GoSentra (tanpa PHP) |
| Penyimpanan log | VictoriaLogs, di CT yang sama dengan GoSentra |
| Agent Wazuh | 4.14, lengkap dengan FIM + inventory di rilis awal |
| CrowdSec | Dipasang di tiap server, lapor ke satu LAPI pusat |
| Mode blokir | Manual dulu (rule hanya menghasilkan alert) |
| Cloudflare | Hampir semua domain proxied (oranye), termasuk yang sering kena bot scan; DNS only kurang dari 10 record (aplikasi internal, VPN) |
| Titik blokir v1 | Cloudflare sebagai yang utama (akibat baris di atas) + FortiGate untuk domain DNS only |
| FortiOS | 7.4 / 7.6 |
| OS server ber-agent | Linux modern saja |
| BunkerWeb | Docker atau paket Linux belum pasti; dua cara pengambilan log disiapkan |
| Server pusat | CT Proxmox (LXC), 2 vCPU / 2 GB RAM |

**Keputusanku (koreksi kalau tidak cocok)**

- **Alamat VictoriaLogs hanya konfigurasi**, jadi kalau nanti perlu dipindah ke CT sendiri, tidak ada kode yang berubah.
- **Tanpa Docker di CT.** Di produksi ketiga proses jalan sebagai binary native + unit systemd. Docker di dalam LXC butuh nesting dan menambah beban memori; Docker hanya dipakai untuk dev dan test di mesin kerja.
- **SQLite ter-embed, bukan PostgreSQL**, untuk state (agent, key, rule, alert, blokir, user, audit). Tidak ada proses database terpisah, sehingga hemat ratusan MB dan satu hal lebih sedikit untuk dirawat. FIM + inventory disimpan di **satu file SQLite per agent** (pola yang sama dengan `wazuh-db`), supaya sinkronisasi satu agent tidak mengunci agent lain. VictoriaLogs hanya untuk log/event.
- **CrowdSec di tiap server** (pilihanmu) ternyata cocok dengan batas 2 GB: parsing log terjadi di CPU masing-masing server, dan LAPI pusat hanya menyimpan alert.
- **Frontend React + Vite + TypeScript + Tailwind + shadcn/ui + TanStack Query**, di-build statis dan di-embed ke binary Rust. Screenshot-mu jelas gaya shadcn, dan stack-nya dekat dengan frontend `pluton`.
- **Rule dievaluasi streaming di dalam proses** (bukan query terjadwal ke VictoriaLogs), supaya alert muncul dalam hitungan detik.
- **Cloudflare diblokir lewat IP Access Rules tingkat akun**: satu panggilan API berlaku untuk semua zone, tersedia di paket gratis, dan tiap blokir punya ID sendiri sehingga mudah dicabut.
- **FortiGate menarik daftar IP dari GoSentra (pull feed)**. Dengan pull, GoSentra tidak perlu menyimpan token admin FortiGate, dan jeda 1 menit cukup untuk segelintir domain DNS only. Push instan (tersedia di FortiOS-mu) ditunda ke setelah v1.
- **CrowdSec diset alert-only** (tidak membuat ban otomatis), supaya "manual dulu" benar-benar berlaku. Decision di LAPI hanya yang disetujui dari dashboard.
- Hanya **TCP + AES**; UDP dan Blowfish (legacy) tidak dibuat.
- Agent **dipin ke 4.14.x** (package di-hold). Agent 5.x memakai protokol HTTPS baru yang tidak kompatibel.

## 3. Arsitektur

```
 Server aplikasi (xN)                          CT GoSentra — 2 vCPU / 2 GB, tiga proses
 ┌──────────────────────────┐                 ┌─────────────────────────────────────────────┐
 │ wazuh-agent 4.14         │─1515 TLS enroll─▶ authd  ┐            [gosentra, satu binary]  │
 │  logcollector, FIM,      │─1514 TCP AES────▶ remoted ┼▶ router ▶ decoder ▶ enrich (geoip) │
 │  syscollector, execd     │◀─ack/config/AR──┘         │      │                             │
 │                          │                           │      ├▶ VictoriaLogs (log/event)   │
 │ crowdsec (log processor) │─8080 alert──▶ CrowdSec    │      ├▶ rule engine ▶ alert ─┐     │
 └──────────────────────────┘              LAPI ─webhook┼──────────────────────────────┤     │
                                             ▲          │      └▶ rsync responder ─┐   │     │
 FortiGate ──tarik feed IP tiap 1 menit──────┼──────────┼─ /feeds/fortigate        ▼   ▼     │
 (External Threat Feed + policy deny)        │          │   REST API + SSE + SPA ◀─ SQLite   │
                                             └─ decision yang disetujui ◀─ tombol Blokir      │
                                                        └─────────────────────────────────────┘
 Cloudflare ◀── API IP Access Rules (blokir untuk domain proxied) ◀── tombol Blokir
```

Alur satu baris log: agent → frame terenkripsi → decode envelope `<mq>:<lokasi>:<pesan>` → decoder sesuai lokasi file → event ternormalisasi → diperkaya (IP asli client, GeoIP) → tiga tujuan sekaligus: VictoriaLogs, rule engine, live tail (SSE).

## 4. Struktur repo (greenfield)

```
gosentra/
  Cargo.toml                 workspace
  crates/
    gosentra-proto/          protokol Wazuh 4.14 murni tanpa I/O: key, codec pesan, framing,
                             control message, envelope event, merged.mg, AR, pesan rsync
    gosentra-ingest/         server authd (1515) + remoted (1514), sesi agent, keepalive,
                             push merged.mg, kirim AR, rsync responder
    gosentra-decode/         decoder nginx access/error, laravel, bunkerweb, auth/sshd, json;
                             pemetaan lokasi file → decoder; resolusi IP asli; GeoIP
    gosentra-rules/          model rule (kondisi AND/OR, threshold, window), matcher streaming,
                             sliding window, pembuatan alert
    gosentra-store/          migrasi + repository SQLite (sqlx, libsqlite3 ter-bundle): satu
                             gosentra.db + satu file per agent untuk FIM/inventory;
                             client VictoriaLogs (batch insert, query dashboard)
    gosentra-integrations/   client CrowdSec LAPI; trait Enforcer + Cloudflare (IP Access
                             Rules) + FortiGate (feed)
    gosentra-api/            axum: REST, SSE, auth/session, RBAC, audit, SPA ter-embed
    gosentra-server/         binary + CLI (serve, migrate, user add, agent list)
  web/                       React + Vite + shadcn/ui
  deploy/
    systemd/                 produksi di CT: unit gosentra, victoria-logs, crowdsec
                             (binary native + MemoryMax)
    proxmox/README.md        setelan CT: unprivileged, 2 core, 2048 MB, swap, mount data
    docker-compose.dev.yml   hanya dev/test: victoria-logs + crowdsec LAPI berbatas memori
    agent/install.sh         pasang wazuh-agent 4.14 (hold) + crowdsec agent-only
    crowdsec/                profiles.yaml (alert-only), notifications/http.yaml
    cloudflare/README.md     pembuatan token API + izin yang dibutuhkan
    fortigate/README.md      langkah External Threat Feed + policy deny
  docs/
    DESIGN.md                isi plan ini
    protocol/wazuh-4.14.md   spesifikasi protokol hasil riset (lampiran A, diperluas)
  tests/e2e/                 compose dengan wazuh-agent asli + crowdsec + mock FortiGate
```

Konvensi yang dibawa dari `pluton/AGENTS.md`: tidak ada secret di repo, fixture selalu sintetis (`192.0.2.0/24`, `203.0.113.0/24`, `example.internal`), kerja di feature branch.

## 5. Desain per bagian

### 5.1 Kompatibilitas Wazuh agent 4.14 (`gosentra-proto`, `gosentra-ingest`)

- **Enrollment (1515/TLS)**: terima `OSSEC A:'<nama>' ...`, balas `OSSEC K:'<id> <nama> any <key>'`. Password enrollment dipakai sebagai **token sekali pakai** yang dibuat dari tombol "Tambah Agent" (kedaluwarsa 1 jam). IP selalu `any` supaya agent mengirim prefix `!<id>!` dan tetap dikenali di belakang NAT.
- **Kanal aman (1514/TCP)**: frame `u32 LE + pesan`, AES-256-CBC + zlib + MD5 sesuai lampiran A. Satu sesi per agent id; koneksi baru menggantikan yang lama.
- **Status agent**: `#!-agent startup` → balas `#!-agent ack `; setiap keepalive dibalas ack dan diparse (OS, versi, checksum `merged.mg`, IP). Status: `active`, `disconnected`, `never_connected`.
- **Config terpusat**: grup agent → bundle `merged.mg` (`ar.conf` + `agent.conf`) dikirim lewat `#!-up file` / `#!-close file`. Bundle harus deterministik karena setiap perubahan me-restart agent.
- **FIM + inventory (rsync responder)**: baseline FIM dan inventory pertama hanya datang lewat protokol sinkronisasi (`5:` + balasan `#!-<component> dbsync checksum_fail|no_data`). State disimpan di file SQLite milik agent itu. Perubahan FIM (`8:syscheck`) dan delta inventory (`d:syscollector`) juga masuk sebagai event.
- **Cakupan FIM default**: direktori sistem bawaan Wazuh (`/etc`, `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`, `/boot`) plus direktori konfigurasi web server. Web root aplikasi **tidak** dipantau secara default, karena `vendor/`, `node_modules/`, dan folder upload bisa melipatgandakan baseline. Web root bisa diaktifkan per grup dengan daftar pengecualian.
- **Sinkronisasi dibatasi**: paling banyak 2 agent menjalani sinkronisasi baseline bersamaan. Agent lain tidak dibalas pada putaran itu; karena diam berarti "sudah sinkron" bagi agent, ia akan mencoba lagi di interval berikutnya. Ini mencegah 50 agent membanjiri CT 2 GB saat pertama dipasang.
- **Active response**: `#!-execd {json}` dengan nama perintah `firewall-drop<detik>` yang dipetakan lewat `ar.conf`. Dibangun dan diuji, tapi belum jadi titik blokir di v1 (lihat 5.6).
- **SCA + rootcheck**: disimpan sebagai event apa adanya; belum ada halaman khusus.

### 5.2 Pipeline, decoder, enrichment (`gosentra-decode`)

- **Sumber HTTP utama adalah access log di host WAF (BunkerWeb)**, karena di sanalah IP asli client dan domain yang diakses pasti tercatat. Log nginx di server aplikasi adalah sumber kedua: berguna untuk melihat apa yang benar-benar sampai ke aplikasi, tapi dengan format `combined` bawaan ia tidak memuat domain maupun IP asli.
- Mengubah `log_format` nginx di server aplikasi bersifat **opsional**: `install.sh` tidak menyentuh konfigurasi web server. Decoder menerima format `combined` bawaan dan format JSON yang direkomendasikan; field yang tidak ada dibiarkan kosong.
- Pemetaan lokasi → decoder bisa diatur (glob), default: `*nginx*access*` → `nginx/access`, `*nginx*error*` → `nginx/error`, `*laravel*.log` → `laravel`, `/var/log/bunkerweb/*` → `bunkerweb`, `auth.log|secure` → `auth`.
- Log dari stack lain (mis. Odoo) tetap disimpan dan bisa dicari sebagai teks mentah (`source=raw`); decoder khususnya ditambah belakangan tanpa mengubah pipeline.
- Field ternormalisasi, namanya sama dengan yang dipakai di form rule: `source`, `type`, `agent_name`, `src_ip`, `method`, `url`, `status_code`, `bytes`, `referer`, `user_agent`, `host`, `level`, `message`, `geo.country`, `geo.city`, `geo.asn`, `geo.as_org`, `geo.lat`, `geo.lon`. Baris mentah disimpan di `_msg`.
- **Cara mengambil log BunkerWeb** ditentukan saat pemasangan pertama: kalau paket Linux, agent dan CrowdSec membaca `/var/log/bunkerweb/`; kalau Docker, BunkerWeb diatur menulis access log ke file/syslog di host, atau log container dibaca langsung (CrowdSec punya sumber data Docker). Decoder-nya sama untuk kedua cara.
- **IP asli client**: daftar proxy tepercaya (IP BunkerWeb/SafeLine, range Cloudflare) di Settings. Kalau peer di log adalah proxy tepercaya, IP diambil dari `X-Forwarded-For` / `CF-Connecting-IP` bila ada di format log. `deploy/` menyertakan contoh `log_format` nginx JSON yang direkomendasikan.
- **Prasyarat paling penting**: karena hampir semua domain proxied, BunkerWeb harus sudah mencatat IP asli client dari header Cloudflare (`CF-Connecting-IP`). Kalau belum, semua request tampak datang dari IP Cloudflare dan deteksi maupun blokir jadi tidak berguna. Ini dicek di server pertama sebelum agent dipasang luas.
- Laravel multi-baris: `agent.conf` memakai `log_format multi-line-regex` supaya stack trace datang sebagai satu event.
- GeoIP: file mmdb lokal (crate `maxminddb`) dibuka dengan mmap, jadi tidak memakan heap; dimuat ulang tanpa restart.
- Backpressure: antrean berbatas; kalau penuh, pembacaan socket ditahan sehingga agent mem-buffer di sisinya. Jumlah event yang terbuang diekspos sebagai metric.

### 5.3 Penyimpanan (`gosentra-store`)

- **VictoriaLogs**: `POST /insert/jsonline` (gzip, batch per 1 detik atau 1.000 baris) dengan `_stream_fields=agent_name,source,type`. `src_ip`, `url`, `status_code` **tidak** boleh jadi stream field (kardinalitas tinggi). VictoriaLogs membalas 200 walau sebagian baris ditolak, jadi validasi dilakukan di sisi GoSentra.
- **Retensi default 30 hari** (bawaan VictoriaLogs hanya 7 hari), ditambah batas pemakaian disk 70% dari mount data; mana yang tercapai lebih dulu. Keduanya bisa diubah di konfigurasi. Volume log sebenarnya diukur saat pilot, lalu retensi disesuaikan dengan ukuran disk CT.
- **SQLite utama `gosentra.db`** (mode WAL): `agents`, `agent_groups`, `enrollment_tokens`, `rules`, `alerts`, `blocks`, `block_enforcements`, `allowlist`, `crowdsec_alerts`, `sites` (domain + mode Cloudflare), `users`, `sessions`, `audit_log`, `settings`. Semua penulisan lewat satu task penulis dengan transaksi ter-batch, karena SQLite hanya punya satu penulis.
- **SQLite per agent `agents/<id>.db`**: `fim_entries`, `inventory_items`, `sync_state`. Koneksi dibuka saat dibutuhkan dan dibatasi jumlahnya (LRU). Urutan primary key memakai collation bawaan SQLite (`BINARY`), sama dengan database di sisi agent, yang jadi syarat checksum rsync cocok.
- Riwayat alert dan audit dipangkas berkala (default 90 hari) supaya file tidak tumbuh tanpa batas.
- Backup: salinan konsisten lewat `VACUUM INTO` terjadwal.

### 5.4 Rule dan alert (`gosentra-rules`)

- Model rule persis form di screenshot: nama, source, severity, logika AND/OR, daftar kondisi (`field`, operator, nilai), threshold (jumlah event), window (detik), aktif/nonaktif. Tambahan: `group_by` (default `src_ip` untuk nginx, `agent_name` untuk laravel).
- Operator: `=`, `!=`, `LIKE`, `NOT LIKE` (pola `%...%`, tidak peka huruf besar/kecil), `REGEX`, `>`, `>=`, `<`, `<=`, `IN`.
- Sliding window per (rule, nilai group_by). Satu alert aktif per kombinasi itu; event berikutnya menaikkan hitungannya ("3 events detected").
- Paket rule bawaan mengikuti daftar di screenshot (Database Error Leak, Laravel Authentication Failure, Laravel Error Burst, 404 Scan Detected, Sensitive File Access, Directory Traversal, Command Injection, SQL Injection, WordPress Login Bruteforce, Login Bruteforce, High 403/404, Brute Force 401), ditambah rule FIM.
- Tombol "Uji rule": menjalankan kondisi terhadap log N menit terakhir lewat LogsQL sebelum rule diaktifkan.
- Status alert: `active`, `acknowledged`, `resolved`.

### 5.5 CrowdSec (`gosentra-integrations`)

- **LAPI pusat** di compose (`DISABLE_AGENT=true`). Tiap server menjalankan CrowdSec agent-only dan mendaftar dengan token auto-registration yang dibatasi `allowed_ranges`.
- Koleksi per server: `crowdsecurity/nginx` + `base-http-scenarios`, `crowdsecurity/linux`; host BunkerWeb memakai `bunkerity/bunkerweb`. Untuk Laravel belum ada koleksi resmi, jadi deteksi Laravel ditangani rule GoSentra.
- **Alert masuk ke GoSentra** lewat webhook (plugin notifikasi HTTP → `POST /api/ingest/crowdsec`) ditambah polling rekonsiliasi `GET /v1/alerts?since=5m`; duplikat dibuang berdasarkan `uuid`.
- **Alert-only**: `profiles.yaml` hanya memicu notifikasi, tanpa `decisions`. Alert CrowdSec tampil di dashboard sebagai saran blokir.
- GoSentra login sebagai *machine* (JWT berlaku 1 jam, login ulang saat 401). Saat operator memblokir, GoSentra juga menulis decision ke LAPI (`POST /v1/alerts` berisi `decisions`), supaya nanti BunkerWeb cukup diarahkan ke LAPI tanpa kode baru.
- Pengaman: client menolak `DELETE /v1/decisions` tanpa filter, karena di LAPI itu menghapus semua decision.

### 5.6 Blokir manual: Cloudflare + FortiGate

- Alur: tombol **Blokir** di alert / halaman IP → dialog (durasi, alasan) → cek allowlist → tabel `blocks` → enforcer.
- **Allowlist tidak bisa dilewati**: RFC1918, proxy tepercaya, range Cloudflare, IP admin. Mencegah memblokir WAF sendiri.
- **Cloudflare (utama)**: tiap blokir menjadi satu IP Access Rule mode `block` di tingkat akun, dengan catatan berisi ID blokir GoSentra; ID rule Cloudflare disimpan supaya bisa dicabut tepat sasaran. Berlaku untuk semua domain proxied di akun itu, dalam hitungan detik. Token API Cloudflare kamu masukkan sendiri di Settings dan disimpan terenkripsi; izinnya dibatasi hanya untuk mengelola IP Access Rules.
- **FortiGate (untuk domain DNS only)**: GoSentra menyajikan `GET /feeds/fortigate/<token>` (teks polos, satu IP/CIDR per baris). FortiGate membacanya sebagai External Threat Feed tipe IP Address dengan refresh 1 menit, dipakai di policy deny. Jeda blokir paling lama sekitar 1 menit.
- Satu klik Blokir menjalankan **kedua** enforcer; status tiap enforcer (`applied`, `failed`, `removed`) terlihat di halaman Blocklist, dan yang gagal dicoba ulang.
- Durasi habis → blokir dicabut otomatis. Rekonsiliasi berkala memastikan daftar di enforcer sama dengan tabel `blocks`. Semua aksi tercatat di `audit_log`.
- **Yang ditampilkan di dialog blokir**: domain mana saja yang diakses IP itu dan enforcer mana yang akan mengenainya (domain proxied → Cloudflare; domain DNS only → FortiGate). Tabel `sites` di Settings mencatat mode tiap domain.

### 5.7 Dashboard dan API (`gosentra-api`, `web/`)

Halaman, mengikuti screenshot lalu ditambah yang diperlukan:

| Halaman | Isi |
|---|---|
| Dashboard | Kartu Total Logs Today, Active Alerts, Error Rate, Top IP; grafik Log Activity per source; donut Top Endpoints; Recent Logs (live); Active Alerts; Top IPs + lokasi; peta Geo Location; tombol mode gelap, lonceng notifikasi, Ekspor Laporan (CSV), Tambah Agent |
| Servers | Daftar agent dengan titik status; detail per server: info OS, keepalive terakhir, log, alert, FIM, inventory |
| NGINX Logs / Laravel Logs | Penjelajah log dengan filter waktu, server, status, teks |
| Rules | Tabel + modal Add/Edit seperti screenshot, toggle Enabled, Uji rule |
| Alerts (baru) | Gabungan alert rule GoSentra, CrowdSec, dan FIM; acknowledge/resolve; tombol Blokir |
| Investigasi IP (baru) | Semua request satu IP lintas server berurutan waktu, ringkasan (pertama/terakhir terlihat, status, path, user agent, domain, geo/ASN), alert terkait, status blokir |
| Blocklist (baru) | Blokir aktif, sisa durasi, status per enforcer, Unblock, riwayat |
| FIM / Inventory (baru) | Perubahan file; paket, port, proses per server |
| Settings | Token + akun Cloudflare, FortiGate feed, koneksi CrowdSec, proxy tepercaya, domain + mode Cloudflare, allowlist, GeoIP, user |

- Teks UI berbahasa Indonesia seperti di screenshot.
- Query dashboard memakai `/select/logsql/hits` (grafik per jam per `source`), pipe `top` (Top IP, Top Endpoints), `stats ... count() if (status_code:>=500)` (Error Rate).
- Live tail lewat SSE dari broadcast internal, bukan `/select/logsql/tail`.
- Auth: user lokal (argon2id), cookie session `HttpOnly` + `Secure`, peran `admin` / `analyst` / `viewer`, pembatasan percobaan login.

### 5.8 Keamanan GoSentra sendiri

- Port 1514/1515 dan LAPI 8080 hanya dibuka untuk jaringan server; UI/API hanya dari LAN/VPN, di belakang TLS.
- **Asumsi jaringan v1**: semua server ber-agent bisa menjangkau CT GoSentra lewat jaringan privat, dan FortiGate bisa menjangkau URL feed. Server di luar jaringan (butuh tunnel) di luar cakupan v1.
- Key agent dienkripsi saat disimpan dengan master key dari environment.
- Protokol lama Wazuh memakai IV statis dan MD5, jadi kanal ini tidak boleh lewat internet publik.

### 5.9 Anggaran sumber daya (2 vCPU / 2 GB RAM)

Angka di bawah adalah **target desain yang kutetapkan, belum hasil ukur**. Fase 0 mengukurnya dan fase 7 mengujinya di bawah beban.

| Komponen | Batas memori | Catatan |
|---|---|---|
| OS di dalam CT (systemd, sshd) | ±150 MB | Tanpa Docker; CT tidak menjalankan kernel sendiri |
| `gosentra` | 256 MB (target pakai < 150 MB) | Satu binary: ingest, rule, API, UI statis |
| VictoriaLogs | 512 MB | Cache dibatasi lewat flag memori (`-memory.allowedBytes`) |
| CrowdSec LAPI | 256 MB | LAPI saja, SQLite, tanpa parsing log |
| Cadangan (page cache, lonjakan) | ±850 MB | Di LXC, page cache ikut dihitung ke batas memori CT; swap diatur dari setelan CT |

Pengaman di dalam `gosentra` supaya memori tidak bisa tumbuh tanpa batas:

- Semua antrean berbatas (default 20.000 event); kalau penuh, pembacaan socket ditahan.
- Jendela rule dibatasi jumlah kuncinya (LRU), sehingga banjir IP unik saat scan tidak menghabiskan memori.
- Hasil agregat dashboard di-cache 15 detik; setiap query ke VictoriaLogs punya batas baris dan timeout.
- Jumlah koneksi SSE dan jumlah file SQLite agent yang terbuka dibatasi.
- Runtime tokio 2 worker; kompresi dan query berat tidak boleh memblokir jalur ingest.
- Retensi VictoriaLogs dibatasi waktu **dan** ukuran disk.

Target kapasitas: 50 agent dengan ≥ 500 event/detik berkelanjutan, total memori terpakai ketiga proses < 1,2 GB. Angka 500 event/detik adalah target desainku (setara ±43 juta baris per hari, jauh di atas perkiraan kebutuhan), bukan hasil ukur beban nyata; beban nyata diukur saat pilot dan target dikoreksi bila perlu.

Kalau hasil ukur CrowdSec LAPI melebihi anggaran, cadangannya adalah menulis subset LAPI yang dibutuhkan (login machine, terima alert, stream decision) langsung di `gosentra`. Itu di luar v1 kecuali terpaksa.

Khusus CT Proxmox:

- CT **unprivileged**, template Debian stabil, 2 core, 2048 MB, swap diisi dari setelan CT (bukan dari dalam CT).
- `gosentra` di-build statis (`x86_64-unknown-linux-musl`, SQLite ter-bundle, TLS pakai rustls), jadi tidak bergantung pada library di template. VictoriaLogs memakai binary resminya, CrowdSec dari paket resminya.
- Data VictoriaLogs dan SQLite ditaruh di mount point tersendiri, supaya pertumbuhan log tidak memenuhi rootfs CT.
- Batas memori per proses lewat `MemoryMax` di unit systemd. Ini butuh delegasi cgroup v2 ke CT; dicek di CT uji sebelum diandalkan. Batas memori CT sendiri tetap jadi pagar terakhir.
- Jumlah worker tokio diset eksplisit ke 2, tidak mengandalkan deteksi jumlah CPU di dalam CT.
- Port 1514/1515/8080 dibuka hanya ke jaringan server lewat firewall Proxmox; UI di 8443.

## 6. Fase kerja (v1 = fase 0–7)

Tiap fase ditutup dengan bukti yang bisa dijalankan. Saat sebuah fase dimulai, rincian tugasnya ditulis dulu sebagai plan implementasi tersendiri.

| Fase | Isi | Selesai kalau | Ukuran |
|---|---|---|---|
| **0. Fondasi + spike protokol** | `git init`, workspace, CI (fmt, clippy, test), compose dev (victoria-logs + crowdsec LAPI, dengan batas memori 5.9), `gosentra-proto` (key, codec, framing) dengan unit test + property test; authd + remoted minimal; build binary statis musl + unit systemd; `docs/` | Wazuh agent 4.14 asli di Docker berhasil enroll, tampil terhubung, baris log-nya ter-decode; probe `no_data` membuat agent mengirim semua baris FIM; satu AR `firewall-drop` tereksekusi di container; memori VictoriaLogs dan CrowdSec LAPI saat idle terukur dan masuk anggaran. **Ini gerbang lanjut/tidak.** | M |
| **1. Ingest + penyimpanan** | Sesi agent, status, token enrollment, counter persisten, semua decoder, IP asli + GeoIP, batcher VictoriaLogs, migrasi SQLite, metric (termasuk memori dan event terbuang) | Log nginx/Laravel dari agent bisa dicari di VictoriaLogs dengan field terparse; agent mati terdeteksi `disconnected`; replay 500 event/detik selama 10 menit dalam container berbatas 256 MB tanpa event terbuang | L |
| **2. API + dashboard** | Auth, semua widget Dashboard, Servers, NGINX Logs, Laravel Logs, live tail, alur Tambah Agent, ekspor CSV | Tiga layar di screenshot tampil dengan data nyata | L |
| **3. Rule + alert** | CRUD rule + modal, engine streaming, paket rule bawaan, halaman Alerts, lonceng notifikasi, Uji rule | Replay log scan memunculkan alert "404 Scan Detected" dalam beberapa detik | M |
| **4. CrowdSec** | LAPI pusat, `install.sh` bagian CrowdSec, webhook + polling, alert gabungan, halaman Investigasi IP | Scenario `http-probing` dari server uji muncul sebagai alert di GoSentra | M |
| **5. Blokir manual: Cloudflare + FortiGate** | `blocks`, allowlist, dialog Blokir/Unblock, durasi, enforcer Cloudflare (IP Access Rules), feed FortiGate, tulis decision ke LAPI, audit, rekonsiliasi, halaman Blocklist | Klik Blokir → rule muncul di Cloudflare, IP ada di feed FortiGate dan di `cscli decisions list`; Unblock dan habis durasi mencabut ketiganya; di pilot, IP uji ditolak Cloudflare di domain proxied dan di-drop FortiGate di domain DNS only | L |
| **6. FIM + inventory** | Push `merged.mg` per grup, rsync responder lengkap (global/left/right/state/clear), event FIM → alert, halaman FIM + Inventory, simpan SCA/rootcheck | Baseline FIM di GoSentra sama dengan database agent; ubah/hapus file memunculkan alert; daftar paket dan port terisi | XL |
| **7. Hardening + pilot** | TLS, backup SQLite, retensi, `/metrics`, runbook, uji beban di CT Proxmox 2 vCPU / 2 GB sungguhan (50 agent simulasi + sinkronisasi FIM serentak), pasang di 2–3 server non-kritis lalu bertahap | Uji beban lulus target 5.9 (< 1,2 GB, tanpa OOM, tanpa swap terus-menerus); pilot stabil 1 minggu tanpa agent putus-sambung dan tanpa event terbuang | M |

Urutannya mendahulukan masalah bot scan (log → alert → blokir). FIM tetap bagian v1; risikonya sudah diuji di fase 0 lewat probe rsync, sehingga kalau ada kejutan ketahuan sejak awal.

**Yang dikerjakan di sisi infrastrukturmu** (aku siapkan runbook-nya, eksekusinya di tanganmu karena menyangkut akses yang tidak kupegang):

- Membuat CT Proxmox (unprivileged, 2 core, 2048 MB, mount data) dan membuka port 1514/1515/8080 dari jaringan server ke CT.
- Memastikan BunkerWeb mencatat IP asli client untuk domain proxied.
- Membuat token API Cloudflare dan memasukkannya di Settings.
- Menambahkan External Threat Feed + policy deny di FortiGate.
- Menjalankan `install.sh` di server (dimulai dari host BunkerWeb dan 1–2 server aplikasi).

## 7. Setelah v1 (urut prioritas)

1. **Deteksi bypass Cloudflare**: request ke domain proxied yang tidak datang dari range Cloudflare (bot yang menembak IP origin langsung), plus push instan ke FortiGate.
2. **BunkerWeb** diarahkan ke LAPI (`USE_CROWDSEC`, `CROWDSEC_API`, `CROWDSEC_API_KEY`): hanya konfigurasi, karena decision sudah ada di LAPI.
3. **SafeLine**: tarik event deteksi lewat Open API, sinkron IP group untuk blokir (perlu dipastikan dulu tersedia di edisi gratis).
4. **Mode hybrid**: auto-blokir per rule untuk severity High/Critical.
5. Blokir di host lewat active response Wazuh (berguna untuk traffic langsung seperti SSH).
6. Halaman SCA, laporan PDF, notifikasi Telegram/email.
7. Listener untuk agent Wazuh 5.x (HTTPS 1517).

## 8. Verifikasi

- **Unit**: vektor emas codec yang diambil dari agent asli (bukan dihitung sendiri), property test round-trip, contoh baris log per decoder, sliding window rule, checksum rsync.
- **Integrasi (`tests/e2e`, Docker)**: image uji berisi `wazuh-agent` 4.14.x dari package resmi. Skenario: enroll → keepalive → status `active` di API; tulis baris ke log yang dipantau → event ada di VictoriaLogs; sinkron FIM → ubah file → alert; kirim AR → cek `active-responses.log`.
- **CrowdSec**: container LAPI + agent membaca log nginx uji; replay baris scan → alert tiba lewat webhook; blokir → mock API Cloudflare menerima pembuatan rule, feed FortiGate memuat IP, decision ada di LAPI; unblock → ketiganya tercabut. Test tidak pernah menyentuh akun Cloudflare atau FortiGate sungguhan.
- **UI**: smoke test Playwright (login, dashboard termuat, buat rule, blokir IP).
- **Sumber daya**: semua uji integrasi dijalankan dengan batas memori 5.9 terpasang (`mem_limit`), sehingga pelanggaran anggaran muncul sebagai kegagalan test (OOM kill), bukan baru ketahuan di produksi. Uji beban memakai simulator agent buatan sendiri di `tests/e2e` yang memakai `gosentra-proto`. Pengukuran final diulang di CT Proxmox sungguhan (fase 7), karena perilaku memori di LXC tidak persis sama dengan Docker.
- **Pilot**: satu server non-kritis + feed FortiGate di policy uji sebelum dipasang luas.
- Perintah per fase: `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, `pnpm --dir web build`, `docker compose -f tests/e2e/compose.yml up --exit-code-from runner`.

## 9. Risiko dan hal yang belum terverifikasi

| Hal | Dampak | Penanganan |
|---|---|---|
| Anggaran 2 GB: memori CrowdSec LAPI belum ada angka resminya; flag batas memori VictoriaLogs belum kuuji | Tidak muat di CT | Diukur di fase 0 sebagai syarat lanjut; cadangan di 5.9; VictoriaLogs bisa dipindah ke CT sendiri lewat konfigurasi |
| `MemoryMax` systemd di CT unprivileged bergantung pada delegasi cgroup v2 | Batas per proses tidak berlaku | Dicek di CT uji; batas memori CT tetap berlaku |
| Server aplikasi yang juga berupa CT | Active response firewall dan FIM mode whodata terbatas di CT unprivileged | Tidak menghalangi v1 (blokir lewat FortiGate, FIM mode terjadwal/realtime); dicatat per server saat pemasangan |
| SQLite hanya satu penulis | Antre tulis saat banyak agent sinkron | Satu task penulis ter-batch, file terpisah per agent, sinkronisasi dibatasi 2 agent |
| Rsync FIM/inventory (urutan key, semantik hapus, echo `id`) | Baseline tidak pernah sinkron | Probe di fase 0; collation `BINARY` yang sama dengan agent; uji banding dengan database agent |
| Contoh codec hasil riset belum diuji ke agent asli | Agent menolak pesan | Vektor emas dari tangkapan agent asli di fase 0 |
| Apakah agent memeriksa counter pesan dari manager | Agent mengabaikan balasan setelah restart | Counter persisten dan selalu naik |
| Masa depan agent 4.14 (belum ada tanggal EOL; 5.x tidak kompatibel) | Suatu saat perlu listener 5.x | Pipeline dipisah dari transport; agent di-hold di 4.14 |
| Profile CrowdSec tanpa `decisions` tetap memicu notifikasi; origin decision kustom | Alert tidak sampai / decision ditolak | Diuji di fase 4; cadangan: mode simulasi, origin `cscli` |
| Log BunkerWeb/aplikasi belum membawa IP asli client | Rule dan blokir salah sasaran (IP Cloudflare atau IP WAF) | Prasyarat di 5.2, dicek di server pertama; allowlist mencegah proxy sendiri terblokir |
| Detail API Cloudflare (nama izin token, batas jumlah rule di paketmu) belum kuuji di sesi ini | Enforcer utama tertunda | Dicek ke dokumentasi Cloudflare di awal fase 5; cadangan: custom list + satu WAF rule |
| Mode VDOM FortiGate belum diketahui | Nama feed harus berawalan `g-` bila multi-VDOM | Ditulis di runbook FortiGate |
| Open API SafeLine di edisi gratis | Integrasi SafeLine tertunda | Sudah di luar v1; dicek sebelum dikerjakan |
| VictoriaLogs mati atau lambat | Event hilang | Backpressure ke agent + metric; spool disk bila terbukti perlu |

## Lampiran A — fakta protokol Wazuh 4.14 (tag `v4.14.12`)

```
Enrollment 1515/tcp (TLS 1.2+, agent tidak memverifikasi sertifikat secara default)
  minta : [OSSEC PASS: <pw> ]OSSEC A:'<nama>'[ V:'v4.14.12'][ G:'g1,g2'][ IP:'<ip>'][ K:'<sha1>']\n
  balas : OSSEC K:'<id> <nama> <ip> <key>'        gagal: ERROR: <alasan>. Unable to add agent
  id = digit (%03d), nama = 2–128 karakter [A-Za-z0-9._-], key = 64 hex acak

Pesan aman 1514/tcp
  frame  : <u32 little-endian N><N byte pesan>     N <= 65536
  masuk  : ["!"<id>"!"]"#AES:"<ct>                keluar: "#AES:"<ct>     "#ping" -> "#pong"
  ct     = AES-256-CBC(key = 32 byte ASCII pertama K, IV = "FEDCBA0987654321", PKCS#7) atas P
  P      = "!" x (1..8) || zlib(B)                 panjang P kelipatan 8
  B      = md5hex(R) || R
  R      = <acak %05hu><global %010u>":"<local %04u>":"<payload>
  K      = md5hex(raw_key) || 15 karakter pertama md5hex( md5hex(nama) || md5hex(id) )

Control (awalan "#!-")
  agent  : #!-agent startup {"version":"v4.14.12"}   -> balas "#!-agent ack " (ada spasi di akhir)
           keepalive (uname, versi, md5 merged.mg, IP)  -> balas ack;   #!-agent shutdown
  manager: #!-up file <md5> merged.mg\n + potongan <=900 byte + #!-close file
           #!-req <counter> <target> <payload>   #!-force_reconnect   #!-execd <json>

Event  : <mq>:<lokasi>:<pesan>   (":" di lokasi di-escape "|:")
  1 logcollector   8 FIM   5 rsync   d delta syscollector   p SCA   9 rootcheck   u upgrade

Rsync  : agent kirim integrity_check_global|left|right, state, integrity_clear
         manager diam = sinkron;  #!-<component> dbsync checksum_fail|no_data {"begin","end","id"}
         no_data membuat agent mengirim semua baris di rentang itu sebagai "state"

AR     : #!-execd {"version":1,"origin":{"name":"gosentra","module":"wazuh-analysisd"},
                   "command":"firewall-drop600","parameters":{"extra_args":[],
                   "alert":{"data":{"srcip":"203.0.113.7"}}}}
         ar.conf: firewall-drop600 - firewall-drop - 600      (pencabutan otomatis diatur agent)
```

Sumber utama: `src/os_auth/main-server.c`, `src/shared/enrollment_op.c`, `src/os_crypto/shared/msgs.c`, `keys.c`, `src/remoted/secure.c`, `manager.c`, `ar-forward.c`, `src/client-agent/start_agent.c`, `notify.c`, `receiver.c`, `src/shared_modules/rsync/src/rsyncImplementation.cpp`, `src/os_execd/execd.c` di https://github.com/wazuh/wazuh/tree/v4.14.12. Pembanding: `agent_simulator.py` dan `remoted_sim.py` di wazuh/wazuh-qa (hanya untuk menguji, tidak disalin).

## Lampiran C — isi screenshot acuan (dashboard "Log Monitor")

Tiga screenshot dari percakapan disalin ke `docs/reference/` pada fase 0. Isinya, supaya plan ini berdiri sendiri:

**Kerangka**: sidebar kiri berisi logo + nama aplikasi; grup "Platform" dengan Dashboard, Servers (bisa dibuka, berisi daftar server dengan titik hijau = terhubung / merah = putus), NGINX Logs, Laravel Logs, Rules; bawah: tautan repo, Documentation, menu user. Konten kanan diawali breadcrumb.

**Dashboard**
- Judul "Dashboard", subjudul "Selamat datang kembali! Berikut ringkasan Agent Anda."; kanan atas: tombol mode gelap, lonceng dengan angka, "Ekspor Laporan", "+ Tambah Agent".
- Empat kartu: Total Logs Today, Active Alerts ("7 Active"), Error Rate (persen), Top IP Address.
- "Log Activity": grafik garis per jam 00:00–23:00, satu garis per source (NGINX, Laravel).
- "Top Endpoints": donut dengan persentase dan legenda path.
- "Recent Logs": kolom Time, Server (badge), Source, Type, Message (mis. `403 /wp-login.php`), IP Address.
- "Active Alerts": kolom Rule, Severity (badge warna), Server, Triggered (waktu relatif), Status.
- "Top IPs": IP, baris "Kota, Negara · organisasi ASN", jumlah attempts.
- "Geo Location": peta dunia dengan titik per lokasi.

**Alert Rules**
- Judul "Alert Rules", subjudul jumlah rule, tombol "+ Add Rule".
- Tabel: Name, Source, Condition (teks ringkas mis. `status_code = 403`), Threshold (`≥ N`), Time Window (`1m`, `30s`), Severity, Enabled (toggle), Actions (edit, hapus).
- Modal Add/Edit: Rule Name; Log Source (pilihan: `laravel`, `nginx`); Severity Level (Low, Medium, High, Critical); Match Logic (toggle AND / OR) dengan "+ Add Item"; tiap item = field (teks, mis. `message`), operator (pilihan, mis. `LIKE`), nilai (mis. `%SQLSTATE%`), tombol hapus; Threshold (Events); Window (Seconds); centang "Set Rule as Active"; Cancel / Save Changes.
- Field yang terlihat dipakai rule: `message`, `level`, `status_code`, `url`, `method`.

GoSentra menambah pilihan Log Source (`bunkerweb`, `auth`, `fim`, `crowdsec`) dan halaman baru di 5.7; tata letak dan gaya mengikuti screenshot.

## Lampiran B — fakta integrasi

- **CrowdSec 1.8.3**: login machine `POST /v1/watchers/login` (JWT 1 jam); alert `GET/POST /v1/alerts` (`since` berupa durasi relatif, mis. `5m`); cabut `DELETE /v1/decisions?ip=...`; bouncer hanya bisa membaca decision. LAPI default menyimpan 7 hari / 5.000 item, jadi riwayat disimpan GoSentra.
- **VictoriaLogs 1.57.0**: port 9428; `POST /insert/jsonline` (`_stream_fields`, `_msg_field`, `_time_field`); query `/select/logsql/query`, `/hits`, `/stats_query`, `/stats_query_range`, `/facets`, `/field_values`; data bisa dicari sekitar 1 detik setelah dikirim.
- **Cloudflare**: IP Access Rules tingkat akun, `POST /client/v4/accounts/<account_id>/firewall/access_rules/rules` dengan `{"mode":"block","configuration":{"target":"ip","value":"203.0.113.7"},"notes":"gosentra:<id>"}`; cabut dengan `DELETE .../rules/<rule_id>`. Dokumentasi Cloudflare menyebut batas 50.000 rule per akun. Hanya berpengaruh pada record proxied. Bentuk persis request dan nama izin token dicek ulang di awal fase 5.
- **FortiGate**: `config system external-resource` → `set type address`, `set resource <url>`, `set refresh-rate 1`; push perlu `set update-method push` (FortiOS 7.2.1+). Batas 300.000 entri sejak 7.4.4.
- **BunkerWeb 1.6.x**: plugin CrowdSec bawaan (`USE_CROWDSEC`, `CROWDSEC_API`, `CROWDSEC_API_KEY`, `CROWDSEC_MODE`).
