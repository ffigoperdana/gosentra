# Laporan gerbang fase 0

Tanggal: 29 Desember 2026.

## Kesimpulan

**Rekomendasi: lanjut ke fase 1.** Semua kriteria "Selesai kalau" fase 0 lulus. Agent Wazuh 4.14 asli (paket 4.14.12-1) bisa bekerja dengan server Rust buatan sendiri, dan ketiga komponen muat di anggaran memorinya **pada beban ringan**. Angka itu tidak mencakup kasus terburuk: antrean event `gosentra` bisa memakai sekitar 1,3 GB, jauh di atas anggarannya yang 256 MB (butir 2 di [Hal yang harus ditangani](#hal-yang-harus-ditangani-mulai-fase-1)).

Satu catatan: kalau cache file di kernel ikut dihitung (seperti di CT Proxmox), CrowdSec LAPI (layanan pusat CrowdSec yang menyimpan daftar IP untuk diblokir) sempat menyentuh batas 256 MiB-nya. Tidak ada proses yang dimatikan. Dari satu pembacaan `memory.stat` sesudahnya (16,9 MiB memori proses, 230,7 MiB cache file), puncak itu kemungkinan besar cache yang bisa dibuang; ini kesimpulan tidak langsung, karena pengukuran tambahan tidak mengulang puncak tersebut. Pengukuran tambahan itu menunjukkan LAPI yang masih kosong bisa jalan dengan batas 64 MiB. Start pertama yang dingin dengan batas lebih kecil belum diuji, dan LAPI yang sudah berisi data belum diukur.

Batas keyakinannya: semua diuji di Docker Desktop, dengan **satu** agent, beban ringan, sekitar satu menit per jalan. Laporan ini tidak mengatakan bahwa sistem sanggup melayani 50 agent. Itu diuji di fase 7.

## Kriteria fase 0

Istilah yang dipakai di bawah:

- **FIM** (*file integrity monitoring*): agent mengawasi file dan melaporkan yang berubah.
- **Active response**: perintah dari server yang dijalankan agent di mesinnya, di sini `firewall-drop` yang memblokir satu IP.
- **`no_data`**: balasan server "saya belum punya data itu", sehingga agent mengirim ulang semuanya.
- **Amplop pesan**: bagian luar pesan yang menyebut jenis dan asalnya, membungkus isi baris log.

| # | Kriteria | Hasil |
|---|---|---|
| 1 | Agent asli enroll dan tampil terhubung | lulus |
| 2 | Baris log dari agent ter-decode | lulus (amplop pesan; field nginx belum di-parse) |
| 3 | Probe `no_data` membuat agent mengirim semua baris FIM | lulus |
| 4 | Satu active response `firewall-drop` tereksekusi | lulus |
| 5a | Memori VictoriaLogs < 512 MB | lulus |
| 5b | Memori CrowdSec LAPI < 256 MB | lulus menurut `docker stats`; puncak cgroup menyentuh batas |
| 5c | Memori `gosentra` < 256 MB | lulus |

## Bukti

Kriteria 1 sampai 4: perintah `.\scripts\e2e.ps1` (commit `3e13dd6`), jalan bersih terakhir, keluar dengan kode 0. Waktu di log adalah UTC.

### 1. Enroll dan terhubung

```
PASS 1 agent e2e-agent enrolled and connected (at 40s)

08:03:01 wazuh-agentd: INFO: Valid key received
08:03:21 wazuh-agentd: INFO: Using AES as encryption method.
08:03:21 wazuh-agentd: INFO: (4102): Connected to the server ([gosentra]:1514/tcp).
```

### 2. Baris log ter-decode

```
PASS 2 log line with gosentra-e2e-10271 arrived (at 42s)
[{"agent_id":"001","mq":"1","location":"/var/log/test/access.log","message":"203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] \"GET /gosentra-e2e-10271 HTTP/1.1\" 404 153 \"-\" \"e2e\""}]
```

"Ter-decode" di fase 0 berarti: pesan terenkripsi dibuka, lalu dipisah menjadi jenis, lokasi file, dan isi baris. Memecah baris nginx menjadi IP, URL, status, dan seterusnya adalah fase 1.

### 3. Probe `no_data`

```
PASS 3 no_data made the agent send its FIM rows (at 42s)
"state_rows":{"fim_file":3,"syscollector_groups":39, ... "syscollector_packages":137, ...}
```

API spike hanya menghitung pesan. Bahwa ketiganya adalah tiga file berbeda (`/opt/fimtest/a.conf`, `b.conf`, `c.conf`) dibuktikan pada jalan sebelumnya hari yang sama, dengan membongkar frame rekaman memakai skrip Python + OpenSSL terpisah:

```
001-0006 integrity_check_global  begin /opt/fimtest/a.conf  end /opt/fimtest/c.conf
001-0007 state  index /opt/fimtest/a.conf
001-0008 state  index /opt/fimtest/b.conf
001-0009 state  index /opt/fimtest/c.conf
```

Tanpa `no_data`, agent hanya mengulang pemeriksaan global dan tidak mengirim baris apa pun.

### 4. Active response

```
PASS 4 active response firewall-drop ran for 203.0.113.7 (at 44s)
08:03:43 active-response/bin/firewall-drop: Starting
08:03:43 active-response/bin/firewall-drop: {..."command":"add",..."srcip":"203.0.113.7"...}
08:03:43 active-response/bin/firewall-drop: Ended

$ iptables -S INPUT      (di container agent)
-P INPUT ACCEPT
-A INPUT -s 203.0.113.7/32 -j DROP
```

`e2e.ps1` gagal bila aturan `DROP` itu tidak ada.

### 5. Memori

Perintah: `scripts\measure-idle-memory.ps1` (dua kali) dan sampel `docker stats` dari e2e. Rincian dan cara bacanya ada di [measurements/fase-0-memory.md](measurements/fase-0-memory.md).

```
gosentra-dev-victoria-logs-1 5.797MiB / 512MiB      (idle)
gosentra-dev-crowdsec-1 82.49MiB / 256MiB           (idle)
counted 10000 of 10000 lines
gosentra-dev-victoria-logs-1 72.89MiB / 512MiB      (sesudah 10.000 baris)
gosentra-dev-crowdsec-1 82.44MiB / 256MiB           (sesudah 10.000 baris)
```

Sampel `gosentra` diambil oleh `e2e.ps1` ke `tests/e2e/.out/gosentra-mem.txt`. Dua baris dari jalan terakhir (waktu lokal, memori, CPU), termasuk yang terbesar di jalan itu:

```
2026-12-29T15:03:03 2.711MiB / 256MiB 0.05%
2026-12-29T15:03:30 4.477MiB / 256MiB 0.57%
```

Sampel tertinggi di semua jalan e2e adalah 4,703 MiB, dari satu jalan yang gagal karena kesalahan skrip uji (bukan `gosentra`).

| Komponen | Batas | Terbesar menurut `docker stats` | Puncak cgroup (termasuk page cache) |
|---|---|---|---|
| VictoriaLogs | 512 MiB | 75,0 MiB | 100,4 MiB |
| CrowdSec LAPI | 256 MiB | 82,7 MiB | 256,0 MiB |
| `gosentra` | 256 MiB | 4,7 MiB (semua jalan e2e) | tidak bisa dibaca |

Tentang CrowdSec: `docker stats` tidak memasukkan sebagian besar page cache, sedangkan batas memori CT LXC menghitungnya. CrowdSec menyentuh batas 256 MiB 102 kali tanpa ada proses yang dimatikan. Pada satu saat sesudahnya, `memory.stat` menunjukkan memori milik prosesnya 16,9 MiB dan cache file 230,7 MiB. Pengukuran tambahan dengan batas 64 sampai 256 MiB, tanpa swap, menunjukkan LAPI kosong tetap jalan tanpa OOM dan prosesnya hanya perlu sekitar 20 MiB. Dari angka-angka itu disimpulkan bahwa puncak 256 MiB kemungkinan besar page cache yang bisa dibuang kernel. Itu inferensi: pengukuran tambahan tidak mengulang puncaknya, kemungkinan karena file image sudah ada di page cache host. Sampel memori prosesnya juga bisa melewatkan saat-saat pertama sesudah start. **Start pertama yang dingin dengan batas lebih kecil belum diuji.** Inferensi ini juga tidak berlaku untuk LAPI yang sudah berisi bouncer, alert, atau decision: itu belum diukur.

## Yang mengubah rekomendasi

Rekomendasi menjadi **tunda atau ubah rancangan** bila salah satu ini terjadi:

- CrowdSec LAPI kena OOM kill, restart berulang, atau melambat di bawah batas 256 MiB, misalnya saat start pertama, upgrade hub, atau ketika alert dan decision menumpuk di fase 4. Cadangan di spec 5.9: tulis subset LAPI yang dibutuhkan langsung di `gosentra`; menurut spec itu di luar v1 kecuali terpaksa.
- Di CT Proxmox sungguhan, total memori terpakai ketiga proses > 1,2 GB, ada OOM, atau swap terus-menerus (target fase 7).
- VictoriaLogs melewati 512 MiB pada beban 500 event/detik atau dengan data 30 hari. Cadangan di spec 9: VictoriaLogs dipindah ke CT sendiri.
- Fase 1 menemukan bahwa agent asli menolak balasan manager dalam keadaan yang belum diuji (misalnya counter sesudah restart).

Masalah antrean yang dibatasi jumlah (butir 2 dan 4 di bawah) tidak mengubah rekomendasi, tetapi **harus selesai di fase 1** sebelum server dipakai sungguhan.

## Penyimpangan protokol

Tidak ada penyimpangan yang memaksa perubahan kode. Rincian yang ditambahkan atau dikoreksi di [protocol/wazuh-4.14.md](protocol/wazuh-4.14.md):

- `#!-agent shutdown ` diakhiri spasi.
- Path file pada baris `state` FIM ada di `data.index`, bukan `data.path`.
- Tanpa konfigurasi terpusat, baris keepalive berisi `x merged.mg`, tanpa md5.
- Keepalive pertama datang 20 detik sesudah sambungan pertama; saat menyambung ulang langsung dikirim.
- Sesudah dibalas `no_data`, agent menggandakan interval sinkronisasinya (interval 10 detik menjadi 70 detik ke pemeriksaan berikutnya). Jadi `no_data` hanya untuk probe; sinkronisasi asli harus diam bila sudah sama.
- Baris keepalive diakhiri newline; pesan lain tidak. Tidak ada NUL.
- `G:` dan `IP:` pada enrollment hanya muncul bila `agent-auth` diberi `-G` dan `-I`.

## Hal yang harus ditangani (mulai fase 1)

Diperbarui 30 Desember 2026, sesudah fase 1: status tiap butir ditulis di akhirnya. Teks butirnya sendiri menggambarkan keadaan di akhir fase 0. Rinciannya di [laporan fase 1](fase-1-laporan.md).

1. **Counter pesan keluar bisa terpakai dua kali.** Counter dimulai dari detik unix, jadi dua sesi dalam satu detik bisa memakai angka yang sama, sampai counter disimpan permanen. Akibatnya agent mungkin mengabaikan balasan dari server; apakah agent memang memeriksa counter ini belum terverifikasi. Kerjakan bersama butir 10, yaitu counter pesan masuk. **Selesai di fase 1:** counter disimpan di database. Agent ternyata tidak memeriksanya pada konfigurasi bawaan.
2. **Antrean event dibatasi jumlah, bukan ukuran.** Batasnya 20.000 event; kasus terburuk sekitar 1,3 GB, jauh di atas anggaran 256 MB. Perlu batas dalam byte. **Selesai di fase 1:** batasnya sekarang 32 MiB, bukan jumlah event.
3. **Tidak ada batas waktu diam sesudah agent terautentikasi.** Server yang mati listrik tetap tampil "terhubung" sampai menyambung ulang atau ada penulisan yang gagal. Status `disconnected` adalah pekerjaan fase 1. **Selesai di fase 1:** `disconnected` sesudah 120 detik tanpa pesan.
4. **Satu agent terdaftar bisa mengisi antrean itu dengan murah.** Payload 64 KB yang mudah dikompresi, saat pemroses event macet, cukup untuk memenuhinya. **Selesai di fase 1:** satu agent paling banyak memakai 4 MiB dari antrean itu.
5. **Enrollment terbuka bila password tidak diberikan.** `deploy/systemd/gosentra.service` sekarang memberi `--enroll-password-file /etc/gosentra/enroll.pass`, sehingga service tidak mau start tanpa file berisi password; cara menyiapkannya ada di komentar unit itu. Binary-nya sendiri, bila dijalankan tanpa opsi tersebut, tetap membuka enrollment untuk siapa pun yang bisa menjangkau port 1515, dengan satu peringatan di log. Jalankan di luar unit itu selalu dengan opsinya. **Selesai di fase 1:** password diganti token sekali pakai, dan enrollment tanpa token tidak ada lagi.
6. **Jumlah nama komponen `state_rows` per agent** (hanya API spike). Sempat tanpa batas; sudah dibatasi di commit `7cba3ee`. Penyimpanan inventory di fase berikutnya perlu batas serupa. **Masih terbuka:** batas di API spike tetap ada; penyimpanan inventory adalah fase 6.
7. **Enroll ulang mengambil alih nama.** Siapa pun yang punya password enrollment bisa mendaftarkan nama agent yang sudah ada; key diganti dan agent yang sedang jalan terputus. Agent mengirim sidik key lamanya (`K:`), yang sekarang diabaikan. Diputuskan bersama rancangan token sekali pakai. **Selesai di fase 1:** mengganti agent yang sudah ada butuh token khusus untuk nama itu.
8. **Perilaku agent yang harus diikuti fase 1 dan 6:** path FIM di `data.index`; keepalive pertama 20 detik sesudah sambungan pertama; interval sinkronisasi digandakan sesudah `no_data`; keepalive menulis `x merged.mg` bila tanpa konfigurasi terpusat. **Sebagian:** keepalive sudah diikuti; path FIM, interval sinkronisasi, dan `merged.mg` adalah fase 6.
9. **Belum diuji ke agent asli:** `checksum_fail`, pemetaan `ar.conf` dan pencabutan otomatis, push `merged.mg`, TLS 1.2, `#ping`, dan apakah agent memeriksa counter pesan dari manager. **Sebagian:** agent tidak memeriksa counter dari manager (terjawab di fase 1). TLS 1.2 baru diuji dengan client uji, bukan agent asli. Apakah agent mengirim `#ping` tetap tidak diketahui, karena `gosentra` menjawabnya tanpa mencatatnya. `checksum_fail`, `ar.conf`, dan `merged.mg` adalah fase 6.
10. **Counter pesan masuk tidak diperiksa.** `gosentra` hanya memakai isi pesan dan membuang counternya. Siapa pun yang bisa merekam lalu lintas di jaringan server bisa mengirim ulang pesan rekaman: koneksinya diterima sebagai agent tersebut, sesi asli didesak keluar, dan baris log lama tercatat lagi. Jadi "counter persisten" di fase 1 berarti dua arah: keluar (butir 1) dan masuk. **Selesai di fase 1**, dengan toleransi mundur 20.000 pesan selama agent tidak tersambung.
11. **Penulisan ke agent yang gagal menghentikan pembacaan.** Baris log yang sudah diterima di koneksi itu tetapi belum diproses hilang, tanpa catatan bahwa ada yang hilang. **Selesai di fase 1:** koneksi lama dibaca sampai habis sebelum ditutup, sampai batas waktu dan ukuran tertentu. Yang terbuang dihitung, tetapi hitungannya batas bawah: data yang belum sempat dibaca tidak termasuk.
12. **Slot koneksi bisa dipenuhi pihak lain.** Port 1514 punya 256 slot yang dipakai bersama oleh agent dan koneksi yang belum terautentikasi; port 1515 punya 64. Peer di jaringan server bisa menahan slot itu bergiliran per 30 detik dan menunda agent yang mau menyambung ulang atau mendaftar. Selain itu, setiap pesan buruk menulis satu peringatan tanpa batas laju, sehingga log bisa dibanjiri. **Selesai di fase 1:** koneksi yang belum terautentikasi dibatasi per IP, dan peringatan dibatasi lajunya.
13. **Key agent disimpan tanpa enkripsi** di `client.keys` (mode file 0600), padahal spec 5.8 meminta enkripsi saat disimpan. Siapa pun yang bisa membaca file itu atau salinan cadangannya bisa menyamar sebagai agent dan membuka pesannya. **Selesai di fase 1:** key dienkripsi dengan master key dari file terpisah.

## Belum terverifikasi

Keadaan di akhir fase 0. Yang masih berlaku ada di bagian yang sama pada [laporan fase 1](fase-1-laporan.md#yang-belum-diverifikasi).

Protokol (kolom "belum" di dokumen protokol):

- TLS 1.2; baru TLS 1.3 yang teruji.
- Batas nama agent (2 sampai 128 karakter) dan batas pesan 65536 byte terhadap agent asli.
- `#ping` / `#pong`.
- Push `merged.mg`.
- `#!-req` dan `#!-force_reconnect`.
- Escape `|:` pada lokasi.
- Antrean `d` (delta syscollector) dan `u` (upgrade).
- `checksum_fail`, `integrity_check_left`, `integrity_check_right`.
- Pemetaan perintah lewat `ar.conf` dan pencabutan blokir sesudah durasi habis.
- Apakah agent memeriksa counter pesan dari manager.

Di luar protokol:

- Perilaku memori di CT Proxmox (LXC) dan pembatasan 2 vCPU.
- Beban: banyak agent, 500 event/detik, data menumpuk selama masa retensi.
- Memori CrowdSec LAPI yang sudah berisi data (bouncer, alert, decision).
- Unit systemd belum pernah dijalankan di systemd sungguhan, termasuk `MemoryMax` di CT unprivileged.
- Workflow CI belum pernah jalan di GitHub (repo belum punya remote). Pemeriksaan yang sama (`scripts/check.sh`) lulus di container dev.
- Agent selain 4.14.12 di Debian 12.
- Perilaku agent asli saat antrean event penuh, sehingga startup dan keepalive tidak dibalas ack. Dugaan (belum diuji): sesudah lima kali gagal ia meminta key baru, seperti yang dilakukannya bila key-nya tidak dikenal ([protocol/wazuh-4.14.md](protocol/wazuh-4.14.md), bagian 1).

## Pekerjaan kecil yang ditunda

Dicatat di sini supaya tidak hilang. Tidak satu pun menghalangi mulainya fase 1.

### Fase 1

Semua selesai di fase 1, kecuali dua yang ditunda sampai ada pemakainya:

- `IngestEvent::RsyncState` membawa isi pesan: fase 6.
- Validasi `ip`, `groups`, `version`, dan `key_hash`: saat field itu mulai dipakai (`groups` di fase 6). Fase 1 tidak memakai satu pun.

Daftar aslinya:

- Simpan key turunan per sesi, jangan diturunkan ulang tiap pesan (`remoted.rs`).
- Batasi laju peringatan untuk pesan buruk (`remoted.rs`).
- Begitu key pindah ke SQLite, `KeyStore` tetap harus punya cache di memori karena `get` berjalan di jalur async (`keystore.rs`).
- `IngestEvent::RsyncState` perlu membawa isi pesan untuk responder rsync (`remoted.rs`).
- Event perlu membawa waktu terima (`remoted.rs`).
- Antrean keluar per agent dibatasi jumlah, bukan byte (`remoted.rs`).
- Riwayat event di API spike juga dibatasi jumlah, bukan byte: kasus terburuk sekitar 65 MB. Perhitungkan saat uji 256 MB di fase 1; hilang bersama API itu di fase 2 (`spike.rs`).
- Validasi `ip`, `groups`, `version`, dan `key_hash` dari request enrollment sebelum dipakai (`enroll.rs`).
- `generate_raw_key` sebaiknya mewajibkan `CryptoRng` (`keys.rs`).
- `encode` menerima `local` > 9999 (`secure.rs`).
- `write_frame` tidak memeriksa masukannya (`frame.rs`).
- Panic saat menangani pesan meninggalkan entri sesi basi di registry (`remoted.rs`).
- Ada pemanggilan `tracing` selagi kunci registry dipegang (`remoted.rs`).
- Sesi "terbaru" berarti yang terakhir terautentikasi, bukan yang terakhir diterima (`remoted.rs`).
- Sesi yang sudah digantikan tidak mendapat `Disconnected` bila server berhenti (`remoted.rs`).
- `authd.key` ditimpa tanpa peringatan bila `authd.crt` hilang (`authd.rs`).
- Direktori induk tidak di-fsync sesudah `client.keys` diganti (`keystore.rs`).
- Belum ada test: payload terbesar yang tidak bisa dikompresi terhadap `MAX_MSG` (`secure.rs`).
- Belum ada test: `ChecksumMismatch` dan header yang salah (`secure.rs`).
- Belum ada test: kasus tepi pesan control (`control.rs`).
- Belum ada test: loop accept enrollment sesudah satu koneksi gagal (`tests/authd.rs`).
- Belum ada test: batas waktu dan batas jumlah koneksi enrollment (`tests/authd.rs`).
- Belum ada test yang membuktikan pembatalan mengenai koneksi enrollment yang sudah diterima (`tests/authd.rs`).
- Belum ada test: enrollment dengan TLS 1.2 (`tests/authd.rs`).
- Belum ada test: `create_private_dir` (`main.rs`).
- Belum ada test di tingkat koneksi: frame panjang nol, zlib bomb, dan dua frame dalam satu pembacaan (`tests/remoted.rs`).
- Test urutan event belum deterministik (`tests/remoted.rs`).
- Fakta "dikirim dalam satu baris" untuk active response belum punya baris verifikasi (`protocol/wazuh-4.14.md`).
- Kalimat tentang `begin`/`end`/`id` kaku (`protocol/wazuh-4.14.md`).
- Bila `curl` gagal, skrip berakhir tanpa baris `FAIL` (`tests/e2e/runner/run.sh`).
- Hasil tiap perintah `sed` tidak diperiksa satu per satu (`tests/e2e/agent/entrypoint.sh`).

### Fase 6

- Lengkapi test daftar nama active response yang diizinkan: `!` saja, `!!x`, nama berakhiran newline, huruf non-ASCII, dan escaping `origin_name` (`ar.rs`).
- Cek e2e menghitung pesan FIM, bukan file yang berbeda (`tests/e2e/runner/run.sh`).

### Fase 7

- Pakai `flate2::bufread::ZlibDecoder` supaya tidak membuat buffer baru tiap pesan (`secure.rs`).
- Container image berjalan sebagai root (`Dockerfile`); produksi memakai unit systemd.
- Ganti atau periksa ulang provider `ring` rustls yang sudah deprecated (`authd.rs`).
- Build target musl di CI begitu repo punya remote (`.github/workflows/ci.yml`).
