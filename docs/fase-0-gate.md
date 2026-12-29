# Laporan gerbang fase 0

Tanggal: 29 Desember 2026.

## Kesimpulan

**Rekomendasi: lanjut ke fase 1.** Semua kriteria "Selesai kalau" fase 0 lulus. Agent Wazuh 4.14 asli (paket 4.14.12-1) bisa bekerja dengan server Rust buatan sendiri, dan ketiga komponen muat di anggaran memorinya **pada beban ringan**. Angka itu tidak mencakup kasus terburuk: antrean event `gosentra` bisa memakai sekitar 1,3 GB, jauh di atas anggarannya yang 256 MB (butir 2 di [Hal yang harus ditangani](#hal-yang-harus-ditangani-mulai-fase-1)).

Satu catatan: kalau cache file di kernel ikut dihitung (seperti di CT Proxmox), CrowdSec LAPI (layanan pusat CrowdSec yang menyimpan daftar IP untuk diblokir) sempat menyentuh batas 256 MiB-nya. Tidak ada proses yang dimatikan. Pengukuran tambahan menunjukkan LAPI yang masih kosong bisa jalan dengan batas 64 MiB, jadi puncak itu cache yang bisa dibuang. LAPI yang sudah berisi data belum diukur.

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

Tentang CrowdSec: `docker stats` tidak memasukkan sebagian besar page cache, sedangkan batas memori CT LXC menghitungnya. CrowdSec menyentuh batas 256 MiB 102 kali tanpa ada proses yang dimatikan; saat diukur, memori milik prosesnya hanya 16,9 MiB dan sisanya cache. Pengukuran tambahan dengan batas 64 sampai 256 MiB, tanpa swap, menunjukkan LAPI kosong tetap jalan tanpa OOM dan prosesnya hanya perlu sekitar 20 MiB. Jadi puncak 256 MiB itu page cache yang bisa dibuang kernel. Ini tidak berlaku untuk LAPI yang sudah berisi bouncer, alert, atau decision: itu belum diukur.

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

1. **Counter pesan keluar bisa terpakai dua kali.** Counter dimulai dari detik unix, jadi dua sesi dalam satu detik bisa memakai angka yang sama, sampai counter disimpan permanen. Akibatnya agent mungkin mengabaikan balasan dari server; apakah agent memang memeriksa counter ini belum terverifikasi.
2. **Antrean event dibatasi jumlah, bukan ukuran.** Batasnya 20.000 event; kasus terburuk sekitar 1,3 GB, jauh di atas anggaran 256 MB. Perlu batas dalam byte.
3. **Tidak ada batas waktu diam sesudah agent terautentikasi.** Server yang mati listrik tetap tampil "terhubung" sampai menyambung ulang atau ada penulisan yang gagal. Status `disconnected` adalah pekerjaan fase 1.
4. **Satu agent terdaftar bisa mengisi antrean itu dengan murah.** Payload 64 KB yang mudah dikompresi, saat pemroses event macet, cukup untuk memenuhinya.
5. **Unit systemd menyalakan enrollment terbuka.** `deploy/systemd/gosentra.service` tidak memberi `--enroll-password-file`, sehingga siapa pun yang bisa menjangkau port 1515 bisa mendaftarkan agent. Harus diperbaiki sebelum dipasang di server mana pun.
6. **Jumlah nama komponen `state_rows` per agent** (hanya API spike). Sempat tanpa batas; sudah dibatasi di commit `7cba3ee`. Penyimpanan inventory di fase berikutnya perlu batas serupa.
7. **Enroll ulang mengambil alih nama.** Siapa pun yang punya password enrollment bisa mendaftarkan nama agent yang sudah ada; key diganti dan agent yang sedang jalan terputus. Agent mengirim sidik key lamanya (`K:`), yang sekarang diabaikan. Diputuskan bersama rancangan token sekali pakai.
8. **Perilaku agent yang harus diikuti fase 1 dan 6:** path FIM di `data.index`; keepalive pertama 20 detik sesudah sambungan pertama; interval sinkronisasi digandakan sesudah `no_data`; keepalive menulis `x merged.mg` bila tanpa konfigurasi terpusat.
9. **Belum diuji ke agent asli:** `checksum_fail`, pemetaan `ar.conf` dan pencabutan otomatis, push `merged.mg`, TLS 1.2, `#ping`, dan apakah agent memeriksa counter pesan dari manager.

## Belum terverifikasi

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
