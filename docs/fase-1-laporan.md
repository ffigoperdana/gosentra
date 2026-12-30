# Laporan fase 1: ingest dan penyimpanan

Tanggal: 30 Desember 2026.

## Kesimpulan

**Ketiga kriteria fase 1 lulus.** Agent Wazuh asli mendaftar dengan token sekali pakai, log nginx dan Laravel-nya tersimpan di VictoriaLogs dengan field yang terbaca, dan agent yang mati terlihat `disconnected`. Pada 500 baris per detik selama 10 menit, 300.000 dari 300.000 baris tersimpan tanpa satu pun terbuang. Memori `gosentra` paling tinggi 9,6 MiB dari batas 256 MiB.

Yang belum dibuktikan: semua ini berjalan di Docker Desktop di mesin dev, bukan di CT Proxmox. Uji beban memakai 50 agent **simulasi**; agent asli hanya diuji satu per skenario. Belum ada dashboard, login, alert, atau blokir.

Sebelum dipasang di server, baca bagian berikut. Butir 1 paling penting: selama GoSentra tidak bisa dihubungi, agent bawaan hanya menyimpan 1024 baris log.

## Yang perlu kamu ketahui atau putuskan

### 1. Agent hanya menyimpan 1024 baris selama tidak bisa mengirim (perlu keputusan)

Di plan tertulis bahwa agent akan "ditahan" bila server penuh, seolah tidak ada yang hilang. Itu salah. Agent bawaan tetap membaca file log, menahan paling banyak 1024 baris, lalu **membuang selebihnya sendiri**. GoSentra tidak bisa melihatnya; jejaknya hanya di server ber-agent, di `/var/ossec/logs/ossec.log`: `message queue is full (1024). Log lines may be lost.`

Artinya dalam waktu:

| Yang mati | Yang menahan baris | Kira-kira cukup untuk |
|---|---|---|
| Hanya VictoriaLogs | antrean 32 MiB di `gosentra`, lalu 1024 baris di tiap agent | sekitar 1 menit pada 500 baris per detik, lebih lama bila lebih sepi, ditambah waktu di baris berikutnya |
| `gosentra`, CT-nya, atau jaringannya | 1024 baris di tiap agent | 100 detik untuk server dengan 10 baris per detik, 10 detik untuk server dengan 100 baris per detik |

Angka satu menit itu dari uji beban: VictoriaLogs dimatikan 61 detik dan antrean terisi 29,6 dari 32 MiB.

Pilihanmu:

- **Biarkan bawaan.** Cukup untuk restart biasa. Pada gangguan yang lebih lama, sebagian log hilang dari GoSentra; file aslinya tetap ada di server masing-masing.
- **Naikkan dua batas sekaligus** di server yang ramai, misalnya host BunkerWeb:

  Di `/var/ossec/etc/local_internal_options.conf`:

  ```
  logcollector.queue_size=100000
  ```

  Di `/var/ossec/etc/ossec.conf`, di dalam blok `<client_buffer>` yang sudah ada:

  ```xml
  <queue_size>100000</queue_size>
  ```

  Lalu restart `wazuh-agent`. **Yang pertama saja tidak menolong:** dari 100.000 baris yang ditahan hanya sekitar 5.300 sampai, karena batas kedua membuang selebihnya saat tersambung lagi. Dengan keduanya, 90.000 dari 90.000 baris sampai dalam 200 detik.

  Biayanya memori di server ber-agent, hanya saat antrean terisi: proses pembaca log naik dari sekitar 7 MiB menjadi 27 sampai 47 MiB, dan `wazuh-agentd` mencapai 21 MiB. Jangan pasang di semua server sekaligus: setiap agent mengirim simpanannya sampai 500 baris per detik, dan 50 agent bersamaan (25.000 baris per detik) melebihi kemampuan yang terukur, sekitar 10.000 baris per detik.

### 2. Periksa apakah FortiGate mengganti IP sumber

Kalau FortiGate melakukan NAT sumber ke arah BunkerWeb, BunkerWeb hanya melihat IP FortiGate. IP client yang asli lalu hilang atau bisa dipalsukan, dan blokir akan salah sasaran.

Cara memeriksa: dari data seluler, buka satu domain **DNS-only** (tidak lewat Cloudflare), lalu lihat `/var/log/bunkerweb/access.log`. Kolom kedua harus IP publik ponselmu. Kalau isinya IP FortiGate, matikan NAT sumber pada policy itu. Langkah selanjutnya ada di [deploy/bunkerweb](../deploy/bunkerweb/README.md).

### 3. Di situs DNS-only, IP client bisa dikarang lewat Cloudflare Worker

Range IP Cloudflare dipakai bersama oleh semua pelanggannya. Siapa pun bisa membuat Worker yang mengirim request ke servermu dari range itu, dengan IP client karangan di header-nya. GoSentra saat ini percaya pada header itu untuk semua situs. Kepercayaan per situs baru ada di fase 5. Sampai saat itu, **periksa dulu sebelum memblokir** IP yang muncul di log situs DNS-only.

### 4. Jangan memblokir hanya karena baris nginx error atau Laravel

Client bisa menulis baris palsu ke dua log itu. Path yang berisi `%0a` membuat nginx menulis satu baris error yang seluruhnya karangan client, dan pesan Laravel yang memuat baris baru bisa berakibat sama. Client juga bisa mengosongkan IP-nya sendiri di error log. Cocokkan selalu dengan access log.

### 5. Baris pertama file log harian yang baru bisa hilang

Agent baru menemukan file baru (misalnya `laravel-2026-12-30.log`) sampai 64 detik sesudah dibuat, dan mulai membaca dari akhirnya. Baris yang ditulis sebelum itu tidak pernah dikirim. Opsi `only-future-events` tidak menolong. Untuk Laravel, pakai channel `single` (satu file tetap) bila baris pertama tiap hari penting.

### 6. Token pendaftaran habis walau pendaftarannya gagal di tengah jalan

Kalau koneksi putus sesudah token diterima, token itu sudah terpakai. Buat token baru; bila nama agent sudah terdaftar, pakai `gosentra token create --agent-name <nama>`.

### 7. Sesudah memulihkan snapshot VM, buat key baru

Server yang dipulihkan dari snapshot lama ditolak GoSentra bila hitungan pesannya mundur lebih dari 20.000, karena tampak seperti rekaman yang diputar ulang. Ada dua jalan keluar:

- **Dianjurkan:** daftarkan ulang dengan key baru, `gosentra token create --agent-name <nama>`.
- `gosentra agent reset-counter <nama>` lebih cepat, tetapi selama izin itu berlaku orang yang pernah merekam lalu lintas agent bisa memutarnya ulang. Pakai hanya bila lalu lintasnya pasti tidak pernah terekam.

### 8. Server Alpine: login SSH di log bisa dipalsukan

Syslog bawaan BusyBox (Alpine) memotong baris di 256 byte, sehingga alamat di baris `sshd` bisa dikarang client. Server dengan rsyslog atau journald tidak terkena.

### 9. Simpan salinan master key, terpisah dari backup database

`/etc/gosentra/master.key` mengenkripsi key semua agent. Kalau hilang, semua agent harus didaftarkan ulang. Kalau disimpan bersama backup database, siapa pun yang mendapat backup itu bisa menyamar sebagai agent.

## Kriteria fase 1

| Kriteria di spec | Bukti | Hasil |
|---|---|---|
| Log nginx dan Laravel dari agent bisa dicari di VictoriaLogs dengan field terparse | `.\scripts\e2e.ps1`, skenario `base` | lulus |
| Agent mati terdeteksi `disconnected` | `.\scripts\e2e.ps1`, skenario `offline` | lulus |
| 500 event per detik selama 10 menit dalam 256 MB tanpa event terbuang | `.\scripts\load.ps1 -Minutes 10` | lulus |

### 1. Log bisa dicari, dengan field terparse

Agent asli membaca file log; hasilnya dicari di VictoriaLogs (dipersingkat):

```
PASS nginx line stored with its fields (at 48s)
{"_msg":"203.0.113.7 - - [30/Dec/2026:02:36:13 +0000] \"GET /base/00001 HTTP/1.1\" 404 153 ...",
 "agent_name":"e2e-agent","source":"nginx","method":"GET","url":"/base/00001",
 "status_code":"404","src_ip":"203.0.113.7","location":"/var/log/test/nginx-access.log"}

PASS Laravel error with its stack trace stored as one event (at 58s)
```

Contoh pencarian untuk dipakai sendiri ada di [README](../README.md#mencari-log).

### 2. Agent mati terdeteksi

```
docker compose pause agent (at 41s)
PASS status disconnected (at 78s)
docker compose unpause agent (at 78s)
PASS status active again (at 88s)
```

Uji ini memakai batas 30 detik supaya cepat. Bawaannya 120 detik tanpa pesan (`--agent-idle-timeout`).

### 3. 500 baris per detik selama 10 menit

`gosentra` (256 MiB, tanpa swap) dan VictoriaLogs (512 MiB) berbagi dua CPU. Lima puluh agent simulasi memakai dua CPU lain dan mengirim 70% baris nginx, 20% BunkerWeb, dan 10% error Laravel berbaris banyak, rata-rata 420 byte. Tiap baris bernomor, dan nomornya dicocokkan satu per satu dengan isi VictoriaLogs.

```
=== 50 agents, 500 lines/s, 10 min
rate_reached=500.0
sent=300000
gosentra: 300000 lines received, 300000 stored, 0 failed requests to VictoriaLogs
stored by source: bunkerweb=60000 laravel=29999 nginx=210001
duplicates: 0, lines with a country from GeoIP: 0
--- checks
PASS  rate: 500.0 lines/s of 500, 300000 of 300000 lines sent
PASS  stored: 300000 unique lines of 300000, 0 missing, 0 unknown
PASS  dropped: 0
PASS  out of memory: 0 kills in gosentra, 0 in VictoriaLogs
PASS  memory peak of gosentra: 10059776 bytes, limit 268435456
PASS  stored without fields: 0
PASS  agents: 0 disconnects, 0 refused connections, 0 of 1498 keepalives without ack, longest wait for an ack 0.057s, longest send 0.001s

load: passed
```

Uji ini terbukti bisa gagal. Dengan `gosentra` yang sengaja diubah supaya diam-diam membuang satu dari 30.000 baris, hasilnya `FAIL stored: 29999 unique lines of 30000, 1 missing` dan `missing: 12345`. Laju yang tidak sanggup dikirim generatornya dan batas waktu yang terlewati juga membuatnya gagal.

## Memori dan CPU

Semua baris dikirim, tersimpan, dan tidak ada yang ganda di setiap jalan pada tabel ini. CPU dihitung terhadap satu CPU; tersedia dua.

| Jalan | Baris | `gosentra`: puncak memori | `gosentra`: CPU | VictoriaLogs: puncak memori | VictoriaLogs: CPU |
|---|---|---|---|---|---|
| 50 agent, 500/detik, 10 menit | 300.000 | 9,6 MiB | 12,8% | 84,5 MiB | 1,4% |
| 50 agent, 500/detik, 3 menit, VictoriaLogs mati 61 detik | 90.000 | 31,9 MiB | 12,4% | 60,8 MiB | 1,0% |
| 1 agent, 1.000/detik, 2 menit | 120.000 | 5,6 MiB | 11,1% | 99,2 MiB | 1,4% |
| 1 agent, 5.000/detik, 2 menit | 600.000 | 5,2 MiB | 46,4% | 144,0 MiB | 5,0% |
| 1 agent, secepat mungkin (18.573/detik) | 2.400.000 | 6,7 MiB | 113,7% | 285,8 MiB | 14,8% |
| 50 agent, melebihi kemampuan (10.039/detik tercapai) | 1.500.000 | 40,3 MiB | 128,6% | 211,6 MiB | 10,9% |

Cara membacanya:

- **Puncak memori** adalah hitungan cgroup, sama dengan yang dibatasi container. Ia termasuk cache file, tetapi tidak termasuk file yang cache-nya sudah dihitung di tempat lain. Karena itu memori proses menurut `gosentra` sendiri bisa sedikit lebih besar: paling tinggi 12,7 MiB pada jalan 10 menit.
- **CPU** diukur di mesin dev dengan prosesor baru. Di server Proxmox yang prosesornya lebih lambat, persentasenya akan lebih besar.
- **Memori VictoriaLogs** tumbuh dengan jumlah data. Jalan terlama hanya 10 menit; ini tidak mengatakan apa-apa tentang 30 hari data.
- Dua jalan terakhir bukan kriteria. Keduanya sengaja meminta laju yang tidak tercapai (20.000 dan 25.000), jadi `load.ps1` melaporkannya gagal.

### Saat VictoriaLogs mati

`.\scripts\load.ps1 -Minutes 3 -Outage` lulus: 90.000 dari 90.000 baris tersimpan, tidak ada agent terputus, dan ketinggalannya terkejar 6 detik sesudah VictoriaLogs hidup lagi.

### Satu agent yang sangat cepat

GoSentra menahan jawaban ke agent selama masih ada kiriman yang belum terbaca, paling lama sekitar 4 detik. Kekhawatirannya: agent yang mengirim tanpa jeda tidak pernah dijawab, lalu memutus koneksi sesudah 60 detik. Itu tidak terjadi. Pada 1.000 baris per detik jawaban datang dalam 0,1 detik. Pada 5.000 dan 18.573 baris per detik penahanan itu benar-benar terjadi, dan jawaban terlama datang sesudah 4,0 dan 4,5 detik. Semua keepalive dijawab dan koneksi tidak pernah putus.

### Di atas kemampuannya

Dengan 50 agent, batasnya sekitar 10.000 baris per detik, 20 kali target. Bila lebih dari itu terus-menerus, jawaban terlambat dan setiap agent memutus koneksi kira-kira semenit sekali (100 kali dalam jalan itu). Semua 1.500.000 baris tetap tersimpan, karena agent simulasi mengirim ulang baris yang terpotong. Agent asli tidak melakukannya dan bisa kehilangan satu sampai dua baris tiap kali terputus.

## Lima skenario dengan agent asli

`.\scripts\e2e.ps1`, agent 4.14.12 di Debian 12, konfigurasi bawaan. Semua lulus, tanpa baris hilang atau ganda.

| Skenario | Yang terjadi | Hasil |
|---|---|---|
| `base` | agent mendaftar, mengirim log, menjawab pemeriksaan file, menjalankan `firewall-drop` | 20 dari 20 baris; stack trace Laravel menjadi satu event; token yang sudah terpakai ditolak; IP uji terblokir di `iptables` |
| `outage` | VictoriaLogs mati 75 detik, 50 baris per detik | 4.750 dari 4.750 baris, agent tetap tersambung |
| `backpressure` | sama, dengan antrean `gosentra` hanya 128 KiB, 10 baris per detik | 1.200 dari 1.200 baris; agent terputus sekali dan tersambung lagi sendiri |
| `freeze` | `gosentra` dibekukan 75 detik, lalu di-restart selagi baris ditulis | 850 dari 850 dan 300 dari 300 baris |
| `offline` | agent dibekukan, lalu dimatikan paksa dan hitungan pesannya dimundurkan | `disconnected` sesudah 37 detik, `active` lagi sesudah 10 detik; agent dengan hitungan lama tersambung sendiri; 200 dari 200 dan 50 dari 50 baris |

## Yang belum diverifikasi

- **CT Proxmox.** Batas memori dan CPU di LXC, unit systemd, dan `MemoryMax` di CT unprivileged belum pernah dijalankan.
- **Banyak agent asli sekaligus.** Agent simulasi memakai kode protokol yang sama dengan server, jadi kesalahan yang sama di kedua sisi tidak akan terlihat di uji beban; itu dijaga oleh skenario dengan agent asli. Semua agent simulasi juga datang dari satu alamat.
- **BunkerWeb, Cloudflare, dan FortiGate sungguhan.** Format log dan nama setting BunkerWeb diambil dari dokumentasinya.
- **Database GeoIP sungguhan.** Pencarian GeoIP aktif selama uji beban, tetapi alamat uji tidak ada di database uji, jadi tidak satu pun baris mendapat negara. Biaya pencarian yang berhasil, dan cache dari database sungguhan yang jauh lebih besar, belum terukur.
- **Waktu dan data panjang.** Jalan terlama 10 menit. Pencarian selagi beban berjalan, 30 hari data, dan pemakaian disk belum diuji.
- **CrowdSec bersama-sama.** Uji beban hanya memuat `gosentra` dan VictoriaLogs.
- **Agent lain.** Hanya 4.14.12 di Debian 12. TLS 1.2 baru diuji dengan client uji.
- **CI di GitHub** belum pernah jalan; pemeriksaan yang sama lulus di container dev.
- Protokol: `checksum_fail`, `ar.conf`, pencabutan blokir otomatis, `merged.mg`, dan `#ping` dengan agent asli.

## Batas yang diketahui

Tidak satu pun menghalangi fase 2. Dicatat supaya tidak mengejutkan.

**Baris yang bisa hilang**

- Agent sendiri kadang kehilangan satu atau dua baris saat koneksinya putus (satu baris pada 10 dari 72 pembekuan). GoSentra belum menghitungnya. Lompatan pada nomor pesan bisa dijadikan metrik; diusulkan untuk fase 2.
- Bila antrean `gosentra` penuh, agent yang sudah macet lebih dari 4 detik saat jawabannya dikirim, atau yang dihentikan paling lama 26 detik sesudah jawaban terakhirnya, bisa kehilangan baris yang belum terbaca. Dalam uji khusus hanya 1.365 dari 4.000 baris sampai. Ini tercatat sebagai satu `failed` per koneksi, bukan per baris.
- `gosentra_events_dropped_total` adalah **batas bawah**. Data yang belum sempat dibaca saat koneksi diputus, key dicabut, atau batas tercapai tidak ikut dihitung.
- Baris yang ditolak VictoriaLogs selagi `gosentra` berhenti hanya muncul sebagai peringatan di log.
- Isi antrean hilang bila `gosentra` dihentikan selagi VictoriaLogs mati. Jumlahnya tercatat.
- Baris lebih dari 65.278 byte dipotong oleh agent.
- Rotasi `copytruncate` yang filenya cepat terisi lagi bisa menghilangkan awal isi barunya.
- Baris bisa tersimpan dua kali sesudah VictoriaLogs terganggu, walau itu tidak terjadi di uji ini.

**Status dan koneksi**

- Selama VictoriaLogs mati, agent yang ditahan tetap tampil `active`. Lihat `gosentra_vlogs_up` untuk penyebabnya.
- Sesudah macet lebih dari sekitar 26 detik, agent yang terus mengirim cepat baru dijawab lagi sesudah menyambung ulang sekali. Agent yang keepalive-nya diatur jauh lebih jarang dari 20 detik bisa mengalaminya terus.
- Agent yang ditahan selagi menunggu jawaban diperiksa 100 kali per detik, sehingga memakai sedikit CPU.
- `gosentra agent list` tidak menampilkan waktu pendaftaran.

**Rekaman lalu lintas.** Berlaku bagi orang yang bisa merekam jaringan server:

- Selama agent offline, rekaman dari 20.000 pesan terakhir bisa diputar ulang sekali tiap kali agent menyambung.
- Pemutaran ulang bisa menunda agent yang menyambung kembali sampai 10 detik.

**Pembacaan log**

- Access log JSON yang terpotong karena header sangat panjang disimpan tanpa field.
- `log_format` nginx buatan sendiri dengan variabel lain sebagai field keempat bertanda kutip bisa menghasilkan `forwarded_for` yang salah. Ini hanya berpengaruh di belakang proxy tepercaya.
- Baris nginx error sepanjang 2.000 byte atau lebih disimpan tanpa IP dan request, karena nginx memotongnya dan sisanya bisa palsu.
- Log tanpa zona waktu (Laravel bawaan, nginx error, syslog lama) memakai waktu terima.

## Sisa pekerjaan per fase

| Fase | Isi |
|---|---|
| 2 | Dashboard, login, halaman server dan log, live tail, alur Tambah Agent. API spike tanpa autentikasi dihapus. Usulan: metrik untuk baris yang hilang di sisi agent |
| 3 | Rule, alert, notifikasi. Baris nginx error dan Laravel tidak boleh menjadi satu-satunya dasar blokir |
| 4 | CrowdSec dan `install.sh`; memori CrowdSec yang sudah berisi data |
| 5 | Blokir manual lewat Cloudflare dan FortiGate; kepercayaan pada header Cloudflare per situs |
| 6 | FIM, inventory, dan konfigurasi agent dari pusat, termasuk menyimpan data yang sekarang hanya dihitung. Sampai saat itu, file log yang dibaca diatur di `ossec.conf` tiap server |
| 7 | TLS untuk dashboard, backup, uji beban di CT Proxmox 2 vCPU / 2 GB, pilot |

Status tiap butir dari fase 0 ada di [laporan gerbang fase 0](fase-0-gate.md#hal-yang-harus-ditangani-mulai-fase-1).
