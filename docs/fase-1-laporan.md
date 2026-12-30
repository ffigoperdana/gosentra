# Laporan fase 1: ingest dan penyimpanan

Tanggal: 30 Desember 2026.

## Kesimpulan

**Ketiga kriteria fase 1 lulus.** Agent Wazuh asli mendaftar dengan token sekali pakai, log nginx dan Laravel-nya tersimpan di VictoriaLogs dengan field yang terbaca, dan agent yang mati terlihat `disconnected`. Pada 500 baris per detik selama 10 menit, 300.000 dari 300.000 baris tersimpan tanpa satu pun terbuang. Memori `gosentra` paling tinggi 9,6 MiB dari batas 256 MiB.

Yang belum dibuktikan: semua ini berjalan di Docker Desktop di mesin dev, bukan di CT Proxmox. Uji beban memakai 50 agent **simulasi**; agent asli hanya diuji satu per skenario. Belum ada dashboard, login, alert, atau blokir.

Sebelum dipasang di server, baca bagian berikut. Butir 1 paling penting: agent bawaan membuang baris log bila lebih dari sekitar 1.000 baris datang sekaligus, juga tanpa gangguan apa pun. Satu baris pengaturan di server yang ramai menampung lonjakan sampai sekitar 5.000 baris. Cara memasang dari nol ada di [deploy/agent](../deploy/agent/README.md).

## Yang perlu kamu ketahui atau putuskan

### 1. Agent membuang baris saat log datang terlalu cepat (perlu keputusan)

Di plan tertulis bahwa agent akan "ditahan" bila server penuh, seolah tidak ada yang hilang. Itu salah. Agent bawaan terus membaca file log dan **membuang sendiri** baris yang tidak muat, **juga saat tersambung dan tidak ada gangguan**. Scan atau serangan ke host BunkerWeb adalah lonjakan seperti itu, jadi yang hilang justru baris yang paling ingin kamu lihat. File aslinya di server tetap utuh; yang hilang salinannya di GoSentra.

| Batas bawaan di agent | Mulai membuang bila | Cara melihatnya |
|---|---|---|
| Pembaca log menahan 1024 baris | lebih dari sekitar 1.000 baris datang sekaligus, atau agent tidak bisa mengirim | **Tidak terlihat di GoSentra.** Lihat `drops` di server itu |
| `client_buffer` menahan 5000 baris dan mengirim paling cepat 500 per detik | lebih dari 500 baris per detik terus-menerus | Cari `location:="wazuh-agent" "Agent buffer"` di GoSentra. Selama batas pertama masih bawaan, sebagian besar tetap hanya terlihat di `drops` |

Contoh dengan agent asli yang tersambung (diukur): dari 4.000 baris sekaligus hanya 1.491 sampai 1.795 tersimpan. Dengan batas pertama dinaikkan, semuanya tersimpan. Angka lainnya ada di [Agent asli saat log melonjak](#agent-asli-saat-log-melonjak).

**Selama gangguan** batas yang sama berlaku. Kalau `gosentra`, CT-nya, atau jaringannya mati, 1024 baris itu habis dalam 10 detik pada 100 baris per detik (dihitung). Kalau hanya VictoriaLogs yang mati, `gosentra` menahan dulu; lihat [Saat VictoriaLogs mati](#saat-victorialogs-mati).

Untuk memeriksa satu server, jalankan ini di sana. `global` dihitung sejak agent start, `interval` sejak semenit terakhir. Angka selain 0 adalah baris yang hilang:

```
sudo grep -E '"(global|interval|location|drops)"' /var/ossec/var/run/wazuh-logcollector.state
```

Pilihanmu, per server. Sesudah mengubah salah satunya, restart `wazuh-agent`:

- **Server sepi: biarkan bawaan.** Restart biasa pun aman: 300 dari 300 baris sampai pada 10 baris per detik (diukur).
- **Setiap server yang ramai, mulai dari host BunkerWeb: naikkan antrean pembaca log (dianjurkan).** Di `/var/ossec/etc/local_internal_options.conf`:

  ```
  logcollector.queue_size=100000
  ```

  Ini cukup untuk lonjakan sampai sekitar 5.000 baris, dan kehilangan di atas itu terlihat di GoSentra. Biayanya memori begitu antreannya terisi: pembaca log naik dari 7 MiB menjadi 27 sampai 47 MiB (diukur dengan baris 100 dan 300 byte), dan tidak segera turun lagi (masih 23 MiB sesudah 250 detik).
- **Tahan juga lonjakan yang lebih besar dan gangguan yang lebih lama.** Untuk ini pengaturan di atas saja tidak cukup: dari 100.000 baris yang ditahan selama gangguan hanya sekitar 5.300 sampai. Ganti juga `<queue_size>5000</queue_size>` di blok `<client_buffer>` pada `/var/ossec/etc/ossec.conf` menjadi `<queue_size>100000</queue_size>`. Dengan keduanya, 90.000 dari 90.000 baris sampai, dan `wazuh-agentd` memakai sampai 21 MiB (biasanya 8 sampai 10).
  - *Risiko:* selagi agent mengirim simpanannya, koneksi bisa sesekali putus dan menyambung lagi, dan tiap kali bisa hilang satu atau dua baris. Lihat [Status dan koneksi](#batas-yang-diketahui).
  - *Jangan di semua server:* 50 agent yang bersamaan mengirim simpanannya melebihi kemampuan GoSentra, sekitar 10.000 baris per detik dari semua server bersama (diukur).
- **Longgarkan lajunya**, hanya di server yang terus-menerus di atas 500 baris per detik; antrean sebesar apa pun lalu tetap penuh. Di blok yang sama, naikkan `<events_per_second>`, paling tinggi 1000 (di atas itu agent tidak mau start). Kalau masih kurang, ganti `<disabled>no</disabled>` menjadi `<disabled>yes</disabled>`: sekitar 1.800 baris per detik (diukur). Server ini lalu memakai porsi lebih besar dari kemampuan sekitar 10.000 baris per detik yang dibagi semua server, dan risiko koneksi putus di atas selalu berlaku.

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

Kalau koneksi putus sesudah token diterima, token itu sudah terpakai. Buat token baru dan isikan lagi seperti di [langkah 3](../deploy/agent/README.md#3-beri-token). Bila nama agent sudah terdaftar, ikuti [Beri key baru](../deploy/agent/README.md#beri-key-baru).

### 7. Sesudah memulihkan snapshot VM, buat key baru

Server yang dipulihkan dari snapshot lama ditolak GoSentra bila hitungan pesannya mundur lebih dari 20.000, karena tampak seperti rekaman yang diputar ulang. Ada dua jalan keluar:

- **Dianjurkan:** ikuti [Beri key baru](../deploy/agent/README.md#beri-key-baru). Membuat token saja tidak cukup: selama key lama masih ada di server itu, agent terus memakainya. Langkah yang sama berlaku bila key bocor.
- `sudo -u gosentra gosentra agent reset-counter --data-dir /var/lib/gosentra <nama>` lebih cepat, tetapi selama izin itu berlaku orang yang pernah merekam lalu lintas agent bisa memutarnya ulang. Pakai hanya bila lalu lintasnya pasti tidak pernah terekam.

### 8. Server Alpine: login SSH di log bisa dipalsukan

Syslog bawaan BusyBox (Alpine) memotong baris di 256 byte, sehingga alamat di baris `sshd` bisa dikarang client. Server dengan rsyslog atau journald tidak terkena.

### 9. Simpan salinan master key, terpisah dari backup database

`/etc/gosentra/master.key` mengenkripsi key semua agent. Kalau disimpan bersama backup database, siapa pun yang mendapat backup itu bisa menyamar sebagai agent.

Backup terjadwal baru ada di fase 7. Sampai saat itu, hentikan `gosentra` dulu, lalu salin semua file `/var/lib/gosentra/gosentra.db*`. Menyalin `gosentra.db` saja selagi berjalan bisa menghasilkan backup yang hampir kosong: data terbaru masih di file `-wal` (di satu uji, 4 KiB berbanding 121 KiB).

Kalau master key hilang, semua agent harus didaftarkan ulang, dan `gosentra` menolak master key baru selama database lama masih ada (`the master key does not belong to this database`). Jalan keluarnya, dicoba sekali di container: buat master key baru seperti di komentar [gosentra.service](../deploy/systemd/gosentra.service), pindahkan database lama, lalu [beri setiap agent key baru](../deploy/agent/README.md#beri-key-baru). Log yang sudah tersimpan tidak terpengaruh.

```
sudo systemctl stop gosentra
sudo mkdir -m 0700 /root/gosentra-lama
sudo sh -c 'mv /var/lib/gosentra/gosentra.db* /root/gosentra-lama/'
sudo systemctl start gosentra
```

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

Jalan ini memakai commit `93a78ec`. Sesudahnya, di commit `ba9a5b8`, pemeriksaannya diperketat: baris ganda dan baris yang terlambat dikirim sekarang membuat uji gagal, dan field `src_ip` serta `status_code` ikut diperiksa. Jalan 10 menit tidak diulang, karena yang dikirim dan pengaturan servernya tidak berubah. Pada jalan itu tidak ada baris ganda, dan keterlambatan terbesar 0,007 detik. Jalan satu menit dengan pemeriksaan yang baru lulus: 30.000 dari 30.000 baris.

Uji ini terbukti bisa gagal:

- `gosentra` sengaja diubah supaya diam-diam membuang satu dari 30.000 baris: `FAIL stored: 29999 unique lines of 30000, 1 missing` dan `missing: 12345`.
- Generatornya sengaja diubah supaya mengirim satu baris dua kali: `FAIL duplicates: 1, 0 failed requests to VictoriaLogs`. Bila VictoriaLogs sempat gagal menjawab, baris ganda hanya dicatat, karena `gosentra` memang harus mengirim ulang.
- Laju yang tidak sanggup dikirim generatornya, dan batas waktu yang terlewati.

## Memori dan CPU

Pada setiap jalan di tabel ini semua baris agent simulasi tersimpan dan tidak ada yang ganda. CPU dihitung terhadap satu CPU; tersedia dua.

Pada jalan yang bertanda \*, agent asli dengan pengaturan bawaan **akan** kehilangan baris:

- 1 agent dengan 1.000 baris per detik atau lebih: jalan ini menunjukkan berapa yang bisa diterima `gosentra` dari satu koneksi, bukan yang dikirim agent asli. Agent bawaan mengirim paling cepat 500 per detik dan membuang selebihnya.
- Dua lainnya: agent simulasi menyimpan semua yang belum terkirim dan mengirim ulang baris yang terpotong, agent asli tidak.

| Jalan | Baris | `gosentra`: puncak memori | `gosentra`: CPU | VictoriaLogs: puncak memori | VictoriaLogs: CPU |
|---|---|---|---|---|---|
| 50 agent, 500/detik, 10 menit | 300.000 | 9,6 MiB | 12,8% | 84,5 MiB | 1,4% |
| 50 agent, 500/detik, 3 menit, VictoriaLogs mati 61 detik | 90.000 | 31,9 MiB | 12,4% | 60,8 MiB | 1,0% |
| 1 agent, 100/detik, 3 menit, VictoriaLogs mati 61 detik | 18.000 | 20,8 MiB | 3,6% | 64,2 MiB | 0,5% |
| 1 agent, 500/detik, 3 menit, VictoriaLogs mati 61 detik \* | 90.000 | 9,8 MiB | 6,4% | 93,6 MiB | 0,9% |
| 1 agent, 1.000/detik, 2 menit \* | 120.000 | 5,6 MiB | 11,1% | 99,2 MiB | 1,4% |
| 1 agent, 5.000/detik, 2 menit \* | 600.000 | 5,2 MiB | 46,4% | 144,0 MiB | 5,0% |
| 1 agent, secepat mungkin (18.573/detik) \* | 2.400.000 | 6,7 MiB | 113,7% | 285,8 MiB | 14,8% |
| 50 agent, melebihi kemampuan (10.149/detik tercapai) \* | 1.500.000 | 42,5 MiB | 128,8% | 188,3 MiB | 10,8% |

Cara membacanya:

- **Puncak memori** adalah hitungan cgroup, sama dengan yang dibatasi container. Ia termasuk cache file, tetapi tidak termasuk file yang cache-nya sudah dihitung di tempat lain. Karena itu memori proses menurut `gosentra` sendiri bisa sedikit lebih besar: paling tinggi 12,7 MiB pada jalan 10 menit.
- **CPU** diukur di mesin dev dengan prosesor baru. Di server Proxmox yang prosesornya lebih lambat, persentasenya akan lebih besar.
- **Memori VictoriaLogs** tidak bisa diperkirakan dari tabel ini: 120.000 baris memuncak di 99,2 MiB, 300.000 baris di 84,5 MiB. Jalan terlama hanya 10 menit; ini tidak mengatakan apa-apa tentang 30 hari data.
- **Jalan yang gagal.** `load.ps1` melaporkan tiga jalan sebagai gagal; ketiganya bukan kriteria. Dua yang terakhir sengaja meminta laju yang tidak tercapai (20.000 dan 25.000). Pada 1 agent dengan 500 per detik, satu baris terpotong karena agent memutus koneksi.
- **Asal angka.** Kedua jalan 1 agent dengan VictoriaLogs mati dan jalan terakhir memakai commit `ba9a5b8`. Yang lain memakai `93a78ec`. Kode `gosentra` di keduanya sama.

### Agent asli saat log melonjak

Satu agent asli 4.14.12 dengan konfigurasi bawaan, tersambung, GoSentra dan VictoriaLogs berjalan normal. Tiap jalan menambahkan baris nginx bernomor (95 sampai 97 byte) ke satu file log, lalu nomor yang tersimpan di VictoriaLogs dihitung sesudah tidak bertambah selama 8 detik. "Sekaligus" berarti ditulis dalam satu kali tulis; yang per detik ditulis rata tiap 0,1 detik. Semua angka adalah baris yang **tersimpan**:

| Yang ditulis | Bawaan | Hanya `logcollector.queue_size=100000` | Ditambah `client_buffer` 100000 |
|---|---|---|---|
| 900 sekaligus | 900 | | |
| 1.500 sekaligus | 1.123 sampai 1.215 (4 kali) | | |
| 2.000 sekaligus | 1.268 dan 1.269 | | |
| 4.000 sekaligus | 1.491 sampai 1.795 (5 kali) | 4.000 (3 kali) | |
| 5.000 sekaligus | | 5.000 | |
| 8.000 sekaligus | | 5.027 dan 5.031 | 8.000 |
| 450 per detik, 10 detik | 4.500 dari 4.500 | | |
| 600 per detik, 10 detik | 5.730 dari 6.000 | | |
| 800 per detik, 5 detik | 3.484 dari 4.000 | | |
| 1.000 per detik, 40 detik | 23.531 dan 23.720 dari 40.000 | 23.517 dari 40.000 | 40.000 dari 40.000 |

- Tanpa keterangan jumlah, angka itu dari satu jalan. Angkanya berasal dari dua pengukuran terpisah, dan keduanya cocok pada baris yang diukur dua kali. Baris 900 sekaligus serta 450, 600, dan 800 per detik hanya diukur sekali.
- `drops` tepat: pada delapan lonjakan berturut-turut, 19.400 baris ditulis, 10.482 tersimpan, dan `drops` naik 8.918. `ossec.log` hanya memperingatkan sekali, walau antreannya penuh tujuh kali. Penghitung di GoSentra tetap 0.
- Yang dibuang `client_buffer` tidak masuk `drops`. Agent melaporkannya sebagai pesan `Agent buffer`, tanpa jumlah.
- Penyebab yang paling mungkin: pembaca log membaca file tiap 2 detik, jadi baris selama 2 detik masuk ke antrean sekaligus. Ini tidak dibuktikan.

### Saat VictoriaLogs mati

Dengan agent bawaan, antreannya penuh kira-kira sesudah waktu di bawah ini. Sesudah itu masih ada 1024 baris di tiap agent, lalu baris mulai hilang:

| Yang mati | Yang penuh | Sesudah |
|---|---|---|
| Hanya VictoriaLogs, beban tersebar di banyak server | antrean 32 MiB di `gosentra` | sekitar 1 menit pada 500 baris per detik dari semua server bersama (diukur) |
| Hanya VictoriaLogs, satu server yang ramai | 4 MiB dari antrean itu, jatah satu agent | sekitar 45 detik pada 100 baris per detik, 9 detik pada 500, 4 detik pada 1.000 (dihitung untuk baris 420 byte) |
| `gosentra`, CT-nya, atau jaringannya | tidak ada penahan di `gosentra` | langsung ke 1024 baris di agent: 100 detik pada 10 baris per detik, 10 detik pada 100 (dihitung) |

Diukur masing-masing sekali, dengan agent simulasi dan VictoriaLogs mati 61 detik (`.\scripts\load.ps1 -Minutes 3 -Outage`; untuk satu agent ditambah `-Agents 1 -Rate 100` atau `-Rate 500`):

| Beban | Hasil | Baris tersimpan | Antrean terisi | Menunggu di satu agent | Agent terputus |
|---|---|---|---|---|---|
| 50 agent, bersama 500 baris per detik | lulus | 90.000 dari 90.000 | 29,6 dari 32 MiB | paling banyak 1 baris (disimpulkan) | tidak |
| 1 agent, 100 baris per detik | lulus | 18.000 dari 18.000 | 4,0 dari 4 MiB | paling banyak 1 baris | tidak |
| 1 agent, 500 baris per detik | gagal | 90.000 dari 90.000 | 4,0 dari 4 MiB | sampai 22.749 baris | sekali |

- **50 agent:** jalan ini belum mencetak jumlah baris yang menunggu. Angkanya disimpulkan dari keterlambatan terbesar, 0,005 detik, sedangkan baris satu agent berjarak 0,1 detik. Ketinggalan VictoriaLogs terkejar 6 detik sesudah hidup lagi.
- **1 agent, 100 baris per detik:** jatahnya penuh, tetapi agent belum sampai menahan baris. Sisanya mestinya tertahan di buffer jaringan. Jangan mengandalkan itu, karena besarnya bisa lain di servermu.
- **1 agent, 500 baris per detik:** sekitar 20 detik sesudah VictoriaLogs mati, agent tidak bisa mengirim lagi. Tiga puluh detik kemudian ia memutus koneksi, dan satu baris terpotong; karena itu uji ini gagal. Agent asli menahan 1024 baris. Andaikan 5000 tempat di `client_buffer` juga sempat terisi, sedikitnya sekitar 16.700 dari 22.749 baris itu akan hilang (dihitung).

### Satu agent yang sangat cepat

GoSentra menahan jawaban ke agent selama masih ada kiriman yang belum terbaca. Ia menahannya paling lama sekitar 4 detik, tetapi hanya bila jawaban sebelumnya belum lebih dari 26 detik yang lalu. Kalau sudah lebih, ia menunggu sampai semua kiriman terbaca, dan itu bisa jauh lebih lama (lihat bagian berikutnya). Kekhawatirannya: agent yang mengirim tanpa jeda tidak pernah dijawab, lalu memutus koneksi sesudah 60 detik. Itu tidak terjadi selama `gosentra` sanggup mengikuti. Pada 1.000 baris per detik jawaban datang dalam 0,1 detik. Pada 5.000 dan 18.573 baris per detik penahanan itu benar-benar terjadi, dan jawaban terlama datang sesudah 4,0 dan 4,5 detik. Semua keepalive dijawab dan koneksi tidak pernah putus. Agent asli baru bisa mengirim secepat ini bila batas lajunya dilonggarkan, lihat [butir 1](#1-agent-membuang-baris-saat-log-datang-terlalu-cepat-perlu-keputusan).

### Di atas kemampuannya

Dengan 50 agent, batasnya sekitar 10.000 baris per detik, 20 kali target. Jalan ini meminta 25.000 baris per detik selama satu menit, yaitu 500 per agent. Jawaban terlambat sampai 44,9 detik, dan setiap agent memutus koneksi kira-kira semenit sekali (100 kali dalam jalan itu).

**Agent asli akan kehilangan banyak baris di sini.** Semua 1.500.000 baris tersimpan hanya karena agent simulasi menyimpan semua yang belum terkirim, tanpa batas, dan mengirim ulang 63 baris yang terpotong:

- Di satu agent simulasi menunggu sampai 16.901 baris (diukur). Agent asli menahan 1024 baris dan membuang selebihnya. Andaikan 5000 tempat di `client_buffer` juga terpakai, sedikitnya sekitar 11.000 dari 30.000 baris agent itu hilang (dihitung).
- Tiap kali koneksinya putus, agent asli juga bisa kehilangan satu atau dua baris.

GoSentra tidak tahu berapa baris yang dibuang agent: pembaca log tidak melapor sama sekali, dan pesan `Agent buffer` tidak menyebut jumlah. Jadi hasil "semua tersimpan" di uji beban hanya berlaku untuk bagian `gosentra`. `load.ps1` sekarang mencetak berapa baris yang menunggu di satu agent, dan memberi catatan bila lebih dari 1024 atau bila satu agent diminta mengirim lebih dari 500 baris per detik.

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

- **CT Proxmox.** Batas memori dan CPU di LXC, dan `MemoryMax` di CT unprivileged, belum pernah dijalankan. Unit systemd baru dijalankan di container Debian 12 di mesin dev.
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

- Agent sendiri kadang kehilangan satu atau dua baris saat koneksinya putus (satu baris pada 10 dari 72 pembekuan). GoSentra belum menghitungnya. Lompatan pada nomor pesan hanya akan menunjukkan baris ini, bukan yang dibuang di [butir 1](#1-agent-membuang-baris-saat-log-datang-terlalu-cepat-perlu-keputusan): baris itu dibuang sebelum diberi nomor (diukur: dari 4.000 baris 1.491 tersimpan, dan nomornya naik 1.492).
- Bila antrean `gosentra` penuh, agent yang sudah macet lebih dari 4 detik saat jawabannya dikirim, atau yang dihentikan paling lama 26 detik sesudah jawaban terakhirnya, bisa kehilangan baris yang belum terbaca. Dalam uji khusus hanya 1.365 dari 4.000 baris sampai. Ini tercatat sebagai satu `failed` per koneksi, bukan per baris.
- `gosentra_events_dropped_total` adalah **batas bawah**. Data yang belum sempat dibaca saat koneksi diputus, key dicabut, atau batas tercapai tidak ikut dihitung.
- Baris yang ditolak VictoriaLogs selagi `gosentra` berhenti hanya muncul sebagai peringatan di log.
- Isi antrean hilang bila `gosentra` dihentikan selagi VictoriaLogs mati. Jumlahnya tercatat.
- Baris lebih dari 65.278 byte dipotong oleh agent.
- Rotasi `copytruncate` yang filenya cepat terisi lagi bisa menghilangkan awal isi barunya.
- Baris bisa tersimpan dua kali sesudah VictoriaLogs terganggu, walau itu tidak terjadi di uji ini.

**Status dan koneksi**

- Selama VictoriaLogs mati, agent yang ditahan tetap tampil `active`. Lihat `gosentra_vlogs_up` untuk penyebabnya, tetapi angka itu hanya berubah saat ada baris yang dikirim: 0 sesudah `gosentra` start sampai baris pertama tersimpan, dan tetap 1 bila VictoriaLogs mati selagi tidak ada baris masuk.
- Sesudah macet lebih dari sekitar 26 detik, agent yang terus mengirim cepat baru dijawab lagi sesudah menyambung ulang sekali. Agent yang keepalive-nya diatur jauh lebih jarang dari 20 detik bisa mengalaminya terus. Yang paling mungkin mengalaminya adalah agent dengan `client_buffer` yang dinaikkan atau dimatikan, karena ia mengirim tanpa jeda; lihat pilihan di [butir 1](#1-agent-membuang-baris-saat-log-datang-terlalu-cepat-perlu-keputusan).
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
| 2 | Dashboard, login, halaman server dan log, live tail, alur Tambah Agent. API spike tanpa autentikasi dihapus. Usulan: peringatan dari pesan `Agent buffer` milik agent, dan mencari cara membaca `drops` dari pembaca log |
| 3 | Rule, alert, notifikasi. Baris nginx error dan Laravel tidak boleh menjadi satu-satunya dasar blokir |
| 4 | CrowdSec dan `install.sh`; memori CrowdSec yang sudah berisi data |
| 5 | Blokir manual lewat Cloudflare dan FortiGate; kepercayaan pada header Cloudflare per situs |
| 6 | FIM, inventory, dan konfigurasi agent dari pusat, termasuk menyimpan data yang sekarang hanya dihitung. Sampai saat itu, file log yang dibaca diatur di `ossec.conf` tiap server |
| 7 | TLS untuk dashboard, backup, uji beban di CT Proxmox 2 vCPU / 2 GB, pilot |

Keputusan yang diambil selama fase ini tanpa bertanya, dan sisa kecil yang ditunda, ada di [fase-1-keputusan.md](fase-1-keputusan.md).

Status tiap butir dari fase 0 ada di [laporan gerbang fase 0](fase-0-gate.md#hal-yang-harus-ditangani-mulai-fase-1).
