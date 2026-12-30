# Protokol Wazuh agent 4.14 (sisi manager)

Sumber dokumen ini adalah Lampiran A di `docs/DESIGN.md` (tag `v4.14.12`). Implementasi GoSentra ditulis dari dokumen ini, **bukan** dari kode Wazuh: kode `wazuh/wazuh` dan `wazuh/wazuh-qa` berlisensi GPLv2 dan tidak boleh disalin atau diterjemahkan. Tautan sumber di bawah hanya rujukan asal fakta.

Kolom "Terverifikasi ke agent asli?" berisi hasil uji ke paket `wazuh-agent` 4.14.12-1 (Debian 12) pada 29 Desember 2026, lewat `scripts/e2e.ps1` dan sesi manual dengan container yang sama. "ya, fase 0" berarti teramati langsung; "ya, fase 1" juga, dengan paket yang sama pada 29–30 Desember 2026; "belum" berarti tidak teramati, bukan berarti salah.

Cakupan: hanya TCP + AES. UDP dan Blowfish tidak dibuat.

## 1. Enrollment

Port 1515/tcp, TLS 1.2+. Secara default agent tidak memverifikasi sertifikat server.

```
minta : [OSSEC PASS: <pw> ]OSSEC A:'<nama>'[ V:'v4.14.12'][ G:'g1,g2'][ IP:'<ip>'][ K:'<sha1>']\n
balas : OSSEC K:'<id> <nama> <ip> <key>'
gagal : ERROR: <alasan>. Unable to add agent
```

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Transport TLS 1.2+ di 1515/tcp; agent tidak memverifikasi sertifikat secara default | ya, fase 0, dengan TLS 1.3; TLS 1.2 belum diuji |
| Bentuk request dan urutan field | ya, fase 0. Agent dengan konfigurasi bawaan dan tanpa key hanya mengirim `PASS`, `A:`, dan `V:`. `G:` dan `IP:` muncul saat `agent-auth` dijalankan dengan `-G` dan `-I`; `K:` (40 hex) muncul saat agent sudah punya key |
| Bentuk balasan berhasil dan gagal | ya, fase 0. Newline di akhir balasan tidak diperlukan; alasan gagal muncul di log agent |
| `id` berupa digit (format `%03d`) | ya, fase 0 |
| `nama` 2–128 karakter `[A-Za-z0-9._-]` | belum; hanya nama biasa seperti `e2e-agent` yang diuji |
| `key` 64 karakter hex acak | ya, fase 0 |

Perilaku agent yang teramati:

- Setelah menerima key, agent menunggu 20 detik sebelum menyambung ke 1514.
- Bila key-nya tidak lagi dikenal manager (koneksi ditutup tanpa balasan), agent mencoba lagi tiap 10 detik, lalu meminta key baru sesudah lima kali gagal.

Sumber: [src/os_auth/main-server.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/os_auth/main-server.c), [src/shared/enrollment_op.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/shared/enrollment_op.c)

## 2. Pesan aman

Port 1514/tcp.

```
frame  : <u32 little-endian N><N byte pesan>     N <= 65536
masuk  : ["!"<id>"!"]"#AES:"<ct>                 (agent ke manager)
keluar : "#AES:"<ct>                             (manager ke agent)
ping   : "#ping" dibalas "#pong"

ct     = AES-256-CBC(key = 32 byte ASCII pertama K, IV = "FEDCBA0987654321", PKCS#7) atas P
P      = "!" x (1..8) || zlib(B)                 panjang P kelipatan 8
B      = md5hex(R) || R
R      = <acak %05hu><global %010u>":"<local %04u>":"<payload>
K      = md5hex(raw_key) || 15 karakter pertama md5hex( md5hex(nama) || md5hex(id) )
```

`raw_key` adalah key 64 hex dari enrollment. Semua hex huruf kecil.

Prefix pada baris `masuk` ditulis opsional, tetapi `gosentra` mewajibkannya (koneksi yang pesan pertamanya, selain `#ping`, tidak membawa `!<id>!` ditutup), dan itu aman karena enrollment selalu menjawab dengan IP `any`, yang membuat agent mengirim prefix tersebut.

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Framing `u32` little-endian, N paling besar 65536 | ya, fase 0, untuk framing; batas N belum diuji |
| Prefix `!<id>!` hanya pada pesan masuk | ya, fase 0 |
| `#ping` dibalas `#pong` | belum; ping tidak dicatat di log maupun dump, jadi tidak diketahui apakah agent mengirimnya |
| Turunan key `K` | ya, fase 0 |
| Susunan `R`, `B`, `P`, dan AES-256-CBC dengan IV statis | ya, fase 0, dua arah |
| Akhir payload dari agent | ya, fase 0, pada semua pesan yang direkam. Tidak ada NUL. Baris keepalive, termasuk yang terakhir, diakhiri newline; event, pesan rsync, startup, dan shutdown tidak |
| Agent memeriksa counter pesan dari manager | tidak, pada konfigurasi bawaan (`remoted.verify_msg_id=0`; fase 1). Counter yang dimulai dari detik unix diterima, juga setelah manager restart |
| Agent yang counternya mundur tetap mengirim dengan counter lama itu | ya, fase 1: agent dihentikan paksa, `queue/rids` dikembalikan ke salinan lama, lalu dinyalakan lagi |

Counter agent mulai dari `global` 0; `local` naik satu per pesan sampai 9997, lalu `global` naik satu dan `local` mulai lagi dari 1 (fase 1: pada 4 dari 4 agent, dua baris log yang berurutan membawa 9997 dan 1). Keduanya berlanjut saat agent menyambung ulang.

Menurut sumber (dibaca, belum diuji), agent menulis counter itu ke disk tanpa fsync, dan beberapa thread bisa mengirim pesan N+1 sebelum N. Karena itu GoSentra memberi toleransi mundur dan jendela kecil untuk pesan yang tertukar.

Sumber: [src/os_crypto/shared/msgs.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/os_crypto/shared/msgs.c), [src/os_crypto/shared/keys.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/os_crypto/shared/keys.c), [src/remoted/secure.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/secure.c)

### Vektor turunan spec

Vektor ini diturunkan dari spec di atas, bukan ditangkap dari agent asli. Keduanya sintetis.

Turunan key:

```
client.keys : 001 web01 any 6dc6a55a3a1ea0cf02f4d44c2bbe2b0e1c5b2b6ad7b4d3a3a8f3f6b4b6a1c9d2
K           : e5a65c0c12243495e57db58c87e43c0355ca7fce424e2b9
key AES     : e5a65c0c12243495e57db58c87e43c03   (32 byte ASCII pertama K)
```

Pesan masuk lengkap (122 byte, tanpa prefix panjang frame), ditulis dalam hex:

```
2130303121234145533aa5f19cf58686a36863bb625aa4107237f257e356ca1d736963fa2951aa3332b15588
ea4f1bc97fb4d0fafd94c244c132836b716e3b158a6cf4e8d0c32b8c7954160c093d1a6314fe9c48a3a4fb703cd4037e
3c4b4913b9608caebf3701adcea99ddde418082c11d8aeb0fc642530690c
```

Isinya: id `001`, acak `12345`, global `1`, local `1`, payload `#!-agent startup {"version":"v4.14.12"}`, memakai key di atas.

| Vektor | Terverifikasi ke agent asli? |
|---|---|
| Turunan key | tidak langsung: vektornya sintetis. Turunan yang sama terbukti pada agent asli |
| Frame startup | tidak langsung, sama seperti di atas |

Pesan yang direkam dari agent asli ada di `crates/gosentra-proto/tests/fixtures/real-agent/`.

## 3. Control

Payload berawalan `#!-`.

Dari agent:

| Pesan | Isi | Balasan manager |
|---|---|---|
| `#!-agent startup {"version":"v4.14.12"}` | agent baru tersambung | `#!-agent ack ` (ada spasi di akhir) |
| keepalive | `uname`, versi, md5 `merged.mg`, IP | `#!-agent ack ` |
| `#!-agent shutdown ` (ada spasi di akhir) | agent berhenti | tidak ditetapkan di sumber |

Dari manager:

| Pesan | Kegunaan |
|---|---|
| `#!-up file <md5> merged.mg\n`, potongan isi, `#!-close file` | push konfigurasi terpusat |
| `#!-req <counter> <target> <payload>` | permintaan ke komponen agent |
| `#!-force_reconnect` | paksa agent menyambung ulang |
| `#!-execd <json>` | active response (bagian 6) |

Push `merged.mg`: baris pembuka `#!-up file <md5> merged.mg` diakhiri newline, lalu isi file dikirim dalam potongan paling besar 900 byte, ditutup `#!-close file`. `merged.mg` memuat `ar.conf` dan `agent.conf`. Setiap perubahan bundle membuat agent restart, jadi isinya harus deterministik.

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Startup dibalas ack dengan spasi di akhir | ya, fase 0 |
| Setiap keepalive dibalas ack | ya, fase 0. Keepalive datang tiap 20 detik (`notify_time` bawaan) |
| Isi keepalive: `uname`, versi, md5 `merged.mg`, IP | ya, fase 0, kecuali md5: tanpa konfigurasi terpusat barisnya `x merged.mg` |
| `#!-agent shutdown ` | ya, fase 0 |
| Framing push `merged.mg` (potongan paling besar 900 byte) | belum |
| `#!-req` dan `#!-force_reconnect` | belum |

Pada sambungan pertama, keepalive pertama baru datang 20 detik setelah startup. Saat menyambung ulang, agent mengirimnya langsung setelah startup. Baris IP berbentuk `#"_agent_ip":<ip>`.

Sumber: [src/remoted/manager.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/manager.c), [src/client-agent/start_agent.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/client-agent/start_agent.c), [src/client-agent/notify.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/client-agent/notify.c), [src/client-agent/receiver.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/client-agent/receiver.c)

## 4. Event

Payload yang bukan control:

```
<mq>:<lokasi>:<pesan>        ":" di dalam lokasi di-escape menjadi "|:"
```

| `mq` | Sumber |
|---|---|
| `1` | logcollector |
| `8` | FIM |
| `5` | rsync (bagian 5) |
| `d` | delta syscollector |
| `p` | SCA |
| `9` | rootcheck |
| `u` | upgrade |

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Envelope `<mq>:<lokasi>:<pesan>` | ya, fase 0 |
| Escape `\|:` pada lokasi | belum |
| Nilai `mq` di tabel atas | ya, fase 0, untuk `1`, `8`, `5`, `p`, dan `9`; `d` dan `u` belum teramati |
| `lokasi` tidak selalu path file: bisa juga perintah seperti `last -n 20`, atau `wazuh-agent` | ya, fase 1 |
| `multi-line-regex` dengan `match="start" replace="no-replace"` mengirim stack trace sebagai satu event dengan newline-nya | ya, fase 1 |
| Baris log paling panjang 65.278 byte | ya, fase 1. Baris yang lebih panjang (diuji sampai 200.000 byte) dipotong di 65.278 byte dan sisanya dibuang, tidak dipecah; baris sesudahnya utuh. Agent mencatat `Large message size from file` di `ossec.log` |

`lokasi` untuk file yang dipantau logcollector (fase 1, 30 Desember 2026):

| Keadaan | `lokasi` dan akibatnya |
|---|---|
| `<location>` memakai glob, seperti `glob-*.log` | path file yang sebenarnya, bukan polanya |
| File di-rename lalu dibuat baru dengan nama lama | selalu path di konfigurasi, juga untuk baris yang sesudah rename masih ditulis ke file lama. Tidak ada baris yang hilang |
| File baru yang cocok dengan glob | baru ditemukan saat pemeriksaan berikutnya, tiap 64 detik (`logcollector.vcheck_files`), dan dibaca mulai dari akhir file. **Baris yang sudah ada di dalamnya tidak pernah dikirim**: dari tiga file yang ditulis satu baris per detik, 12, 5, dan 62 baris pertama hilang. `<only-future-events>no</only-future-events>` tidak mengubahnya (lihat di bawah) |
| File disalin lalu dikosongkan (`copytruncate`) dan langsung terisi lebih panjang dari semula | diuji sekali: agent tidak melihat bahwa file itu dikosongkan dan melanjutkan dari posisi lama, sehingga awal isi barunya hilang |

`<only-future-events>no</only-future-events>` di blok `localfile`, dibandingkan dengan agent tanpa opsi itu (diuji sekali, 30 Desember 2026):

| Keadaan | Dengan `no` | Bawaan |
|---|---|---|
| Start pertama agent, file sudah berisi 5 baris | baris lama tidak dikirim | sama |
| File baru yang cocok dengan glob (80 baris, satu per detik) | baris 1–17 hilang | baris 1–19 hilang |
| Baris yang ditulis selagi agent berhenti, ke file yang sudah dipantau | **dikirim** (3 dari 3 di tiap file) | hilang |
| File yang dibuat selagi agent berhenti | isi lamanya tidak dikirim | sama |

Jadi opsi itu berguna saat agent di-restart dan tidak membanjiri server saat start pertama; tidak ada baris yang terkirim dua kali. Untuk log harian Laravel opsi itu tidak menolong: baris pertama tiap hari, sampai 64 detik, tetap hilang.

Sumber: [src/remoted/secure.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/secure.c)

## 5. Rsync (sinkronisasi FIM dan inventory)

Baseline FIM dan inventory pertama hanya datang lewat protokol ini (`mq` = `5`).

- Agent mengirim `integrity_check_global`, `integrity_check_left`, `integrity_check_right`, `state`, dan `integrity_clear`.
- Manager **diam** berarti sudah sinkron.
- Bila tidak sinkron, manager membalas:

```
#!-<component> dbsync checksum_fail {"begin":"<awal>","end":"<akhir>","id":<id>}
#!-<component> dbsync no_data {"begin":"<awal>","end":"<akhir>","id":<id>}
```

- `begin`, `end`, dan `id` disalin dari pesan agent yang dijawab.
- `no_data` membuat agent mengirim semua baris di rentang `begin`–`end` sebagai pesan `state`.

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Jenis pesan dari agent | ya, fase 0, untuk `integrity_check_global`, `state`, dan `integrity_clear`; `integrity_check_left` dan `integrity_check_right` belum teramati |
| Diam berarti sinkron | ya, fase 0. Agent tidak mengirim baris apa pun dan mengulang `integrity_check_global` tiap interval |
| Bentuk balasan `checksum_fail` dan `no_data` | ya, fase 0, untuk `no_data`; `checksum_fail` belum |
| `no_data` memicu agent mengirim `state` untuk seluruh rentang | ya, fase 0 |

Rincian yang teramati:

- Payload berbentuk `5:<lokasi>:<json>`. Lokasinya `fim_file` untuk FIM dan `syscollector` untuk komponen inventory yang teramati; nama komponen dibaca dari field `component` di JSON (`fim_file`, `syscollector_packages`, `syscollector_processes`, dan seterusnya).
- Path file pada baris `state` FIM ada di `data.index`, bukan `data.path`. Atributnya di `data.attributes`.
- Setelah dibalas `no_data`, agent menganggap sinkronisasi masih berjalan: pemeriksaan berikutnya dilewati dan intervalnya digandakan. Dengan interval 10 detik, `integrity_check_global` FIM berikutnya baru datang 70 detik kemudian.

Sumber: [src/shared_modules/rsync/src/rsyncImplementation.cpp](https://github.com/wazuh/wazuh/blob/v4.14.12/src/shared_modules/rsync/src/rsyncImplementation.cpp)

## 6. Active response

```
#!-execd {"version":1,"origin":{"name":"gosentra","module":"wazuh-analysisd"},
          "command":"firewall-drop600","parameters":{"extra_args":[],
          "alert":{"data":{"srcip":"203.0.113.7"}}}}
```

Pesan dikirim dalam satu baris; pemenggalan di atas hanya untuk keterbacaan. Nama perintah dipetakan lewat `ar.conf`:

```
firewall-drop600 - firewall-drop - 600
```

Pencabutan otomatis setelah 600 detik diatur oleh agent.

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Bentuk JSON `#!-execd` | ya, fase 0 |
| `#!-execd` dikirim dalam satu baris | ya, fase 0 dan 1: bentuk satu baris diterima. Bentuk berbaris banyak belum diuji |
| Nama berawalan `!` menjalankan program di `active-response/bin/` tanpa `ar.conf` | ya, fase 0, dengan `!firewall-drop`: aturan `DROP` terpasang di `iptables` |
| Pemetaan nama perintah lewat `ar.conf` | belum |
| Agent mencabut sendiri setelah durasi habis | belum |

Sumber: [src/remoted/ar-forward.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/ar-forward.c), [src/os_execd/execd.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/os_execd/execd.c)

## 7. Gangguan koneksi

Diuji dengan agent 4.14.12-1 dan konfigurasi bawaannya pada 29–30 Desember 2026, kecuali yang bertanda "sumber" (dibaca dari kode `v4.14.12`, belum diuji).

| Fakta | Akibat |
|---|---|
| Tanpa ack selama 60 detik (`time-reconnect`), agent memutus koneksi (`Server unavailable. Setting lock.`), lalu menyambung lagi sendiri. | Server yang macet lebih dari semenit selalu mendapat koneksi baru di samping koneksi lama. Koneksi lama harus dikuras. |
| Data yang sudah terkirim ke koneksi lama tidak dikirim ulang. Kode fase 0, yang membuang koneksi lama, kehilangan 419 dari 900 baris saat dibekukan 90 detik. | Menutup koneksi lama tanpa mengurasnya membuang baris. |
| Agent menutup koneksi lama walau isi buffer kirimnya belum sampai. Kernel agent tetap mengirimkannya, **kecuali server menulis ke koneksi itu**: kernel agent membalas dengan reset dan membuang sisanya. Pada 2 dari 36 pembekuan hilang 257 dan 306 baris. Reset itu sendiri tidak terekam di kedua pembekuan tersebut; penyebabnya disimpulkan dari reproduksi di tingkat sesi, tanpa agent asli: dengan satu keepalive di antaranya hanya 935 dari 4000 baris yang sampai, tanpa keepalive semuanya. | GoSentra baru menjawab sesudah semua kiriman agent terbaca. Pengecualiannya: bila ack terakhir paling lama 26 detik yang lalu, jawaban ditahan paling lama 4 detik. Tanpa itu, agent yang mengirim 1000 baris per detik tidak pernah mendapat ack. Batasnya bukan 30 detik (`agent.send_timeout`), karena agent bisa sudah macet selagi ack itu ditahan. Celah yang tersisa dijelaskan di bawah tabel. |
| Di Linux, data yang sudah diterima kernel tetap bisa dibaca utuh sesudah peer menutup atau me-reset koneksi, juga sesudah `write` kita gagal (90.000 dari 90.000 byte di tiga skenario). | Kegagalan menulis tidak boleh menghentikan pembacaan. |
| Sumber: counter keluar ditulis tanpa fsync, dan beberapa thread bisa mengirim pesan N+1 sebelum N. | Lihat bagian 2. |

Jawaban GoSentra masih bisa menghapus baris yang sedang di perjalanan bila antrean event penuh, kiriman agent yang belum terbaca lebih besar dari buffer terima, dan salah satu dari ini terjadi:

- agent dihentikan atau di-restart paling lama 26 detik sesudah ack terakhirnya;
- keepalive agent sendiri lama menunggu dibaca, sehingga agent sudah macet lebih dari 4 detik sebelum ack-nya ditulis.

`gosentra_events_dropped_total{reason="failed"}` lalu naik satu, berapa pun baris yang hilang, dan log menyebut agent-nya. Bila waktu bolak-balik jaringan di atas sekitar 2 ms, pemeriksaan "semua sudah terbaca" juga bisa meleset; versi pertama ditujukan untuk jaringan privat.

### Baris yang hilang di sisi agent

Agent bawaan membuang baris yang tidak muat di antreannya, selagi offline **dan selagi tersambung**. Kesimpulan awal dari uji 29 Desember (800 dari 800 baris sampai sesudah server mati 80 detik, "agent melanjutkan dari posisi file terakhir") hanya berlaku karena jumlah barisnya di bawah batas antrean. Koreksi 30 Desember 2026: tabel di bawah semula menyebut antrean logcollector hanya penuh selagi agent offline atau ditahan. Itu salah; ia juga penuh pada lonjakan singkat.

| Keadaan | Yang hilang | Jejaknya |
|---|---|---|
| Agent offline, server lama tidak membaca, **atau lebih dari sekitar 1000 baris datang sekaligus selagi agent tersambung** | logcollector terus membaca file dan hanya menahan 1024 baris (`logcollector.queue_size`, 128 sampai 220000). Selebihnya dibuang. Server mati 80 detik dengan 50 baris per detik: 3277 dari 4750 baris hilang | `drops` di `/var/ossec/var/run/wazuh-logcollector.state`, tepat per baris, ditulis tiap 60 detik (`logcollector.state_interval`). `ossec.log` memuat `Target 'agent' message queue is full (1024). Log lines may be lost.`, tetapi hanya sekali walau antreannya penuh tujuh kali. GoSentra tidak bisa melihatnya |
| Lebih dari 500 baris per detik terus-menerus, atau logcollector menyerahkan lebih banyak dari yang muat di `client_buffer` (bawaan 5000 event, dikirim 500 per detik) | yang tidak muat di `client_buffer`. Tidak masuk `drops` | agent mengirim `wazuh: Agent buffer: '90%'.`, `'full'.` (berulang tiap 2 detik), dan `'normal'.` sebagai log biasa dengan lokasi `wazuh-agent`. GoSentra menyimpannya dengan `source` `raw`. Jumlahnya tidak disebut |
| Agent tidak bisa mengirim selama 30 detik (`agent.send_timeout`) karena server tidak membaca | pesan yang baru terkirim sebagian, dan pesan yang menunggu di belakangnya: 1 sampai 2 baris log tiap kali (13 dari 13 kejadian) | `Partial write to server` di `ossec.log`; di GoSentra `gosentra_events_dropped_total{reason="truncated"}` naik satu; empat counter pesan tidak pernah sampai (11 dari 11 kejadian yang counternya direkam), jadi tidak semuanya milik baris log |
| Agent memutus koneksi tepat saat mengirim | satu baris, pada 10 dari 72 pembekuan dengan 20 baris per detik | hanya counter pesan yang melompat satu. `ossec.log` tidak menyebutnya pada tingkat log bawaan, dan GoSentra belum menghitungnya |

**Lonjakan selagi tersambung.** Diukur 30 Desember 2026 dalam dua pengukuran terpisah, dengan satu agent dan tanpa gangguan apa pun: baris nginx bernomor ditambahkan ke satu file, lalu yang tersimpan dihitung. Tiap angka adalah satu jalan.

| Yang ditulis | Bawaan | `logcollector.queue_size=100000` | Ditambah `client_buffer` 100000 |
|---|---|---|---|
| 1500 sekaligus | 1123, 1144, 1201, 1215 | | |
| 4000 sekaligus | 1491, 1511, 1526, 1656, 1795 | 4000, 4000, 4000 | |
| 5000 sekaligus | | 5000 | |
| 8000 sekaligus | | 5027, 5031 | 8000 |
| 1000 per detik, 40 detik | 23531, 23720 | 23517 | 40000 |

- Penyebab yang paling mungkin, tidak dibuktikan: logcollector membaca file tiap 2 detik (`logcollector.loop_timeout=2`), sampai 10000 baris sekali baca (`logcollector.max_lines`), dan semuanya masuk ke antrean sekaligus.
- Baris yang dibuang tidak pernah mendapat counter pesan. Antrean logcollector: 4000 baris ditulis, 1491 tersimpan, counter agent naik 1492. `client_buffer`: 8000 ditulis, 5031 tersimpan, counter naik 5038 (termasuk pesan lain). Lompatan counter karena itu tidak menunjukkan kehilangan ini.

Dengan `logcollector.queue_size=100000` di `local_internal_options.conf`, 8 gangguan VictoriaLogs selama 75 detik (50 baris per detik) tidak lagi kehilangan baris karena antrean penuh; yang tersisa hanya 2 baris pada masing-masing dari 3 kejadian `Partial write`.

Untuk gangguan yang lebih panjang, opsi itu saja **tidak cukup**. Saat tersambung lagi, logcollector menyerahkan antreannya sekaligus ke `client_buffer` milik agentd (bawaan 5000 event, dikirim 500 per detik), dan agentd membuang yang tidak muat (`Agent buffer is full: Events may be lost.`). Diukur 30 Desember 2026, masing-masing sekali, dengan `gosentra` dimatikan dan antrean 100000 baris diisi:

| `client_buffer` di `ossec.conf` | Baris yang ditahan | Yang sampai |
|---|---|---|
| bawaan | 100000 | sekitar 5300 |
| `<queue_size>100000</queue_size>` | 90000 | semua, dalam 200 detik |
| `<disabled>yes</disabled>` | 90000 | semua, dalam 50 detik |

Memori agent (RSS) pada pengukuran yang sama:

| `logcollector.queue_size` | Panjang baris | logcollector saat kosong | logcollector saat penuh |
|---|---|---|---|
| 1024 (bawaan) | 100 byte | 6,7 MiB | 7,0 MiB |
| 100000 | 100 byte | 6,8 MiB | 27,5 MiB |
| 100000 | 300 byte | 6,9 MiB | 47,3 MiB |

Antrean yang kosong tidak memakan memori tambahan. Sesudah pernah penuh, memorinya tidak segera kembali: 250 detik kemudian masih 23 MiB. agentd tetap 8–10 MiB, kecuali dengan `client_buffer` 100000 event: puncaknya 21 MiB. Agent uji memakai nilai bawaan; menaikkannya di server adalah pilihan pemilik.

### Hasil skenario e2e

`scripts/e2e.ps1` dijalankan dua kali berturut-turut pada 30 Desember 2026, dengan konfigurasi bawaan agent. Kedua run lulus tanpa satu pun baris hilang:

| Skenario | Hasil di kedua run |
|---|---|
| `base` | lulus: 20 dari 20 baris, stack trace Laravel sebagai satu event, `no_data` dijawab dengan baris FIM, `DROP` terpasang di `iptables`, token yang sudah terpakai ditolak dengan `Invalid password` |
| `outage` | lulus: 4750 dari 4750 baris (50 per detik) dengan VictoriaLogs mati 75 detik dan ukuran antrean bawaan; agent tidak terputus |
| `backpressure` | lulus: 1200 dari 1200 baris (10 per detik) dengan antrean `gosentra` hanya 128 KiB dan VictoriaLogs mati 77 detik; agent terputus, menahan barisnya, lalu tersambung lagi sendiri |
| `freeze` | lulus: 850 dari 850 baris dengan `gosentra` dibekukan 75 detik, dan 300 dari 300 dengan `gosentra` di-restart |
| `offline` | lulus: `disconnected` 37–38 detik sesudah agent dibekukan, `active` lagi 9–10 detik sesudah dilanjutkan; agent dengan counter lama tersambung sendiri dan 50 dari 50 baris sesudahnya sampai |

Run ketiga pada hari yang sama, sesudah batas waktu jawaban diubah menjadi 26 dan 4 detik, juga lulus tanpa baris hilang.

Hanya `freeze` dan `backpressure` boleh kehilangan baris yang dibuang agent saat memutus koneksi (tabel di atas): paling banyak satu per putus, atau dua bila pesannya terpotong. Skenario mencetaknya sebagai `NOTE`; selebihnya gagal, juga bila agent terputus lebih dari sekali atau dengan sebab lain dari yang diuji. Dengan 50 baris per detik, `backpressure` kehilangan 969 dari 6000 baris karena antrean 1024 baris agent penuh.

## 8. Fakta di sekitar protokol

Diuji 29 Desember 2026 dengan VictoriaLogs v1.57.0, kecuali yang bertanda "dokumentasi".

| Fakta | Akibat |
|---|---|
| VictoriaLogs membalas **200** untuk baris lebih dari 262.144 byte, waktu di luar retensi, dan sebagian baris rusak; **400** bila seluruh isi gagal dibaca. gzip diterima. `_msg` kosong diganti teks peringatan. | Ukuran dan waktu dijaga sebelum dikirim; pesan kosong tidak dikirim. |
| BunkerWeb 1.6 (dokumentasi): `LOG_FORMAT` bawaan `$host $remote_addr - $request_id $bw_log_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"`, dan `USE_REAL_IP` bawaannya `no`. | Decoder khusus, dan runbook IP asli di `deploy/bunkerweb/README.md`. |
