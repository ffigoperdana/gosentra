# Protokol Wazuh agent 4.14 (sisi manager)

Sumber dokumen ini adalah Lampiran A di `docs/DESIGN.md` (tag `v4.14.12`). Implementasi GoSentra ditulis dari dokumen ini, **bukan** dari kode Wazuh: kode `wazuh/wazuh` dan `wazuh/wazuh-qa` berlisensi GPLv2 dan tidak boleh disalin atau diterjemahkan. Tautan sumber di bawah hanya rujukan asal fakta.

Kolom "Terverifikasi ke agent asli?" berisi hasil uji ke paket `wazuh-agent` 4.14.12-1 (Debian 12) pada 29 Desember 2026, lewat `scripts/e2e.ps1` dan sesi manual dengan container yang sama. "ya, fase 0" berarti teramati langsung; "belum" berarti tidak teramati, bukan berarti salah.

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
| Agent memeriksa counter pesan dari manager | belum. Counter yang dimulai dari detik unix diterima, juga setelah manager restart |

Pada semua pesan yang direkam, counter `global` dari agent adalah `0000000000`; `local` naik satu per pesan dan berlanjut saat agent menyambung ulang.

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

Sumber: [src/remoted/secure.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/secure.c)

## 5. Rsync (sinkronisasi FIM dan inventory)

Baseline FIM dan inventory pertama hanya datang lewat protokol ini (`mq` = `5`).

- Agent mengirim `integrity_check_global`, `integrity_check_left`, `integrity_check_right`, `state`, dan `integrity_clear`.
- Manager **diam** berarti sudah sinkron.
- Bila tidak sinkron, manager membalas:

```
#!-<component> dbsync checksum_fail {"begin","end","id"}
#!-<component> dbsync no_data {"begin","end","id"}
```

- `no_data` membuat agent mengirim semua baris di rentang `begin`–`end` sebagai pesan `state`.

`{"begin","end","id"}` menunjukkan nama field objek JSON balasan.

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
| Nama berawalan `!` menjalankan program di `active-response/bin/` tanpa `ar.conf` | ya, fase 0, dengan `!firewall-drop`: aturan `DROP` terpasang di `iptables` |
| Pemetaan nama perintah lewat `ar.conf` | belum |
| Agent mencabut sendiri setelah durasi habis | belum |

Sumber: [src/remoted/ar-forward.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/ar-forward.c), [src/os_execd/execd.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/os_execd/execd.c)
