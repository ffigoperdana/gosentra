# Protokol Wazuh agent 4.14 (sisi manager)

Sumber dokumen ini adalah Lampiran A di `docs/DESIGN.md` (tag `v4.14.12`). Implementasi GoSentra ditulis dari dokumen ini, **bukan** dari kode Wazuh: kode `wazuh/wazuh` dan `wazuh/wazuh-qa` berlisensi GPLv2 dan tidak boleh disalin atau diterjemahkan. Tautan sumber di bawah hanya rujukan asal fakta.

Belum ada satu pun fakta di sini yang diuji ke agent asli. Kolom "Terverifikasi ke agent asli?" diisi di fase 0 setelah uji end-to-end.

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
| Transport TLS 1.2+ di 1515/tcp; agent tidak memverifikasi sertifikat secara default | belum |
| Bentuk request; hanya `A:` yang wajib, sisanya opsional | belum |
| Bentuk balasan berhasil dan gagal | belum |
| `id` berupa digit (format `%03d`) | belum |
| `nama` 2–128 karakter `[A-Za-z0-9._-]` | belum |
| `key` 64 karakter hex acak | belum |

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

| Fakta | Terverifikasi ke agent asli? |
|---|---|
| Framing `u32` little-endian, N paling besar 65536 | belum |
| Prefix `!<id>!` hanya pada pesan masuk | belum |
| `#ping` dibalas `#pong` | belum |
| Turunan key `K` | belum |
| Susunan `R`, `B`, `P`, dan AES-256-CBC dengan IV statis | belum |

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
| Turunan key | belum |
| Frame startup | belum |

## 3. Control

Payload berawalan `#!-`.

Dari agent:

| Pesan | Isi | Balasan manager |
|---|---|---|
| `#!-agent startup {"version":"v4.14.12"}` | agent baru tersambung | `#!-agent ack ` (ada spasi di akhir) |
| keepalive | `uname`, versi, md5 `merged.mg`, IP | `#!-agent ack ` |
| `#!-agent shutdown` | agent berhenti | tidak ditetapkan di sumber |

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
| Startup dibalas ack dengan spasi di akhir | belum |
| Setiap keepalive dibalas ack | belum |
| Isi keepalive: `uname`, versi, md5 `merged.mg`, IP | belum |
| `#!-agent shutdown` | belum |
| Framing push `merged.mg` (potongan paling besar 900 byte) | belum |
| `#!-req` dan `#!-force_reconnect` | belum |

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
| Envelope `<mq>:<lokasi>:<pesan>` | belum |
| Escape `\|:` pada lokasi | belum |
| Nilai `mq` di tabel atas | belum |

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
| Jenis pesan dari agent | belum |
| Diam berarti sinkron | belum |
| Bentuk balasan `checksum_fail` dan `no_data` | belum |
| `no_data` memicu agent mengirim `state` untuk seluruh rentang | belum |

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
| Bentuk JSON `#!-execd` | belum |
| Pemetaan nama perintah lewat `ar.conf` | belum |
| Agent mencabut sendiri setelah durasi habis | belum |

Sumber: [src/remoted/ar-forward.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/remoted/ar-forward.c), [src/os_execd/execd.c](https://github.com/wazuh/wazuh/blob/v4.14.12/src/os_execd/execd.c)
