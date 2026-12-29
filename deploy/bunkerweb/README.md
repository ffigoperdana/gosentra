# BunkerWeb: IP asli client dan pengambilan log

Hampir semua domain lewat Cloudflare. Kalau BunkerWeb tidak diatur, `access.log` berisi IP Cloudflare, sehingga deteksi dan blokir tidak berguna. Cek ini di server pertama, sebelum agent dipasang luas.

Butuh BunkerWeb **1.5 atau lebih baru**. Format access log teks baru aman dibaca mulai 1.5: versi lama memakai nginx yang menerima `Host` berisi spasi, sehingga client bisa memalsukan IP di log.

Nama setting di bawah sudah dicocokkan dengan dokumentasi resmi (`docs.bunkerweb.io/latest`, 30 Desember 2026). Belum diuji di server.

## 1. Catat IP asli

Di `/etc/bunkerweb/variables.env` (paket Linux) atau environment `bw-scheduler` (Docker):

```
USE_REAL_IP=yes
REAL_IP_HEADER=CF-Connecting-IP
REAL_IP_FROM=173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
```

Daftar range di atas per 29 Desember 2026, dari `https://www.cloudflare.com/ips-v4` dan `/ips-v6`.

`REAL_IP_FROM` berisi siapa yang dipercaya menyebut IP client. **Jangan memasukkan alamat yang juga dipakai pengunjung langsung.** Khususnya FortiGate: pastikan ia meneruskan IP sumber apa adanya (tanpa NAT sumber). Kalau FortiGate mengganti IP sumber dengan IP-nya sendiri, Cloudflare dan pengunjung langsung tidak bisa dibedakan; mempercayai IP FortiGate berarti siapa pun bisa memalsukan `CF-Connecting-IP`. Perbaiki NAT-nya, jangan ditambahkan ke daftar.

Terapkan dengan me-restart atau reload BunkerWeb sesuai cara pasangmu.

## 2. Cek hasilnya

Buka satu domain yang proxied dari jaringan luar (misalnya data seluler), lalu:

```
tail -n 5 /var/log/bunkerweb/access.log
```

Formatnya `host IP - request_id user [waktu] "request" ...`. Kolom kedua harus IP publik perangkatmu, **bukan** alamat di range Cloudflare (misalnya yang diawali `172.64.`-`172.71.`, `162.158.`, `162.159.`, `104.16.`-`104.27.`). Contoh yang benar:

```
app.example.internal 203.0.113.7 - 0f1e2d3c - [30/Dec/2026:10:00:00 +0700] "GET / HTTP/2.0" 200 5 "-" "curl/8"
```

Biarkan `LOG_FORMAT` bawaan; GoSentra membacanya.

## 3. Ambil log dengan agent

### Paket Linux

Log sudah ada di `/var/log/bunkerweb/`. Tambahkan ke `/var/ossec/etc/ossec.conf`, lalu restart `wazuh-agent`:

```xml
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/bunkerweb/access.log</location>
</localfile>
<localfile>
  <log_format>syslog</log_format>
  <location>/var/log/bunkerweb/error.log</location>
</localfile>
```

### Docker

Bawaannya log hanya keluar di `docker logs`. Agent butuh file biasa di host, jadi:

1. Di host, buat `/var/log/bunkerweb/` yang bisa ditulis oleh user di dalam container `bunkerweb`.
2. Pasang folder itu ke container `bunkerweb`, di path yang **bukan** `/var/log/bunkerweb`: `-v /var/log/bunkerweb:/var/log/gosentra`.
3. Set `ACCESS_LOG=/var/log/gosentra/access.log` dan `ERROR_LOG=/var/log/gosentra/error.log`.
4. Pasang logrotate di host untuk folder itu dengan `copytruncate` (nginx di dalam container tidak diberi tahu bahwa file diganti), karena Docker tidak merotasi file ini.
5. Konfigurasi agent sama dengan paket Linux.

Sesudah ini `docker logs` tidak lagi memuat access log. Jangan arahkan agent ke file JSON log Docker atau ke syslog: barisnya terbungkus format lain dan tidak terbaca field-nya.
