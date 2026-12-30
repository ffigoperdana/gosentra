# BunkerWeb: IP asli client dan pengambilan log

Hampir semua domain lewat Cloudflare. Kalau BunkerWeb tidak diatur, `access.log` berisi IP Cloudflare, sehingga deteksi dan blokir tidak berguna. Cek ini di server pertama, sebelum agent dipasang luas.

Langkah di bawah untuk BunkerWeb **1.6**. Format access log teks tidak aman dibaca dari versi sebelum 1.5: nginx-nya menerima `Host` berisi spasi, sehingga client bisa memalsukan IP di log.

Nama setting di bawah sudah dicocokkan dengan dokumentasi resmi (`docs.bunkerweb.io/latest`, 30 Desember 2026). Belum diuji di server.

## 1. Catat IP asli

Di `/etc/bunkerweb/variables.env` (paket Linux), atau di environment container `bunkerweb` **dan** `bw-scheduler` (Docker):

```
USE_REAL_IP=yes
REAL_IP_HEADER=CF-Connecting-IP
REAL_IP_FROM=173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
```

Daftar range di atas per 29 Desember 2026, dari `https://www.cloudflare.com/ips-v4` dan `/ips-v6`.

`REAL_IP_FROM` berisi siapa yang dipercaya menyebut IP client. **Jangan memasukkan alamat yang juga dipakai pengunjung langsung.** Khususnya FortiGate: pastikan ia meneruskan IP sumber apa adanya (tanpa NAT sumber). Kalau FortiGate mengganti IP sumber dengan IP-nya sendiri, Cloudflare dan pengunjung langsung tidak bisa dibedakan; mempercayai IP FortiGate berarti siapa pun bisa memalsukan `CF-Connecting-IP`. Perbaiki NAT-nya, jangan ditambahkan ke daftar.

### Situs DNS-only dan Cloudflare Worker

**Range Cloudflare dipakai bersama oleh semua pelanggannya**, bukan hanya oleh zone-mu. Lewat Worker, siapa pun bisa mengirim request langsung ke server dari range itu dengan `CF-Connecting-IP` berisi alamat karangan.

- Situs DNS-only tidak lewat Cloudflare, jadi biarkan `USE_REAL_IP=no`. Setting ini bisa per situs (multisite, diawali nama server):

  ```
  MULTISITE=yes
  SERVER_NAME=app.example.internal internal.example.internal
  USE_REAL_IP=yes
  internal.example.internal_USE_REAL_IP=no
  ```

- Untuk situs proxied, pasang Authenticated Origin Pulls dengan sertifikatmu sendiri (sertifikat bawaan Cloudflare hanya membuktikan request datang dari jaringan Cloudflare), atau cek dulu alamatnya di log event Cloudflare sebelum memblokir. Alamat yang tidak ada di log event itu tidak membuktikan apa-apa: isinya hanya request yang ditindak Cloudflare, bukan semua request.

Ini hanya membetulkan log BunkerWeb; log server aplikasi di belakangnya tetap bisa menyebut alamat karangan untuk request seperti itu.

### Terapkan

Restart, bukan reload.

- Paket Linux: `sudo systemctl restart bunkerweb`, lalu `sudo systemctl restart bunkerweb-scheduler`.
- Docker: buat ulang kedua container, misalnya `docker compose up -d --force-recreate bunkerweb bw-scheduler`.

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

Memasang agent-nya sendiri ada di [deploy/agent](../agent/README.md). Naikkan juga `logcollector.queue_size` seperti di sana: scan atau serangan menulis banyak baris sekaligus, dan dengan bawaannya agent membuang sebagian besar.

### Paket Linux

Log sudah ada di `/var/log/bunkerweb/`. Rotasi bawaan paket memakai `copytruncate`: baris yang ditulis di antara penyalinan dan pemotongan file hilang. Tambahkan di akhir `/var/ossec/etc/ossec.conf`, termasuk baris `<ossec_config>`-nya (tanpa itu agent tidak mau start), lalu restart `wazuh-agent`:

```xml
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/bunkerweb/access.log</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/bunkerweb/error.log</location>
  </localfile>
</ossec_config>
```

### Docker

Bawaannya log hanya keluar di `docker logs`. Agent butuh file biasa di host, jadi:

1. Di host, buat `/var/log/bunkerweb/` yang bisa ditulis oleh user di dalam container `bunkerweb`.
2. Pasang folder itu ke container `bunkerweb`, di path yang **bukan** `/var/log/bunkerweb`: `-v /var/log/bunkerweb:/var/log/gosentra`.
3. Set `ACCESS_LOG=/var/log/gosentra/access.log` dan `ERROR_LOG=/var/log/gosentra/error.log`.
4. Konfigurasi agent sama dengan paket Linux (`<location>` tetap path di host).
5. Docker tidak merotasi file ini, jadi pasang logrotate di host, misalnya `/etc/logrotate.d/bunkerweb-docker`. File diganti nama, lalu nginx disuruh membuka log baru (`USR1`). Jangan pakai `copytruncate`, karena baris bisa hilang. Ganti `bunkerweb` di `docker exec` dengan nama container-mu:

   ```
   /var/log/bunkerweb/*.log {
       daily
       rotate 14
       missingok
       notifempty
       compress
       delaycompress
       sharedscripts
       postrotate
           docker exec bunkerweb sh -c 'kill -USR1 "$(cat /var/run/bunkerweb/nginx.pid)"'
       endscript
   }
   ```

   Folder log harus dimiliki user container dengan mode `0755`; logrotate menolak folder yang bisa ditulis oleh grup selain root atau oleh semua orang. Coba dulu, lalu pastikan baris baru masuk ke `access.log` dan bukan ke `access.log.1`:

   ```
   sudo logrotate -f /etc/logrotate.d/bunkerweb-docker
   ```

   Konfigurasi dan perintah ini dicoba sekali dengan nginx biasa di Debian 12, dengan pengganti untuk `docker exec`; belum dengan container BunkerWeb.

Sesudah ini `docker logs` tidak lagi memuat access log. Jangan arahkan agent ke file JSON log Docker atau ke syslog: barisnya terbungkus format lain dan tidak terbaca field-nya.
