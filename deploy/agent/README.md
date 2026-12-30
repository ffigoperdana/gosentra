# Memasang agent Wazuh dari nol

Halaman ini membawa satu server sampai log-nya bisa dicari di GoSentra. Perintahnya dicoba pada 30 Desember 2026 dengan agent asli 4.14.12, di container Debian 12 dengan systemd. Yang belum dicoba ada di [akhir halaman](#yang-belum-dicoba).

Contoh memakai `gosentra.example.internal` untuk server GoSentra dan `web01` untuk server yang dipasangi agent.

## 1. Siapkan server GoSentra

**Program `gosentra`.** Belum ada file siap unduh. Buat dari repo ini di komputer yang punya Docker:

```
docker build --output target/rilis .
```

Hasilnya satu file, `target/rilis/gosentra`, untuk Linux x86-64. Salin ke server GoSentra, lalu di sana:

```
sudo install -m 0755 gosentra /usr/local/bin/gosentra
```

**Firewall.** Agent menghubungi server GoSentra di TCP 1515 (mendaftar) dan 1514 (mengirim log). Buka keduanya hanya di jaringan privat, hanya untuk alamat server yang dipasangi agent. **Jangan pernah dari internet**, jadi jangan buat port forward untuk keduanya. Kerjakan ini sebelum menjalankan layanannya: bawaannya `gosentra` menerima koneksi di semua alamat IPv4 server itu.

**Layanan.** Ikuti komentar di [victoria-logs.service](../systemd/victoria-logs.service) dan [gosentra.service](../systemd/gosentra.service): program VictoriaLogs, dua user, dan master key. Salin kedua file itu ke `/etc/systemd/system/`, lalu:

```
sudo systemctl daemon-reload
sudo systemctl enable --now victoria-logs gosentra
systemctl is-active victoria-logs gosentra
```

Keduanya harus menjawab `active`.

**Tes port.** Jalankan di server yang akan dipasangi agent. Masing-masing harus menjawab `terbuka`:

```
timeout 3 bash -c '</dev/tcp/gosentra.example.internal/1515' && echo terbuka
timeout 3 bash -c '</dev/tcp/gosentra.example.internal/1514' && echo terbuka
```

## 2. Pasang agent

Di `web01` (Debian atau Ubuntu), dari repository resmi Wazuh. Isi `WAZUH_MANAGER` dengan alamat server GoSentra:

```
sudo apt-get update
sudo apt-get install -y curl gnupg
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo 'deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main' | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo WAZUH_MANAGER='gosentra.example.internal' apt-get install -y 'wazuh-agent=4.14.*'
sudo apt-mark hold wazuh-agent
```

Baris terakhir menahan versinya, karena GoSentra hanya diuji dengan 4.14. Jangan jalankan agent dulu.

*Agent sudah terpasang, misalnya masih ke Wazuh manager lama?* Ganti isi `<address>` di `/var/ossec/etc/ossec.conf`, lalu ikuti [Beri key baru](#beri-key-baru) dengan token biasa.

## 3. Beri token

Di server GoSentra:

```
sudo -u gosentra gosentra token create --data-dir /var/lib/gosentra
```

Satu token untuk satu agent, sekali pakai, berlaku satu jam. Di `web01`, buat file yang hanya bisa dibaca root dan agent, lalu isi:

```
sudo install -m 0640 -o root -g wazuh /dev/null /var/ossec/etc/authd.pass
sudo tee /var/ossec/etc/authd.pass > /dev/null
```

Perintah kedua menunggu: tempel token, tekan Enter, lalu Ctrl+D. Dengan cara ini token tidak masuk riwayat shell.

## 4. Pilih log yang dikirim

Agent membaca file yang disebut di `/var/ossec/etc/ossec.conf`. Installer sudah menulis blok untuk sebagian log yang ia temukan, misalnya journald dan nginx. Lihat dulu:

```
sudo grep -A3 '<localfile>' /var/ossec/etc/ossec.conf
```

Tambahkan **hanya yang belum ada** di akhir file itu, dan sesuaikan path-nya. File yang disebut dua kali akan tersimpan dua kali.

```xml
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/nginx/access.log</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/nginx/error.log</location>
  </localfile>

  <!-- Login SSH, sudo, dan layanan sistem -->
  <localfile>
    <log_format>journald</log_format>
    <location>journald</location>
  </localfile>

  <!-- Laravel: satu error beserta stack trace-nya menjadi satu event -->
  <localfile>
    <log_format>multi-line-regex</log_format>
    <multiline_regex match="start" replace="no-replace">^\[\d{4}-\d{2}-\d{2}</multiline_regex>
    <location>/var/www/app/storage/logs/laravel.log</location>
  </localfile>
</ossec_config>
```

- **Laravel:** jangan pakai blok `syslog` biasa. Satu error dengan stack trace lalu menjadi 5 baris, 4 di antaranya tanpa level (diuji). Untuk file harian, baca [butir 5 laporan](../../docs/fase-1-laporan.md#5-baris-pertama-file-log-harian-yang-baru-bisa-hilang).
- **Login SSH:** pakai journald **atau** `/var/log/auth.log`, jangan keduanya. Bila keduanya dibaca, tiap login tersimpan dua kali (diuji). Di server tanpa journald, pakai blok `syslog` dengan `/var/log/auth.log`.
- **BunkerWeb:** bloknya, dan cara mencatat IP asli client, ada di [deploy/bunkerweb](../bunkerweb/README.md).
- **Path lain:** GoSentra mengenali jenis log dari path-nya. Path yang tidak dikenali tersimpan tanpa field; daftarkan lewat `GOSENTRA_DECODER_MAP` di [gosentra.env.example](../systemd/gosentra.env.example).

**Server yang ramai**, terutama host BunkerWeb: bawaannya agent hanya menahan 1024 baris, dan sisanya hilang saat log melonjak. Naikkan antreannya:

```
echo 'logcollector.queue_size=100000' | sudo tee -a /var/ossec/etc/local_internal_options.conf
```

Biaya, batas, dan pilihan lainnya ada di [butir 1 laporan](../../docs/fase-1-laporan.md#1-agent-membuang-baris-saat-log-datang-terlalu-cepat-perlu-keputusan).

## 5. Jalankan dan periksa

Di `web01`:

```
sudo systemctl daemon-reload
sudo systemctl enable --now wazuh-agent
```

Tunggu 30 detik; sesudah mendapat key, agent sengaja menunggu 20 detik. Lalu di server GoSentra:

```
sudo -u gosentra gosentra agent list --data-dir /var/lib/gosentra
```

`web01` harus `active`. Kemudian buat satu baris log. Dengan nginx, di `web01`:

```
curl -s -o /dev/null http://127.0.0.1/tes-gosentra
```

Beberapa detik kemudian, cari di server GoSentra:

```
curl -s http://127.0.0.1:9428/select/logsql/query --data-urlencode 'query=_time:10m agent_name:=web01 "tes-gosentra"'
```

Jawabannya harus memuat `"source":"nginx"` dan `"url":"/tes-gosentra"`. Untuk melihat semua yang sudah sampai dari server itu, per file:

```
curl -s http://127.0.0.1:9428/select/logsql/query --data-urlencode 'query=_time:1h agent_name:=web01 | stats by (location, source) count() baris'
```

`source` berisi `raw` berarti baris itu tersimpan tanpa field. Di journald itu wajar untuk layanan selain SSH.

Setiap kali mengubah `ossec.conf` atau `local_internal_options.conf`: `sudo systemctl restart wazuh-agent`. Contoh pencarian lain ada di [README](../../README.md#mencari-log).

## Beri key baru

Perlu bila key agent bocor, VM dipulihkan dari snapshot lama, atau database GoSentra diganti. **Token baru dan restart saja tidak mengganti apa pun:** agent terus memakai key lama selama key itu masih ada di `client.keys` dan GoSentra masih mengenalnya.

1. Di server GoSentra, buat token yang boleh menggantikan `web01`:

   ```
   sudo -u gosentra gosentra token create --data-dir /var/lib/gosentra --agent-name web01
   ```

2. Di `web01`, hentikan agent, isi token (tempel, Enter, Ctrl+D), kosongkan key lama, lalu jalankan lagi:

   ```
   sudo systemctl stop wazuh-agent
   sudo install -m 0640 -o root -g wazuh /dev/null /var/ossec/etc/authd.pass
   sudo tee /var/ossec/etc/authd.pass > /dev/null
   sudo truncate -s 0 /var/ossec/etc/client.keys
   sudo systemctl start wazuh-agent
   ```

3. Pastikan key lama sudah mati. Sesudah 30 detik, di server GoSentra:

   ```
   sudo -u gosentra gosentra agent list --data-dir /var/lib/gosentra
   ```

   `web01` harus muncul sekali, `active`, dengan **nomor baru**. Nomor lamanya hilang dari daftar, dan sejak itu key lama ditolak. Kalau nomornya masih yang lama, key belum diganti dan **key lama masih berlaku**. Kecualinya bila database GoSentra baru saja diganti: nomor dihitung lagi dari 001, jadi bisa kebetulan sama, dan key lama sudah tidak dikenal sejak database diganti.

Siapa pun yang sesudah itu mencoba key lama terlihat di log GoSentra dengan nomor lamanya, misalnya `UnknownAgent("001")`:

```
sudo journalctl -u gosentra --since today | grep UnknownAgent
```

## Kalau tidak tersambung

Lihat 30 baris terakhir di kedua sisi:

```
sudo tail -n 30 /var/ossec/logs/ossec.log     # di web01
sudo journalctl -u gosentra -n 30             # di server GoSentra
```

| Di `ossec.log` | Artinya | Yang dilakukan |
|---|---|---|
| `Unable to connect to enrollment service at '[...]:1515'` | alamat salah, port tertutup, atau `gosentra` mati | periksa `<address>` di `ossec.conf`, lalu tes port di [langkah 1](#1-siapkan-server-gosentra) |
| `No authentication password provided`, lalu `Invalid password` | agent tidak bisa membaca `authd.pass` | ulangi [langkah 3](#3-beri-token); pemiliknya harus `root:wazuh` dengan mode `0640` |
| `Using password specified on file`, lalu `Invalid password` | token salah ketik, sudah terpakai, atau lewat satu jam; atau token dibuat dengan `--agent-name` yang tidak sama dengan hostname server itu | cocokkan namanya dengan `hostname`, lalu buat token baru |
| `Invalid element in the configuration: 'localfile'`, dan agent tidak start | blok `<localfile>` ditempel di luar `<ossec_config>` | bungkus seperti contoh di [langkah 4](#4-pilih-log-yang-dikirim) |
| `Duplicate agent name: web01` | nama itu sudah terdaftar | kalau memang server yang sama, ikuti [Beri key baru](#beri-key-baru); kalau bukan, ganti hostname salah satunya |
| `Trying to connect` dan `Closing connection` bergantian tiap 10 detik | GoSentra menolak key-nya | lihat log GoSentra: `UnknownAgent` berarti ikuti [Beri key baru](#beri-key-baru); hitungan pesan yang mundur berarti [butir 7 laporan](../../docs/fase-1-laporan.md#7-sesudah-memulihkan-snapshot-vm-buat-key-baru) |

Agent `active` tetapi log-nya tidak muncul: `sudo grep 'Analyzing file' /var/ossec/logs/ossec.log` menunjukkan file yang benar-benar dibaca. Agent hanya mengirim baris yang ditulis sesudah ia mulai membaca.

## Yang belum dicoba

- Server sungguhan: VM atau CT di Proxmox, Ubuntu, dan distro lain.
- Aturan firewall apa pun, termasuk di FortiGate dan Proxmox. Tes port di langkah 1 sudah dicoba, tetapi hanya pada port yang terbuka.
- Menyalin program ke server, dan arsip rilis VictoriaLogs. Yang dicoba adalah program dari image resminya, v1.57.0.
- Agent yang sebelumnya terdaftar di Wazuh manager sungguhan. Langkahnya sama dengan Beri key baru, yang sudah dicoba.
- BunkerWeb sungguhan.
