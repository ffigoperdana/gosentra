# Database GeoIP

GoSentra membaca database format MaxMind (`.mmdb`) dari file lokal. Unduh sendiri, karena butuh akun atau persetujuan lisensi. Tanpa file ini GoSentra tetap jalan, hanya field negara, kota, dan ASN yang kosong.

## File yang dibutuhkan

Satu database kota (atau negara) dan satu database ASN. Pilih salah satu sumber:

| Sumber | Kota | ASN | Syarat |
|---|---|---|---|
| MaxMind GeoLite2 | `GeoLite2-City.mmdb` | `GeoLite2-ASN.mmdb` | Akun gratis di maxmind.com, setuju EULA GeoLite2 |
| DB-IP Lite | IP to City Lite | IP to ASN Lite | Unduh dari db-ip.com; lisensinya mewajibkan atribusi, baca saat mengunduh |

Database negara saja juga bisa; field kota jadi kosong. Jangan tertukar: file ASN yang dipasang sebagai database kota tidak dianggap error, hasilnya hanya kosong.

Taruh di folder yang bisa dibaca user `gosentra`, misalnya `/etc/gosentra/geoip/`, dan sebut di `/etc/gosentra/gosentra.env` (contoh: `deploy/systemd/gosentra.env.example`), atau lewat opsi `--geoip-city-file` dan `--geoip-asn-file` pada `gosentra serve`:

```
GOSENTRA_GEOIP_CITY_FILE=/etc/gosentra/geoip/GeoLite2-City.mmdb
GOSENTRA_GEOIP_ASN_FILE=/etc/gosentra/geoip/GeoLite2-ASN.mmdb
```

File yang disebut tetapi hilang atau rusak membuat `gosentra` gagal start.

## Memperbarui: wajib `mv`, jangan ditimpa

File ini di-mmap. **Menimpa atau memotong file yang sedang dipakai (`cp` ke file tujuan, `>`, `scp` langsung) bisa membuat `gosentra` crash.** Salin dulu ke nama sementara di folder yang sama, lalu `mv`:

```
sudo cp GeoLite2-City.mmdb /etc/gosentra/geoip/GeoLite2-City.mmdb.new
sudo mv /etc/gosentra/geoip/GeoLite2-City.mmdb.new /etc/gosentra/geoip/GeoLite2-City.mmdb
```

File baru dimuat tanpa restart, dalam 10 detik. Kalau file baru rusak atau hilang, database lama tetap dipakai.
