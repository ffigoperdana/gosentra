# GoSentra

GoSentra adalah SIEM manager ringan berbasis Rust yang berbicara protokol Wazuh agent 4.14, sehingga agent stock bisa dipakai tanpa dimodifikasi. Targetnya mengumpulkan log server, mendeteksi aktivitas berbahaya, dan menyediakan blokir manual, dengan seluruh sisi pusat muat di satu container 2 vCPU / 2 GB RAM.

## Status

| Fase | Isi | Status |
|---|---|---|
| 0 | Fondasi dan spike protokol | selesai, [laporan](docs/fase-0-gate.md) |
| 1 | Ingest dan penyimpanan: enrollment dengan token, status agent, decoder, IP asli dan GeoIP, VictoriaLogs | selesai, [laporan](docs/fase-1-laporan.md) |
| 2–7 | Dashboard, rule dan alert, CrowdSec, blokir, FIM dan inventory, hardening dan pilot | belum |

Log server sudah bisa dikumpulkan dan dicari, tetapi belum ada dashboard, login, alert, atau blokir. Belum dipasang di server sungguhan. Cara memasang server dan agent dari nol ada di [deploy/agent](deploy/agent/README.md). Sebelum mencobanya, baca "Yang perlu kamu ketahui atau putuskan" di [laporan fase 1](docs/fase-1-laporan.md#yang-perlu-kamu-ketahui-atau-putuskan).

## Mencari log

Sampai ada dashboard, log dicari langsung di VictoriaLogs. Ia hanya mendengarkan di server itu sendiri, karena tidak punya login. Buka lewat tunnel SSH, lalu buka `http://localhost:9428/select/vmui/` di browser:

```
ssh -L 9428:127.0.0.1:9428 <server gosentra>
```

Contoh pencarian:

| Yang dicari | Query |
|---|---|
| Semua 404 dari nginx | `source:=nginx status_code:=404` |
| Semua log dari satu IP | `src_ip:=203.0.113.7` |
| Error Laravel di satu server | `source:=laravel level:=error agent_name:=web01` |
| IP dengan 404 terbanyak | `status_code:=404 \| stats by (src_ip) count() as jumlah \| sort by (jumlah desc) \| limit 10` |
| Kata tertentu di isi baris | `"wp-login.php"` |
| Agent yang kewalahan: `'full'` berarti ada baris yang ia buang | `location:="wazuh-agent" "Agent buffer"` |

Rentang waktu dipilih di halaman itu, atau ditulis di query, misalnya `_time:1h`. Dari terminal server:

```
curl -s http://127.0.0.1:9428/select/logsql/query --data-urlencode 'query=_time:1h source:=nginx status_code:=404' -d limit=20
```

Field yang tersedia: `agent_name`, `agent_id`, `source`, `type`, `location`, `src_ip`, `peer_ip`, `method`, `url`, `status_code`, `bytes`, `host`, `user`, `user_agent`, `referer`, `level`, `program`, dan `geo.*`. Baris aslinya ada di `_msg`.

Pencarian terakhir di tabel tidak menangkap semua baris yang dibuang agent; lihat [butir 1 laporan](docs/fase-1-laporan.md#1-agent-membuang-baris-saat-log-datang-terlalu-cepat-perlu-keputusan).

Status agent: `sudo -u gosentra gosentra agent list --data-dir /var/lib/gosentra`.

## Menjalankan test

Cukup Docker Desktop; Rust tidak perlu dipasang di host.

| Perintah | Isinya |
|---|---|
| `.\scripts\dev.ps1 cargo test --workspace` | test saja |
| `.\scripts\dev.ps1 bash scripts/check.sh` | pemeriksaan lengkap (fmt, clippy, test) yang juga dipakai CI |
| `.\scripts\e2e.ps1` | lima skenario dengan agent Wazuh asli, sekitar 4 menit |
| `.\scripts\load.ps1` | uji beban: 50 agent simulasi, 500 baris per detik, 10 menit |

## Dokumen

- [docs/DESIGN.md](docs/DESIGN.md): rancangan lengkap, keputusan, dan fase kerja.
- [docs/protocol/wazuh-4.14.md](docs/protocol/wazuh-4.14.md): fakta protokol yang menjadi dasar implementasi.
- [deploy/agent](deploy/agent/README.md): dari nol sampai log satu server bisa dicari, key baru untuk agent, dan yang diperiksa bila agent tidak tersambung.
- [deploy/systemd](deploy/systemd): unit systemd; cara menyiapkannya ada di komentar tiap unit.
- [deploy/bunkerweb](deploy/bunkerweb/README.md): mencatat IP asli client di BunkerWeb dan mengambil log-nya.
- [deploy/geoip](deploy/geoip/README.md): memasang dan memperbarui database GeoIP.
