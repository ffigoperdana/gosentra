# Pengukuran memori fase 0

Tanggal: 29 Desember 2026. Mesin: Docker Desktop di Windows (Docker Engine 29.10.2, cgroup v2, VM WSL2 dengan 24 CPU dan sekitar 11,5 GiB RAM). **Bukan CT Proxmox**, dan CPU tidak dibatasi.

## Hasil

VictoriaLogs, CrowdSec LAPI, dan `gosentra` berada di bawah batasnya pada kondisi idle dan beban ringan. Satu hal perlu diingat: puncak cgroup CrowdSec menyentuh tepat 256 MiB, yaitu batasnya, kemungkinan besar karena page cache yang bisa dibuang (lihat [Puncak cgroup](#puncak-cgroup-crowdsec)).

| Komponen | Batas | Idle | Setelah 10.000 baris | Puncak cgroup | Lulus (`docker stats`) |
|---|---|---|---|---|---|
| VictoriaLogs | < 512 MiB | 5,8 MiB | 72,9 MiB | 100,4 MiB | ya |
| CrowdSec LAPI | < 256 MiB | 82,5 MiB | 82,4 MiB | **256,0 MiB (= batas)** | ya, dengan catatan |
| `gosentra` (selama e2e) | < 256 MiB | tidak diukur terpisah | sampel terbesar 4,7 MiB (semua jalan e2e) | tidak bisa dibaca | ya |

- "Idle" dan "Setelah 10.000 baris" adalah nilai `docker stats` dari jalan pertama (container dan volume baru).
- "Puncak cgroup" adalah `/sys/fs/cgroup/memory.peak`, nilai terbesar sejak container dibuat, dari kedua jalan.
- Batas di spec ditulis "MB"; yang dipasang `mem_limit: 512m` / `256m`, yaitu MiB.

### Kedua jalan

| Jalan | Komponen | Idle | Setelah 10.000 baris | Puncak saat idle | Puncak sesudahnya |
|---|---|---|---|---|---|
| 1 (container baru) | VictoriaLogs | 5,797 MiB | 72,89 MiB | 30,8 MiB | 97,9 MiB |
| 1 (container baru) | CrowdSec LAPI | 82,49 MiB | 82,44 MiB | 256,0 MiB | 256,0 MiB |
| 2 (langsung sesudah jalan 1) | VictoriaLogs | 74,99 MiB | 63,98 MiB | 100,4 MiB | 100,4 MiB |
| 2 (langsung sesudah jalan 1) | CrowdSec LAPI | 82,71 MiB | 82,63 MiB | 256,0 MiB | 256,0 MiB |

"Idle" pada jalan 2 bukan idle yang bersih: container masih memegang data dan cache dari jalan 1. Di kedua jalan hitungan baris tepat 10.000, kedua container tetap `running`, dan `OOMKilled` bernilai `false`.

## `docker stats` lebih kecil daripada yang dihitung LXC

`docker stats` tidak memasukkan sebagian besar page cache (cache file di kernel). Batas memori CT LXC **ikut menghitungnya**. Jadi angka `docker stats` di atas lebih bagus daripada yang akan terlihat di CT. Karena itu puncak cgroup ikut dicatat.

- CrowdSec: puncak dibaca dari dalam container.
- VictoriaLogs: image-nya tidak punya shell maupun `cat`, jadi tidak bisa membaca puncaknya sendiri. Angkanya dibaca oleh container pembantu sekali pakai (`--cgroupns host`, tanpa jaringan) dari pohon cgroup VM Docker.
- `gosentra`: image-nya hanya berisi satu binary, dan puncak cgroup tidak direkam saat e2e. Yang ada hanya sampel `docker stats`, sehingga puncak sebenarnya bisa lebih tinggi.

### Puncak cgroup CrowdSec

Terukur sesudah jalan 2 (container masih hidup):

| Ukuran | CrowdSec LAPI | VictoriaLogs |
|---|---|---|
| `memory.current` | 250,5 MiB | 83,9 MiB |
| `anon` (memori milik proses) | 16,9 MiB | 59,3 MiB |
| `file` (page cache) | 230,7 MiB | 21,0 MiB |
| `memory.events` `max` (berapa kali menyentuh batas) | 102 | 0 |
| `memory.events` `oom_kill` | 0 | 0 |
| `memory.swap.peak` | 0 | 0 |

Terukur: CrowdSec berkali-kali menyentuh batas 256 MiB, tidak ada proses yang dimatikan, swap tidak terpakai, dan saat diukur hampir seluruh isinya page cache.

### Pengukuran tambahan: batas diperkecil

Dilakukan terpisah dari skrip, hari yang sama, untuk memisahkan kebutuhan proses dari page cache. `crowdsecurity/crowdsec:v1.8.3` dengan `DISABLE_AGENT=true` dan `DISABLE_ONLINE_API=true`; tiap baris memakai container baru dengan volume data dan konfigurasi baru yang kosong; `--memory` dan `--memory-swap` disamakan (tanpa swap). `anon` dibaca dari `memory.stat` tiap 0,2 detik selama 45 detik sejak `docker run`, lalu `memory.peak`, `memory.events`, dan `cscli lapi status`.

| Batas | Sampel `anon` tertinggi | Puncak cgroup | `max` | `oom_kill` | `cscli lapi status` |
|---|---|---|---|---|---|
| tanpa batas | 20 MiB | 42 MiB | 0 | 0 | ok |
| 256 MiB | 20 MiB | 40 MiB | 0 | 0 | ok |
| 128 MiB | 22 MiB | 44 MiB | 0 | 0 | ok |
| 64 MiB | 21 MiB | 41 MiB | 0 | 0 | ok |

Yang didukung data ini: LAPI kosong bisa start dan menjawab dengan batas 64 MiB, dan prosesnya sendiri perlu sekitar 20 MiB. Dari situ, dan dari `memory.stat` pada satu saat sesudah jalan 2 (16,9 MiB `anon`, 230,7 MiB `file`), disimpulkan bahwa puncak 256 MiB pada jalan di atas kemungkinan besar page cache yang bisa dibuang. Itu inferensi: puncaknya tidak terulang di pengukuran tambahan ini.

Yang **tidak** ditunjukkan:

- File image sudah ada di page cache host, sehingga pembacaan dingin pertama tidak dibebankan ke container ini. Kemungkinan itu sebabnya puncaknya lebih rendah daripada di jalan pertama.
- Saat-saat paling awal sebelum pembacaan `anon` mulai bisa terlewat.
- LAPI-nya kosong: tanpa bouncer, alert, atau decision.

## `gosentra`

Dari `tests/e2e/.out/gosentra-mem.txt` (jalan e2e terakhir, commit `3e13dd6`): 10 sampel `docker stats` tiap sekitar 5 detik, terbesar **4,477 MiB** dari batas 256 MiB (target pakai di spec: < 150 MB). Sampel tertinggi di semua jalan e2e adalah 4,703 MiB. Ini satu agent selama sekitar satu menit.

## Yang diukur, dan yang tidak

- Image: `victoriametrics/victoria-logs:v1.57.0`, `crowdsecurity/crowdsec:v1.8.3`, `gosentra:dev` (dibangun dari repo).
- VictoriaLogs: `-retentionPeriod=30d -memory.allowedBytes=256MiB`. Flag diterima: log startup menulis `-memory.allowedBytes="256MiB"` dan `limiting caches to 268435456 bytes`, dan `/metrics` menunjukkan `vm_allowed_memory_bytes 268435456`. Flag ini membatasi cache, bukan seluruh memori proses.
- CrowdSec: `DISABLE_AGENT=true`, `DISABLE_ONLINE_API=true`. LAPI praktis kosong: tidak ada bouncer, alert, atau decision buatan kami. 10.000 baris dikirim ke VictoriaLogs saja, jadi angka "setelah" CrowdSec sebenarnya masih angka idle.
- Beban: 10.000 baris (2,6 MB) dalam satu request per jalan, lalu satu query hitung. Ini **bukan uji beban**.
- Uji beban (50 agent, 500 event/detik) dan pengukuran di CT Proxmox 2 vCPU / 2 GB sungguhan adalah pekerjaan fase 7. Satu agent selama satu menit tidak mengatakan apa pun tentang 50 agent.

## Mengulang pengukuran

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\measure-idle-memory.ps1
docker compose -f deploy/docker-compose.dev.yml down
```

Skrip menunggu kedua layanan siap, diam 120 detik, mengambil sampel, mengirim 10.000 baris, menghitungnya lewat query, lalu mengambil sampel lagi. Container dibiarkan hidup; `down` mempertahankan volume. Untuk mengulang dari start pertama, volume `gosentra-dev_vlogs`, `gosentra-dev_crowdsec-data`, dan `gosentra-dev_crowdsec-config` harus dihapus lebih dulu. Puncak cgroup tetap bisa lebih rendah bila file image sudah ada di page cache.
