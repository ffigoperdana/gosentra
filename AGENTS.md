# Aturan untuk agent dan kontributor

Spec yang disetujui ada di `docs/DESIGN.md`; fakta protokol ada di `docs/protocol/wazuh-4.14.md`.

## Batasan proyek

- GoSentra 100% Rust. Tidak ada PHP, Node, atau JVM di runtime.
- Tidak ada secret di repo. Fixture selalu sintetis: IP dari `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; host `*.example.internal`.
- **Jangan menyalin atau menerjemahkan kode dari `wazuh/wazuh` maupun `wazuh/wazuh-qa` (GPLv2).** Implementasi ditulis dari `docs/protocol/wazuh-4.14.md`.
- Hanya TCP + AES. UDP dan Blowfish tidak dibuat.
- `MAX_MSG = 65536` byte per pesan, `MAX_PAYLOAD = 65408` byte.
- Dependensi harus bisa di-build statis ke `x86_64-unknown-linux-musl`: tanpa OpenSSL, rustls memakai `ring`.
- Runtime tokio: `worker_threads(2)`.
- Container `gosentra` di e2e dan uji beban memakai `mem_limit: 256m`. Tidak ada antrean, cache, atau label metrik tanpa batas.
- Baris log tidak boleh hilang diam-diam: yang dibuang dihitung di `gosentra_events_dropped_total`.
- Agent uji: paket `wazuh-agent=4.14.*` dari repositori apt resmi Wazuh 4.x.
- API spike tanpa autentikasi, default bind `127.0.0.1`, dan hanya hidup sampai fase 2.
- Versi crate: stabil terbaru saat ditambahkan; `Cargo.lock` di-commit.

## Menjalankan cargo

Mesin dev (Windows) tidak punya Rust, dan toolchain tidak boleh dipasang di host. Semua perintah cargo dijalankan di container `dev` (butuh Docker Desktop yang sedang jalan):

```powershell
.\scripts\dev.ps1 cargo test --workspace
.\scripts\dev.ps1 bash scripts/check.sh   # pemeriksaan lengkap: fmt, clippy, test
```

PowerShell menelan argumen `--` yang tidak dikutip; tulis `'--'` bila perlu meneruskannya ke cargo.

## Test dengan server yang berjalan

Keduanya membangun image rilis sendiri dan membersihkan container-nya sesudah selesai. Exit code 0 hanya bila semua lulus.

```powershell
.\scripts\e2e.ps1                              # lima skenario dengan agent Wazuh asli, sekitar 4 menit
.\scripts\e2e.ps1 -Scenario base,offline       # sebagian saja; keluarannya di tests/e2e/.out/
.\scripts\load.ps1 -Minutes 10                 # 50 agent simulasi, 500 baris per detik
.\scripts\load.ps1 -Minutes 3 -Outage          # VictoriaLogs dimatikan 60 detik di tengah
.\scripts\load.ps1 -Agents 1 -Rate 5000 -Minutes 2   # satu agent yang mengirim tanpa jeda
```

`load.ps1` adalah pengukuran: jangan jalankan bersama pekerjaan berat lain, dan jangan dua sekaligus. Ia butuh minimal 4 CPU, karena server memakai CPU 0 dan 1, generatornya CPU 2 dan 3.

Versi Rust dipin di `rust-toolchain.toml` dan tag image di `deploy/dev/Dockerfile`; keduanya diganti bersamaan, lalu image di-build ulang:

```powershell
docker compose -f deploy/docker-compose.dev.yml build
```

## Menjalankan git

`git` hanya ada lewat GitHub Desktop. Di tiap sesi PowerShell:

```powershell
$git = (Get-ChildItem "$env:LOCALAPPDATA\GitHubDesktop" -Filter git.exe -Recurse | Where-Object FullName -like '*\git\cmd\git.exe' | Sort-Object FullName -Descending | Select-Object -First 1).FullName
& $git status
```

Kerja di feature branch, bukan langsung di `main`.
