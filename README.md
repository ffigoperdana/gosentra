# GoSentra

GoSentra adalah SIEM manager ringan berbasis Rust yang berbicara protokol Wazuh agent 4.14, sehingga agent stock bisa dipakai tanpa dimodifikasi. Targetnya mengumpulkan log server, mendeteksi aktivitas berbahaya, dan menyediakan blokir manual, dengan seluruh sisi pusat muat di satu container 2 vCPU / 2 GB RAM. Proyek ini masih di fase 0 (fondasi dan spike protokol) dan belum bisa dipakai.

Untuk menjalankan test, cukup Docker Desktop; Rust tidak perlu dipasang di host. Jalankan `.\scripts\dev.ps1 cargo test --workspace` untuk test saja, atau `.\scripts\dev.ps1 bash scripts/check.sh` untuk pemeriksaan lengkap (fmt, clippy, test) yang juga dipakai CI.

Rancangan lengkap, keputusan, dan fase kerja ada di [docs/DESIGN.md](docs/DESIGN.md). Fakta protokol yang menjadi dasar implementasi ada di [docs/protocol/wazuh-4.14.md](docs/protocol/wazuh-4.14.md).
