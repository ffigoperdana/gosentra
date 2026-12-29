# Pesan dari agent asli

Direkam pada 29 Desember 2026 dari paket `wazuh-agent` 4.14.12-1 di container `tests/e2e/agent`, dengan hostname `e2e-agent`. Container dan volumenya sudah dihapus.

- `client.keys`: baris agent uji itu. Key ini bukan secret: dibuat oleh `gosentra` untuk container sekali pakai tersebut dan tidak pernah dipakai di tempat lain.
- `startup.hex`: pesan `#!-agent startup`.
- `keepalive.hex`: keepalive pertama sesudahnya.

File `.hex` berisi satu pesan lengkap termasuk prefix `!<id>!`, tanpa prefix panjang frame. Bentuknya sama dengan hasil `--dump-frames-dir`.

Dump berhenti setelah 20 pesan per agent, sedangkan pada sambungan pertama keepalive baru datang sesudah 20 detik, jadi `scripts/e2e.ps1` biasanya tidak merekamnya. Kedua pesan ini diambil dengan me-restart container `gosentra` (folder dump dikosongkan) selagi agent berjalan: saat menyambung ulang, agent langsung mengirim keepalive setelah startup.
