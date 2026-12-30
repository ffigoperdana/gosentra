# Keputusan dan sisa kecil fase 1

Tanggal: 30 Desember 2026.

Selama fase 1 dikerjakan, beberapa hal harus diputuskan tanpa bertanya dulu: plan-nya tidak menyebutkan, atau ternyata keliru. Semuanya ada di sini menurut urutan pembuatannya, masing-masing dengan akibatnya bila ternyata salah. Kalau ada yang tidak cocok, sebutkan nomornya.

Yang paling layak kamu baca: **K34, K35, K39, K46, K48, dan K55**. Akibatnya terasa saat memakai GoSentra, bukan hanya di dalam kode.

## Keputusan

### Persiapan

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K1 | Pesan pertama koneksi baru diperiksa pada salinan jendela anti-putar-ulang; jendela aslinya baru maju sesudah koneksi lama habis dibaca | kalau tidak, baris terakhir koneksi lama ditolak sebagai rekaman | satu urutan di `session.rs` diubah |
| K2 | Build statis `gosentra-store` dibuktikan sekali di Task 1 | CI baru mencakupnya sejak Task 2 | tidak ada |
| K3 | Kerja langsung di branch `fase-1`, tanpa worktree, satu pekerja pada satu waktu | tidak ada yang lain memakai folder ini | tidak ada |

### Database, token, dan enrollment

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K4 | Empat catatan kecil Task 1 dikerjakan di Task 2 | Task 2 pemakai pertamanya | perubahan Task 2 sedikit lebih besar |
| K5 | `agent list` dan `reset-counter` gagal bila database tidak ada, sedangkan `token create` membuatnya; nama yang ditolak saat enrollment ikut dicatat | token boleh dibuat sebelum server pertama kali jalan | salah ketik `--data-dir` pada `token create` menghasilkan token yang tidak berguna; path-nya tetap tampil |

### Hitungan pesan dan anti-putar-ulang

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K6 | Batas mundur 20.000 pesan diukur dari hitungan tertinggi yang pernah diterima | sesuai keputusan 4 di plan; rancangan awalnya belum menjaminnya | agent yang dua kali mati listrik sebelum mengejar bisa butuh `reset-counter` |
| K7 | Balasan `#!-req` kosong dibaca sebagai balasan kosong, bukan keepalive | dulu terbaca sebagai nama sistem "req" | satu cabang kode |
| K8 | Izin `reset-counter` ditarik lagi begitu agent tersambung normal, dan tidak berlaku selagi agent tersambung | di plan izin itu tidak kedaluwarsa, jadi rekaman lama bisa memakainya | operator mengulang perintahnya |

### Sesi agent dan antrean

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K9 | "Terakhir terlihat" adalah pesan sah terbaru dari koneksi mana pun milik agent itu | kalau tidak, agent yang tertahan tampak mati, atau yang mati tampak hidup | arti satu field |
| K10 | Event inventory ikut dihitung ke batas antrean | tanpa itu satu agent bisa menghabiskan memori | satu field |
| K11 | Reset hitungan hanya diberikan saat tidak ada koneksi yang masih hidup atau dikuras | mencegah dua koneksi berebut hitungan | satu syarat |
| K12 | Menguras koneksi lama paling lama 10 detik | tanpa batas, orang yang punya rekaman bisa membungkam agent | koneksi lama yang sangat lambat kehilangan sisa barisnya |
| K13 | Agent yang masih menunggu jawaban tetap terdaftar tersambung | saat VictoriaLogs mati, agent hidup akan tampak `disconnected` | satu aturan daftar |
| K14 | Dua catatan satu baris ikut dikerjakan di Task 5 | kecil | tidak ada |
| K15 | Peringatan dibatasi per agent, dan kesalahan internal saat enrollment tidak dibatasi | pembatas bersama bisa menyembunyikan gangguan server | beberapa field pembatas |

### Membaca log

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K16 | Request dua bagian (`GET /x`) tetap dibaca URL-nya | kalau tidak, client bisa menyembunyikan URL | satu cabang kode |
| K17 | Format BunkerWeb dikenali dari kata kedua `-`; method boleh memuat `-` dan `_`; baris yang terpotong sesudah status tetap dibaca | scanner bisa mengirim IP sebagai Host | aturan kecil |
| K18 | Baris request dibaca selonggar nginx melayaninya, termasuk spasi berlebih | trik spasi akan menyembunyikan URL scanner | satu fungsi |
| K19 | Dari rantai `X-Forwarded-For`, dipakai deretan alamat sah terpanjang di ujung kanan | aturan plan membiarkan client bersembunyi di balik alamat proxy | satu fungsi |
| K20 | Tiga catatan kecil Task 7 ikut dikerjakan | kecil | tidak ada |
| K21 | Nilai JSON yang tidak terbaca mengosongkan satu field saja, bukan seluruh baris | client bisa lolos dari rule dengan satu nilai rusak | satu fitur pustaka |
| K22 | Objek JSON dengan satu nama key khusus milik pustaka `serde_json` membuat barisnya tersimpan tanpa field | field kosong, tidak pernah salah; hanya kena aplikasi yang mencatat key buatan client | satu fungsi |
| K23 | IP dan user di log SSH hanya dibaca dari bentuk pesan yang dikenal | aturan plan menghasilkan alamat palsu pada dua jenis pesan | sebagian pesan SSH tersimpan tanpa IP |
| K24 | Baris nginx error 2.000 byte atau lebih disimpan tanpa IP dan request | nginx memotong di 2.048 byte, sisanya bisa karangan client | satu angka |
| K25 | `message repeated N times` dari rsyslog dibuka isinya | bawaan Ubuntu; tanpa ini brute force tidak terlihat | satu fungsi |
| K26 | IP SSH di akhir baris hanya dipercaya dalam 256 byte pertama | mencegah alamat palsu dari nama user yang panjang | satu angka |
| K27 | Field nginx error hanya diisi bila seluruh baris berbentuk seperti buatan nginx | sama | sebagian baris tersimpan tanpa field |
| K28 | Tiga hal kecil Task 8 ikut dikerjakan | kecil | tidak ada |
| K29 | Syslog BusyBox (Alpine) dibiarkan sebagai batas yang ditulis | servermu Linux modern dengan rsyslog atau journald | IP SSH palsu di server seperti itu |

### IP asli client dan GeoIP

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K30 | Paling banyak satu lompatan Cloudflare dilewati dalam rantai alamat | tanpa batas, Cloudflare Worker bisa menuduh alamat mana pun | satu fungsi |
| K31 | Tidak ada GeoIP bila IP-nya masih IP proxy; baris kosong dihitung "diabaikan"; isi event hanya dicatat pada tingkat debug | menghindari lokasi yang menyesatkan dan log yang membengkak | kecil |
| K32 | Perbaikan runbook, urutan pemeriksaan, dan dua test Task 9 ikut dikerjakan | kecil | tidak ada |

### Pengiriman ke VictoriaLogs, status, dan berhenti

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| K33 | Jawaban 400 dari VictoriaLogs yang dikenal sebagai gangguan diulang; 400 lain berarti barisnya ditolak dan dihitung | sebaliknya satu kumpulan baris rusak bisa menyumbat pengiriman selamanya | satu daftar |
| **K34** | Header Cloudflare dipercaya untuk **semua** situs sampai fase 5 | dari log saja tidak bisa dibedakan, dan blokir masih manual | IP yang salah pada situs DNS-only; lihat butir 3 di laporan |
| **K35** | Agent `active` bila pesan sahnya masih baru, termasuk saat ia tertahan karena VictoriaLogs mati | agent-nya memang hidup | status bisa terbaca keliru; `gosentra_vlogs_up` menunjukkan sebabnya |
| K36 | Saat berhenti: 6 detik untuk mengirim sisa, lalu paling lama 2 detik untuk menyimpan status | docker memaksa berhenti sesudah 10 detik | dua angka |
| K37 | Saluran antara pembaca dan pengirim hanya 128 baris | baris jadi bisa empat kali lebih besar dari teks aslinya | satu angka |
| K38 | Catatan kecil Task 10 dan 11 ikut dikerjakan, di antaranya metrik memori mengikuti service-nya sendiri; `agent list` tidak menampilkan waktu pendaftaran | kecil | satu kolom |

### Uji dengan agent asli

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| **K39** | Fakta di plan bahwa agent "ditahan" tanpa kehilangan **dinyatakan salah** dan diberi koreksi bertanggal; bunyi keputusan 9 yang kamu setujui tidak diubah | terukur dengan agent asli | lihat butir 1 di laporan |
| K40 | Skenario `outage` memakai antrean bawaan dan tidak boleh kehilangan satu baris pun; skenario kelima, `backpressure`, memakai antrean kecil pada 10 baris per detik | kombinasi di plan meminta lebih dari yang sanggup ditahan agent | batas 1024 baris hanya didokumentasikan, tidak diuji di skenario |
| K41 | Satu baris hilang per terputusnya agent ditoleransi di dua skenario dan dicetak sebagai catatan | terbukti hilang di dalam agent (10 dari 72 pembekuan) | cacat GoSentra yang menghilangkan tepat satu baris hanya muncul sebagai catatan |
| K42 | Tidak ada metrik lompatan nomor pesan di fase 1 | fitur baru dengan banyak kasus khusus | diganti oleh K55 |
| K43 | Jawaban ke agent menunggu semua kirimannya terbaca, paling lama 4 detik bila jawaban terakhir belum lewat 26 detik (awalnya 5 dan 30) | jawaban yang terlambat membuat agent menutup koneksi dan ratusan baris hilang | jawaban datang sedikit lebih lambat; celah sempit yang tersisa dihitung sebagai `failed` |
| K44 | Koneksi yang sudah ditutup agent saat dijawab tidak dihitung sebagai kehilangan | memang tidak ada yang hilang | satu cabang kode |
| K45 | Catatan kecil Task 12 ikut dikerjakan; dua yang terakhir di `e2e.ps1` pindah ke Task 13 | menjaga uji itu sendiri | satu kali uji tambahan |

### Uji beban dan review akhir

| No | Keputusan | Alasan | Bila salah |
|---|---|---|---|
| **K46** | Lonjakan dan laju tinggi pada agent asli diselesaikan dengan **panduan setelan**, bukan perubahan di GoSentra | barisnya dibuang di dalam agent sebelum dikirim | kehilangan tetap terjadi di server yang tidak kamu atur; lihat butir 1 di laporan |
| K47 | Uji beban gagal bila ada baris ganda padahal tidak ada permintaan ke VictoriaLogs yang gagal | plan hanya menghitung baris unik | alarm palsu di skrip pengukuran |
| **K48** | Uji beban dijalankan di mesin dev; angka untuk CT Proxmox menyusul di fase 7 | sesuai pembagian fase di desain | kapasitas di CT bisa lebih rendah dari yang tertulis |
| K49 | Sebelas catatan kecil Task 13 dan tiga catatan tentang kalimat laporan ikut dikerjakan | sebagian besar kalimat yang menjadi dasar keputusanmu | tidak ada |
| K50 | Review akhir memakai Opus, model yang kamu pilih untuk sesi ini | cara kerjanya meminta model terkuat yang tersedia | tidak ada |
| K51 | Putaran perbaikan terakhir mencakup tiga temuan penting dan dua belas hal kecil | semuanya ditemui pemilik atau operator | review ulang lebih besar |
| K52 | Kesalahan database di log dibatasi untuk seluruh server, bukan per agent; jumlah yang ditahan ikut dicetak | agent yang menyambung ulang tiap 10 detik lolos dari batas per agent | satu pembatas |
| K53 | Folder rekaman yang sudah ada tidak diubah haknya; hanya file dan folder baru yang dibuat tertutup | folder itu mungkin milik orang lain | rekaman lama tetap terbaca oleh yang berhak atas foldernya |
| K54 | Petunjuk pemilik file database ditulis di pesan error, bukan hanya di runbook | di situlah operator melihatnya | satu kalimat |
| **K55** | Usulan metrik untuk fase 2 diganti: **alert dari event `Agent buffer`** milik agent, dan cara membaca `drops` | baris yang dibuang agent tidak pernah mendapat nomor pesan (terukur), jadi lompatan nomor hampir tidak menunjukkan apa-apa | satu metrik dibuat belakangan |
| K56 | Sembilan catatan dari review ulang terakhir langsung dibetulkan, dan satu kalimat tentang cara membuat backup ditambahkan | yang terpenting: contoh untuk host BunkerWeb membuat agent tidak mau start | perubahan ini diuji (contoh konfigurasi dengan agent asli, dan pemeriksaan lengkap), tetapi tidak direview terpisah |

## Sisa kecil yang ditunda

Tidak ada yang menghalangi fase 2. Tiap butir sudah dinilai di review akhir.

**Untuk fase 2** (alur Tambah Agent dan dashboard)

- Belum ada perintah untuk menghapus agent, atau melihat dan membatalkan token. Server yang sudah pensiun tetap tampil `disconnected`.
- Baris token lama di database tidak pernah dihapus. Tumbuhnya lambat.
- Pendaftaran agent tidak boleh terpotong di tengah jalan. Pemanggil lewat HTTP harus menjalankannya sebagai task tersendiri.
- `gosentra_vlogs_up` hanya berubah saat ada baris dikirim. Pemeriksaan berkala lebih baik.
- Pencarian ke VictoriaLogs menampung seluruh jawabannya; halaman log butuh aliran bertahap dan batas ukuran.
- Live tail dan rule butuh cabang berbatas di pipeline.
- `/metrics` masih satu alamat dengan API spike yang tanpa login. Pisahkan sebelum dibaca dari mesin lain.
- "Tersambung" punya dua arti: sesi yang hidup, dan status tersimpan yang bisa tertinggal 10 detik. Dashboard harus memilih satu.

**Koneksi dan status**

- Agent yang tertahan selagi menunggu jawaban diperiksa 100 kali per detik.
- Sesudah macet lebih dari sekitar 26 detik, agent yang terus mengirim cepat baru dijawab lagi sesudah menyambung ulang sekali. Dengan `notify_time` jauh di atas 20 detik, ini bisa berulang terus.
- Kelonggaran waktu jawaban sekitar 2 detik untuk agent yang mengirim tanpa jeda; yang terkena adalah agent dengan `client_buffer` dinaikkan atau dimatikan.
- `last_seen_at` hanya bergerak maju, jadi jam server yang sekali salah ke masa depan membuatnya tertahan di sana.
- Sesudah `reset-counter`, `last_seen_at` bisa sebentar lebih tua dari waktu tersambung.
- Pembatalan izin reset ditunggu sebelum jawaban pertama, paling lama 5 detik.
- Rekaman yang ditolak bisa membuat agent yang datang pada saat yang sama harus mencoba sekali lagi.
- Koneksi yang menunggu lalu digantikan koneksi baru bisa kurang dihitung.

**Log dan metrik milik GoSentra**

- Jumlah peringatan yang ditahan baru tercetak bersama peringatan berikutnya. Metriknya tetap benar.
- Pembatas peringatan "hitungan ditolak" dipakai bersama semua agent, jadi peringatan satu agent bisa tertutup sampai semenit.
- Kesalahan enrollment saat database bermasalah, dan kegagalan menerima koneksi baru (sampai 10 baris per detik per port), tidak dibatasi.
- Kalimat "at least" saat berhenti juga muncul bila tidak ada baris yang tertinggal, dan jumlahnya menyebut event rusak dan inventory sebagai "log lines".
- Metrik penolakan dinaikkan di dalam fungsi pencatat log.

**Membaca log**

- Format BunkerWeb lama: nama user yang berisi spasi kehilangan kata pertamanya.
- Baris nginx error dari request tanpa header Host bisa menampilkan `host` yang salah.
- Baris nginx dari proxy mail dan UDP tidak mendapat IP.
- File ASN yang dipasang sebagai database kota terbuka tanpa error, tetapi tidak menghasilkan apa-apa.
- Objek JSON seperti di K22 membuat barisnya tersimpan tanpa field; test-nya hanya memeriksa satu field.

**Penyimpanan dan start pertama**

- File `-wal` dan `-shm` dari database yang dipulihkan mempertahankan hak aksesnya. Foldernya sendiri sudah tertutup.
- Mati tepat di antara penulisan `authd.key` dan `authd.crt` pada start pertama menghalangi start berikutnya. Pesan error-nya menyebut file yang harus dihapus.
- `gosentra-store` memakai satu fungsi `sqlx` yang tidak resmi; periksa saat pustakanya diperbarui.
- Pesan `req` yang diakhiri baris baru masih terbaca sebagai keepalive. Agent asli tidak mengirimnya.

**Test dan skrip**

- Tidak ada test untuk: kunci enrollment yang dilepas terlalu cepat, pembatas pada pesan rsync yang dilewati, `AgentIdChanged`, dan slot enrollment sesudah batas waktu.
- Property test anti-putar-ulang hanya mencakup jalur biasa.
- Satu test CLI membaca log tanpa batas waktu, dan satu pembantu test punya cabang mati.
- Beberapa pembantu kecil ada dua kali di `load.ps1` dan `e2e.ps1`, serta di `tools.sh` dan `lib.sh`.
