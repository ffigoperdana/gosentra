# Fase 0 — Fondasi + Spike Protokol Wazuh 4.14 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Membuktikan bahwa Wazuh agent 4.14 stock bisa enroll, terhubung, mengirim log, merespons probe rsync, dan menjalankan active response terhadap server Rust buatan sendiri, serta bahwa VictoriaLogs + CrowdSec LAPI muat di anggaran memori.

**Architecture:** Crate `gosentra-proto` berisi protokol murni tanpa I/O (key, codec, framing, pesan). `gosentra-ingest` membungkusnya jadi server authd (1515/TLS) dan remoted (1514/TCP). `gosentra-server` adalah binary `gosentra` dengan API spike sementara untuk dipakai test end-to-end melawan agent asli di Docker.

**Tech Stack:** Rust stable (di-build di dalam Docker, karena mesin dev tidak punya Rust), tokio, tokio-rustls + rcgen (provider `ring`), RustCrypto (`aes`, `cbc`, `md-5`, `sha1`), `flate2` (backend bawaan miniz_oxide), `bytes`, `serde`/`serde_json`, `clap`, `axum`, `tracing`, `proptest`. Docker Compose untuk dev dan e2e.

**Spec:** `docs/DESIGN.md` (salinan plan yang disetujui; dibuat di Task 1; lokasi file sumbernya diberikan saat dispatch). Fakta protokol ada di Lampiran A spec dan diperluas ke `docs/protocol/wazuh-4.14.md` di Task 1.

## Global Constraints

- GoSentra 100% Rust. Tidak ada PHP/Node/JVM di runtime.
- Mesin dev (Windows) **tidak punya Rust**. Semua perintah cargo dijalankan lewat `.\scripts\dev.ps1 <perintah>` (container `dev`). Jangan memasang toolchain di host. Pemeriksaan lengkap (fmt, clippy, test) = `.\scripts\dev.ps1 bash scripts/check.sh`. PowerShell menelan argumen `--` yang tidak dikutip; tulis `'--'` bila perlu meneruskannya ke cargo.
- `git` hanya ada lewat GitHub Desktop. Di tiap sesi PowerShell, set dulu:
  `$git = (Get-ChildItem "$env:LOCALAPPDATA\GitHubDesktop" -Filter git.exe -Recurse | Where-Object FullName -like '*\git\cmd\git.exe' | Sort-Object FullName -Descending | Select-Object -First 1).FullName`
  lalu panggil `& $git ...`. Branch awal `main`; kerja di branch `fase-0`.
- Tidak ada secret di repo. Fixture selalu sintetis: IP dari `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`; host `*.example.internal`.
- **Tidak menyalin atau menerjemahkan kode dari `wazuh/wazuh` maupun `wazuh/wazuh-qa` (GPLv2).** Implementasi ditulis dari `docs/protocol/wazuh-4.14.md`.
- Hanya TCP + AES. UDP dan Blowfish tidak dibuat.
- `MAX_MSG = 65536` byte per pesan, `MAX_PAYLOAD = 65408` byte.
- Dependensi harus bisa di-build statis ke `x86_64-unknown-linux-musl`: tanpa OpenSSL, rustls memakai `ring`.
- Runtime tokio: `worker_threads(2)`.
- Container `gosentra` di e2e memakai `mem_limit: 256m`.
- Agent uji: paket `wazuh-agent=4.14.*` dari repositori apt resmi Wazuh 4.x.
- API spike tanpa autentikasi, default bind `127.0.0.1`, dan hanya hidup sampai fase 2.
- Versi crate: stabil terbaru saat ditambahkan; `Cargo.lock` di-commit.

## Review Focus

Lima kondisi yang tersirat di spec, paling mungkin terjadi di lapangan, dan masing-masing sudah diberi test di task pemilik kodenya:

1. **Baris log berisi byte non-UTF-8** (payload bot scan sering begitu) → event tetap diteruskan utuh, tidak dibuang, tidak panic. (Task 4, Task 6)
2. **Frame TCP terpotong di beberapa `read`** atau dua frame menempel → dirakit dengan benar. (Task 3, Task 6)
3. **Panjang frame 0 atau > 65536, dan "zlib bomb"** (ciphertext kecil yang mengembang besar) → ditolak sebelum alokasi besar; koneksi ditutup. (Task 3, Task 6)
4. **Agent tak dikenal atau key salah** → koneksi ditutup, tidak ada event, tidak panic. (Task 6)
5. **Dua koneksi dengan agent id yang sama** (agent restart cepat) → koneksi baru menggantikan yang lama. (Task 6)

Tambahan di jalur enrollment: request tanpa newline sebesar 8 KB dan password salah. (Task 5)

---

## Struktur file

```
gosentra/
  Cargo.toml, Cargo.lock, rust-toolchain.toml, .gitignore, .gitattributes, AGENTS.md, README.md
  Dockerfile                               image runtime statis (Task 7)
  .github/workflows/ci.yml                 fmt + clippy + test (Task 1)
  scripts/dev.ps1                          jalankan perintah di container dev (Task 1)
  scripts/check.sh                         fmt + clippy + test, dipakai dev dan CI (Task 1)
  scripts/e2e.ps1                          jalankan e2e (Task 8)
  scripts/measure-idle-memory.ps1          ukur memori (Task 9)
  deploy/dev/Dockerfile                    image toolchain Rust + musl (Task 1)
  deploy/docker-compose.dev.yml            dev (Task 1) + victoria-logs, crowdsec (Task 9)
  deploy/systemd/gosentra.service          (Task 7)
  crates/gosentra-proto/src/
    lib.rs, error.rs
    keys.rs        AgentKey, DerivedKey, validasi nama, generator key      (Task 2)
    enroll.rs      request/response authd                                  (Task 2)
    secure.rs      encode/decode pesan aman, Counters                      (Task 3)
    frame.rs       framing TCP u32 LE                                      (Task 3)
    control.rs     pesan control agent + balasan manager                   (Task 4)
    event.rs       envelope <mq>:<lokasi>:<pesan>                          (Task 4)
    rsync.rs       pesan sinkronisasi                                      (Task 4)
    ar.rs          pesan active response                                   (Task 4)
  crates/gosentra-proto/tests/fixtures/    vektor dari agent asli          (Task 8)
  crates/gosentra-ingest/src/
    lib.rs
    keystore.rs    KeyStore berbasis file format client.keys               (Task 5)
    authd.rs       server enrollment TLS                                   (Task 5)
    remoted.rs     server pesan aman, sesi, IngestEvent                    (Task 6)
  crates/gosentra-server/src/
    main.rs        CLI + runtime                                           (Task 7)
    spike.rs       state + router API spike                                (Task 7)
  tests/e2e/
    compose.yml, agent/Dockerfile, agent/entrypoint.sh,
    runner/Dockerfile, runner/run.sh                                       (Task 8)
  docs/
    DESIGN.md, protocol/wazuh-4.14.md, reference/ (gitignored)             (Task 1)
    measurements/fase-0-memory.md, fase-0-gate.md                          (Task 9)
```

---

### Task 1: Fondasi repo dan toolchain di Docker

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`, `.gitignore`, `.gitattributes`, `AGENTS.md`, `README.md`, `scripts/dev.ps1`, `scripts/check.sh`, `deploy/dev/Dockerfile`, `deploy/docker-compose.dev.yml`, `.github/workflows/ci.yml`, `crates/gosentra-proto/Cargo.toml`, `crates/gosentra-proto/src/lib.rs`, `crates/gosentra-proto/src/error.rs`, `docs/DESIGN.md`, `docs/protocol/wazuh-4.14.md`
- Create (tidak di-commit): `docs/reference/1.jpg`, `2.jpg`, `3.jpg`

**Interfaces:**
- Produces: perintah `.\scripts\dev.ps1 cargo <args>`; crate `gosentra-proto` dengan `pub enum ProtoError` (di `error.rs`, lewat `thiserror`) bervarian `UnsupportedEncryption`, `Decrypt`, `Inflate`, `ChecksumMismatch`, `TooLarge`, `Malformed(&'static str)`.

- [x] **Step 1: Inisialisasi repo.** Sudah dilakukan controller: commit awal berisi plan ini di `main`, branch kerja `fase-0` aktif.
- [ ] **Step 2: Tulis `deploy/dev/Dockerfile`**: `FROM rust:1-bookworm`; `apt-get install -y musl-tools`; `rustup component add rustfmt clippy`; `rustup target add x86_64-unknown-linux-musl`; `WORKDIR /work`.
- [ ] **Step 3: Tulis `deploy/docker-compose.dev.yml`** dengan satu service `dev`: build `deploy/dev`, volume `..:/work`, named volume `cargo-registry:/usr/local/cargo/registry` dan `cargo-target:/work/target`, `working_dir: /work`.
- [ ] **Step 4: Tulis `scripts/dev.ps1`**: satu baris, `docker compose -f "$PSScriptRoot\..\deploy\docker-compose.dev.yml" run --rm dev @args`, lalu `exit $LASTEXITCODE`.
- [ ] **Step 5: Catat versi toolchain.** Jalankan `.\scripts\dev.ps1 rustc --version`. Ganti tag image di `deploy/dev/Dockerfile` menjadi `rust:<versi yang dicetak>-bookworm` supaya image dan toolchain selalu sama. Tulis `rust-toolchain.toml` dengan `channel` = versi itu, `components = ["rustfmt","clippy"]`, `targets = ["x86_64-unknown-linux-musl"]`.
- [ ] **Step 6: Workspace.** `Cargo.toml` root: `[workspace] resolver = "3"`, `members = ["crates/*"]`, `[workspace.package] version = "0.1.0"`, `edition = "2024"`, `publish = false` (tanpa field `license`; lisensi belum diputuskan pemilik); `[profile.release] lto = "thin"`, `strip = true` (tanpa `panic = "abort"`: panic di satu koneksi tidak boleh mematikan proses yang melayani semua agent). Crate `gosentra-proto` dengan `error.rs` (enum `ProtoError` di atas) dan satu test `error_messages_are_stable` yang memeriksa `ProtoError::Malformed("x").to_string() == "malformed message: x"`.
- [ ] **Step 7: Jalankan** `.\scripts\dev.ps1 cargo test --workspace`. Expected: `test result: ok. 1 passed`.
- [ ] **Step 8: Tulis `scripts/check.sh`** (`#!/usr/bin/env bash`, `set -euo pipefail`): `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`. Jalankan `.\scripts\dev.ps1 bash scripts/check.sh`. Expected: exit 0. Buktikan juga bahwa exit code non-nol diteruskan: `.\scripts\dev.ps1 false` lalu `$LASTEXITCODE` = 1.
- [ ] **Step 9: `.gitignore`**: `/target`, `/docs/reference/`, `*.db`, `*.db-wal`, `*.db-shm`, `/data/`, `.env`, `tests/e2e/.out/`. `.gitattributes`: `* text=auto eol=lf`, `*.ps1 text eol=crlf`.
- [ ] **Step 10: `AGENTS.md`**: aturan dari Global Constraints (tanpa secret, fixture sintetis, larangan menyalin kode GPLv2, cara menjalankan cargo dan git di mesin ini, kerja di feature branch). `README.md`: tiga paragraf (apa itu GoSentra, cara menjalankan test, tautan ke `docs/DESIGN.md`).
- [ ] **Step 11: Dokumen.** Salin plan yang disetujui ke `docs/DESIGN.md` apa adanya. Tulis `docs/protocol/wazuh-4.14.md` dari Lampiran A spec, dengan satu bagian per topik (enrollment, pesan aman, control, event, rsync, active response), tautan ke file sumber di tag `v4.14.12`, dan kolom "Terverifikasi ke agent asli?" yang semuanya masih "belum". Sertakan vektor di Task 2/3 sebagai "vektor turunan spec".
- [ ] **Step 12: Screenshot acuan.** Salin `1.jpg`, `2.jpg`, `3.jpg` (lokasi sumber diberikan saat dispatch) ke `docs/reference/` bila masih ada. Folder ini di-gitignore karena gambarnya memuat nama orang dan server milik pihak lain; deskripsi teksnya sudah ada di Lampiran C spec.
- [ ] **Step 13: `.github/workflows/ci.yml`**: pada `push` dan `pull_request`, job `check` di `ubuntu-latest`: checkout, pasang toolchain dari `rust-toolchain.toml`, lalu `bash scripts/check.sh`.
- [ ] **Step 14: Commit.** `& $git add -A; & $git commit -m "chore: scaffold workspace, dev container, docs"`. Periksa dulu dengan `& $git status --short` bahwa `docs/reference/` tidak ikut.

---

### Task 2: Key agent dan pesan enrollment (`gosentra-proto`)

**Files:**
- Create: `crates/gosentra-proto/src/keys.rs`, `crates/gosentra-proto/src/enroll.rs`
- Modify: `crates/gosentra-proto/src/lib.rs` (deklarasi modul), `crates/gosentra-proto/Cargo.toml` (`md-5`, `hex`, `rand`, `thiserror`)

**Interfaces:**
- Produces:
  ```rust
  // keys.rs
  pub struct AgentKey { pub id: String, pub name: String, pub ip: String, pub raw_key: String }
  impl AgentKey {
      pub fn parse_client_keys_line(line: &str) -> Result<AgentKey, ProtoError>;
      pub fn to_client_keys_line(&self) -> String;            // "id name ip key", tanpa newline
      pub fn derived(&self) -> DerivedKey;
  }
  pub struct DerivedKey(/* 47 byte ASCII */);
  impl DerivedKey { pub fn as_str(&self) -> &str; pub fn aes_key(&self) -> &[u8; 32]; }
  pub fn validate_agent_name(name: &str) -> Result<(), ProtoError>;
  pub fn generate_raw_key(rng: &mut impl rand::RngCore) -> String;   // 64 hex huruf kecil

  // enroll.rs
  pub struct EnrollRequest { pub password: Option<String>, pub name: String, pub version: Option<String>,
                             pub groups: Vec<String>, pub ip: Option<String>, pub key_hash: Option<String> }
  pub enum EnrollError { InvalidRequest, InvalidName(String), InvalidPassword, DuplicateName(String), Internal(String) }
  impl EnrollError { pub fn reason(&self) -> String; }
  pub fn parse_enroll_request(line: &str) -> Result<EnrollRequest, EnrollError>;
  pub fn enroll_ok(key: &AgentKey) -> String;
  pub fn enroll_err(err: &EnrollError) -> String;
  ```

- [ ] **Step 1: Tulis test yang gagal** di `keys.rs` dan `enroll.rs`:

  ```rust
  const LINE: &str = "001 web01 any 6dc6a55a3a1ea0cf02f4d44c2bbe2b0e1c5b2b6ad7b4d3a3a8f3f6b4b6a1c9d2";

  #[test] fn derives_key_from_client_keys_entry() {
      let k = AgentKey::parse_client_keys_line(LINE).unwrap();
      assert_eq!(k.derived().as_str(), "e5a65c0c12243495e57db58c87e43c0355ca7fce424e2b9");
      assert_eq!(k.derived().aes_key(), b"e5a65c0c12243495e57db58c87e43c03");
  }
  #[test] fn client_keys_line_round_trips() {
      assert_eq!(AgentKey::parse_client_keys_line(LINE).unwrap().to_client_keys_line(), LINE);
      assert!(AgentKey::parse_client_keys_line("001 web01 any").is_err());
  }
  #[test] fn validates_agent_names() {
      for ok in ["web01", "db-01.example.internal", "A_b"] { assert!(validate_agent_name(ok).is_ok()); }
      let long = "x".repeat(129);
      for bad in ["a", ".hidden", "has space", "semi;colon", long.as_str()] { assert!(validate_agent_name(bad).is_err()); }
  }
  #[test] fn generated_key_is_64_lower_hex() {
      let k = generate_raw_key(&mut rand::rng());
      assert!(k.len() == 64 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
  }

  #[test] fn parses_full_request() {
      let r = parse_enroll_request("OSSEC PASS: tok123 OSSEC A:'web01' V:'v4.14.12' G:'web,laravel' IP:'src'\n").unwrap();
      assert_eq!(r.password.as_deref(), Some("tok123"));
      assert_eq!((r.name.as_str(), r.version.as_deref(), r.ip.as_deref()), ("web01", Some("v4.14.12"), Some("src")));
      assert_eq!(r.groups, ["web", "laravel"]);
      assert!(r.key_hash.is_none());
  }
  #[test] fn parses_minimal_request() {
      let r = parse_enroll_request("OSSEC A:'web01'\n").unwrap();
      assert!(r.password.is_none() && r.groups.is_empty());
  }
  #[test] fn rejects_garbage_and_bad_names() {
      assert!(matches!(parse_enroll_request("HELLO\n"), Err(EnrollError::InvalidRequest)));
      assert!(matches!(parse_enroll_request("OSSEC A:'bad name'\n"), Err(EnrollError::InvalidName(_))));
  }
  #[test] fn formats_responses() {
      let k = AgentKey::parse_client_keys_line(LINE).unwrap();
      assert_eq!(enroll_ok(&k), format!("OSSEC K:'{LINE}'"));
      assert_eq!(enroll_err(&EnrollError::InvalidPassword), "ERROR: Invalid password. Unable to add agent");
      assert_eq!(enroll_err(&EnrollError::InvalidName("bad name".into())), "ERROR: Invalid agent name: bad name. Unable to add agent");
  }
  ```
- [ ] **Step 2: Jalankan** `.\scripts\dev.ps1 cargo test -p gosentra-proto`. Expected: gagal kompilasi (item belum ada).
- [ ] **Step 3: Implementasi `keys.rs`.** `K = md5hex(raw_key) + 15 karakter pertama md5hex(md5hex(name) + md5hex(id))`, semua hex huruf kecil. Nama: 2–128 karakter dari `[A-Za-z0-9._-]`, tidak diawali `.`. `id`: hanya digit, maksimal 8.
- [ ] **Step 4: Implementasi `enroll.rs`.** Field diparse berurutan A, V, G, IP, K; selain A opsional; awalan `OSSEC PASS: <password> ` opsional (password berakhir di spasi pertama). `enroll_ok` tanpa newline di akhir. `reason()` untuk `DuplicateName(n)` = `Duplicate agent name: n`; `InvalidRequest` = `Invalid request for new agent`.
- [ ] **Step 5: Jalankan** test, fmt, clippy. Expected: semua lulus.
- [ ] **Step 6: Commit** `feat(proto): agent keys and enrollment messages`.

---

### Task 3: Codec pesan aman dan framing (`gosentra-proto`)

**Files:**
- Create: `crates/gosentra-proto/src/secure.rs`, `crates/gosentra-proto/src/frame.rs`
- Modify: `crates/gosentra-proto/src/lib.rs`, `Cargo.toml` (`aes`, `cbc`, `flate2`, `bytes`; dev: `proptest`)

**Interfaces:**
- Consumes: `DerivedKey::aes_key()`, `ProtoError` (Task 1–2).
- Produces:
  ```rust
  // secure.rs
  pub const MAX_MSG: usize = 65536;
  pub const MAX_PAYLOAD: usize = 65408;
  pub struct Counters { pub global: u32, pub local: u16 }
  impl Counters { pub fn next(&mut self) -> (u32, u16); }
  pub struct Decoded { pub rand: u16, pub global: u32, pub local: u16, pub payload: Vec<u8> }
  pub fn split_agent_id(msg: &[u8]) -> Result<(Option<&str>, &[u8]), ProtoError>;  // memisah "!<id>!"
  pub fn decode(body: &[u8], key: &DerivedKey) -> Result<Decoded, ProtoError>;     // body diawali "#AES:"
  pub fn encode(payload: &[u8], key: &DerivedKey, counter: (u32, u16), rand: u16) -> Result<Vec<u8>, ProtoError>;
  pub(crate) fn pad_len(compressed_len: usize) -> usize;
  pub(crate) fn seal(compressed: &[u8], key: &DerivedKey) -> Vec<u8>;              // pad + enkripsi + "#AES:"

  // frame.rs
  pub fn split_frame(buf: &mut bytes::BytesMut) -> Result<Option<bytes::Bytes>, ProtoError>;
  pub fn write_frame(msg: &[u8], out: &mut bytes::BytesMut);
  ```

- [ ] **Step 1: Tulis test yang gagal.**

  ```rust
  // secure.rs
  const FRAME_HEX: &str = "2130303121234145533aa5f19cf58686a36863bb625aa4107237f257e356ca1d736963fa2951aa3332b15588\
  ea4f1bc97fb4d0fafd94c244c132836b716e3b158a6cf4e8d0c32b8c7954160c093d1a6314fe9c48a3a4fb703cd4037e\
  3c4b4913b9608caebf3701adcea99ddde418082c11d8aeb0fc642530690c";
  fn key() -> DerivedKey { AgentKey::parse_client_keys_line(
      "001 web01 any 6dc6a55a3a1ea0cf02f4d44c2bbe2b0e1c5b2b6ad7b4d3a3a8f3f6b4b6a1c9d2").unwrap().derived() }

  #[test] fn decodes_spec_vector() {
      let msg = hex::decode(FRAME_HEX).unwrap();
      assert_eq!(msg.len(), 122);
      let (id, body) = split_agent_id(&msg).unwrap();
      assert_eq!(id, Some("001"));
      let d = decode(body, &key()).unwrap();
      assert_eq!((d.rand, d.global, d.local), (12345, 1, 1));
      assert_eq!(d.payload, br#"#!-agent startup {"version":"v4.14.12"}"#);
  }
  #[test] fn message_without_id_prefix_has_none() {
      assert_eq!(split_agent_id(b"#AES:xx").unwrap(), (None, &b"#AES:xx"[..]));
      assert!(split_agent_id(b"!001#AES:").is_err());
  }
  #[test] fn encode_shape_and_round_trip() {
      let m = encode(b"#!-agent ack ", &key(), (7, 42), 999).unwrap();
      assert!(m.starts_with(b"#AES:") && (m.len() - 5) % 16 == 0);
      let d = decode(&m, &key()).unwrap();
      assert_eq!((d.rand, d.global, d.local, d.payload.as_slice()), (999, 7, 42, &b"#!-agent ack "[..]));
  }
  #[test] fn padding_rule() { assert_eq!((pad_len(103), pad_len(97), pad_len(96)), (1, 7, 8)); }
  #[test] fn counters_roll_over() {
      let mut c = Counters { global: 0, local: 9996 };
      assert_eq!(c.next(), (0, 9997));
      assert_eq!(c.next(), (1, 1));
  }
  #[test] fn rejects_tampering_and_wrong_key() {
      let mut m = encode(b"hello", &key(), (1, 1), 1).unwrap();
      let last = m.len() - 1; m[last] ^= 0x01;
      assert!(decode(&m, &key()).is_err());
      let other = AgentKey::parse_client_keys_line(
          "002 web02 any 0000000000000000000000000000000000000000000000000000000000000000").unwrap().derived();
      assert!(decode(&encode(b"hello", &key(), (1, 1), 1).unwrap(), &other).is_err());
  }
  #[test] fn rejects_unsupported_encryption() {
      assert!(matches!(decode(b":blowfish", &key()), Err(ProtoError::UnsupportedEncryption)));
  }
  #[test] fn preserves_non_utf8_payload() {
      let p = [0x66, 0xff, 0x00, 0x6f];
      assert_eq!(decode(&encode(&p, &key(), (1, 2), 3).unwrap(), &key()).unwrap().payload, p);
  }
  #[test] fn rejects_zlib_bomb() {           // 1 MiB nol terkompresi jadi ±1 KB
      let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
      std::io::Write::write_all(&mut e, &vec![0u8; 1 << 20]).unwrap();
      assert!(matches!(decode(&seal(&e.finish().unwrap(), &key()), &key()), Err(ProtoError::TooLarge)));
  }
  #[test] fn rejects_oversized_payload_on_encode() {
      assert!(matches!(encode(&vec![b'a'; MAX_PAYLOAD + 1], &key(), (1, 1), 1), Err(ProtoError::TooLarge)));
  }
  proptest! { #[test] fn round_trips(p in proptest::collection::vec(any::<u8>(), 0..2000),
                                      g in any::<u32>(), l in 0u16..=9999, r in any::<u16>()) {
      let d = decode(&encode(&p, &key(), (g, l), r).unwrap(), &key()).unwrap();
      prop_assert_eq!((d.payload, d.global, d.local, d.rand), (p, g, l, r));
  } }

  // frame.rs
  #[test] fn waits_for_complete_frame() {
      let mut b = BytesMut::from(&[0x05, 0, 0, 0, b'#', b'p'][..]);
      assert!(split_frame(&mut b).unwrap().is_none());
      b.extend_from_slice(b"ing");
      assert_eq!(&split_frame(&mut b).unwrap().unwrap()[..], b"#ping");
      assert!(b.is_empty());
  }
  #[test] fn splits_back_to_back_frames() {
      let mut b = BytesMut::new(); write_frame(b"one", &mut b); write_frame(b"three", &mut b);
      assert_eq!(&split_frame(&mut b).unwrap().unwrap()[..], b"one");
      assert_eq!(&split_frame(&mut b).unwrap().unwrap()[..], b"three");
  }
  #[test] fn rejects_bad_lengths_before_buffering() {
      assert!(matches!(split_frame(&mut BytesMut::from(&[0u8, 0, 0, 0][..])), Err(ProtoError::Malformed(_))));
      assert!(matches!(split_frame(&mut BytesMut::from(&65537u32.to_le_bytes()[..])), Err(ProtoError::TooLarge)));
  }
  #[test] fn writes_little_endian_prefix() {
      let mut b = BytesMut::new(); write_frame(b"#pong", &mut b);
      assert_eq!(&b[..], [5, 0, 0, 0, b'#', b'p', b'o', b'n', b'g']);
  }
  ```
- [ ] **Step 2: Jalankan** test. Expected: gagal kompilasi.
- [ ] **Step 3: Implementasi `secure.rs`**, mengikuti tata letak ini (urutan tidak boleh berubah):

  ```
  R  = format!("{rand:05}{global:010}:{local:04}:") + payload
  B  = md5hex(R) + R
  P  = "!" * pad_len(len(zlib(B))) + zlib(B)        pad_len(n) = 8 - (n % 8)   (hasilnya 1..=8)
  ct = AES-256-CBC(key = aes_key, IV = b"FEDCBA0987654321", PKCS#7)(P)
  keluaran = "#AES:" + ct
  ```
  Saat decode: buang semua `!` di depan, inflate dengan batas keluaran `MAX_MSG` (lebih dari itu → `TooLarge`), cek MD5 atas byte ke-32 dan seterusnya, lalu parse lebar tetap: rand 5 digit, global 10 digit, `:`, local 4 digit, `:`, sisanya payload. `Counters::next`: `if local >= 9997 { local = 0; global += 1 } local += 1`.
- [ ] **Step 4: Implementasi `frame.rs`.** Prefix `u32` little-endian. Panjang 0 → `Malformed("zero-length frame")`; panjang > `MAX_MSG` → `TooLarge`; keduanya diputuskan dari 4 byte prefix saja.
- [ ] **Step 5: Jalankan** test (termasuk proptest), fmt, clippy. Expected: lulus.
- [ ] **Step 6: Commit** `feat(proto): secure message codec and tcp framing`.

---

### Task 4: Pesan control, event, rsync, active response (`gosentra-proto`)

**Files:**
- Create: `crates/gosentra-proto/src/control.rs`, `event.rs`, `rsync.rs`, `ar.rs`
- Modify: `lib.rs`, `Cargo.toml` (`serde`, `serde_json`)

**Interfaces:**
- Produces:
  ```rust
  // control.rs
  pub const ACK: &str = "#!-agent ack ";
  pub struct Keepalive { pub uname: String, pub agent_version: Option<String>, pub config_md5: Option<String>,
                         pub merged_sum: Option<String>, pub agent_ip: Option<String> }
  pub enum AgentControl { Startup { version: Option<String> }, Shutdown, Keepalive(Keepalive),
                          RequestResponse { counter: String, body: String } }
  pub fn parse_control(payload: &[u8]) -> Option<AgentControl>;      // None bila tidak diawali "#!-"
  pub enum DbsyncReply { ChecksumFail, NoData }
  pub fn dbsync_reply(component: &str, kind: DbsyncReply, begin: &str, end: &str, id: i64) -> String;

  // event.rs
  pub struct EventEnvelope<'a> { pub mq: char, pub location: String, pub message: &'a [u8] }
  impl EventEnvelope<'_> { pub fn message_lossy(&self) -> std::borrow::Cow<'_, str>; }
  pub fn parse_event(payload: &[u8]) -> Result<EventEnvelope<'_>, ProtoError>;

  // rsync.rs
  pub enum RsyncMsg {
      IntegrityCheckGlobal { component: String, id: i64, begin: String, end: String, checksum: String },
      IntegrityCheckLeft   { component: String, id: i64, begin: String, end: String, checksum: String, tail: Option<String> },
      IntegrityCheckRight  { component: String, id: i64, begin: String, end: String, checksum: String },
      State                { component: String, data: serde_json::Value },
      IntegrityClear       { component: String, id: i64 },
  }
  pub fn parse_rsync(message: &[u8]) -> Result<RsyncMsg, ProtoError>;

  // ar.rs
  pub fn execd_message(origin_name: &str, command: &str, srcip: std::net::IpAddr) -> Result<String, ProtoError>;
  ```

- [ ] **Step 1: Tulis test yang gagal.**

  ```rust
  // control.rs
  const KA: &[u8] = b"#!-Linux |web01 |6.1.0-18-amd64 |#1 SMP Debian 6.1.76-1 |x86_64 [Debian GNU/Linux|debian: 12 (bookworm)] - Wazuh v4.14.12 / ab73af41699f13fdd81903b5f23d8d00\n\"env\":\"prod\"\nfd756ba04d9c32c8848d4608bec41251 merged.mg\n#\"_agent_ip\":192.0.2.10\n";
  #[test] fn parses_startup_and_shutdown() {
      assert!(matches!(parse_control(br#"#!-agent startup {"version":"v4.14.12"}"#),
          Some(AgentControl::Startup { version: Some(v) }) if v == "v4.14.12"));
      assert!(matches!(parse_control(b"#!-agent startup "), Some(AgentControl::Startup { version: None })));
      assert!(matches!(parse_control(b"#!-agent shutdown "), Some(AgentControl::Shutdown)));
  }
  #[test] fn parses_keepalive() {
      let Some(AgentControl::Keepalive(k)) = parse_control(KA) else { panic!() };
      assert!(k.uname.starts_with("Linux |web01 "));
      assert_eq!(k.agent_version.as_deref(), Some("v4.14.12"));
      assert_eq!(k.config_md5.as_deref(), Some("ab73af41699f13fdd81903b5f23d8d00"));
      assert_eq!(k.merged_sum.as_deref(), Some("fd756ba04d9c32c8848d4608bec41251"));
      assert_eq!(k.agent_ip.as_deref(), Some("192.0.2.10"));
  }
  #[test] fn keepalive_without_shared_config_has_no_sum() {
      let Some(AgentControl::Keepalive(k)) = parse_control(b"#!-Linux |h |k |b |x86_64 - Wazuh v4.14.12\nx merged.mg\n") else { panic!() };
      assert!(k.merged_sum.is_none() && k.config_md5.is_none());
  }
  #[test] fn parses_request_response_and_ignores_events() {
      assert!(matches!(parse_control(b"#!-req 1a2b ok done"),
          Some(AgentControl::RequestResponse { counter, body }) if counter == "1a2b" && body == "ok done"));
      assert!(parse_control(b"1:/var/log/x:hi").is_none());
  }
  #[test] fn formats_dbsync_reply() {
      assert_eq!(dbsync_reply("fim_file", DbsyncReply::NoData, "/etc/a", "/etc/z", 1700000000),
          r#"#!-fim_file dbsync no_data {"begin":"/etc/a","end":"/etc/z","id":1700000000}"#);
      assert!(dbsync_reply("fim_file", DbsyncReply::ChecksumFail, "a\"b", "z", 1).contains(r#""begin":"a\"b""#));
  }

  // event.rs
  #[test] fn parses_log_event() {
      let e = parse_event(br#"1:/var/log/nginx/access.log:203.0.113.7 - - "GET / HTTP/1.1" 200 5"#).unwrap();
      assert_eq!((e.mq, e.location.as_str()), ('1', "/var/log/nginx/access.log"));
      assert_eq!(e.message, &br#"203.0.113.7 - - "GET / HTTP/1.1" 200 5"#[..]);
  }
  #[test] fn unescapes_colon_in_location_and_keeps_colons_in_message() {
      let e = parse_event(br"1:C|:\logs\a.log:b:c").unwrap();
      assert_eq!((e.location.as_str(), e.message), (r"C:\logs\a.log", &b"b:c"[..]));
  }
  #[test] fn keeps_non_utf8_message_bytes() {
      let e = parse_event(&[b'1', b':', b'/', b'a', b':', 0x66, 0xff, 0x6f]).unwrap();
      assert_eq!(e.message, [0x66, 0xff, 0x6f]);
      assert_eq!(e.message_lossy(), "f\u{fffd}o");
  }
  #[test] fn rejects_missing_separator() { assert!(parse_event(b"1:/only-location").is_err()); assert!(parse_event(b"").is_err()); }

  // rsync.rs
  #[test] fn parses_all_message_types() {
      let g = parse_rsync(br#"{"component":"fim_file","type":"integrity_check_global","data":{"id":1700000000,"begin":"/etc/a","end":"/etc/z","checksum":"da39a3ee5e6b4b0d3255bfef95601890afd80709"}}"#).unwrap();
      assert!(matches!(g, RsyncMsg::IntegrityCheckGlobal { component, id: 1700000000, begin, .. } if component == "fim_file" && begin == "/etc/a"));
      let l = parse_rsync(br#"{"component":"fim_file","type":"integrity_check_left","data":{"id":1,"begin":"a","end":"m","tail":"n","checksum":"x"}}"#).unwrap();
      assert!(matches!(l, RsyncMsg::IntegrityCheckLeft { tail: Some(t), .. } if t == "n"));
      let s = parse_rsync(br#"{"component":"fim_file","type":"state","data":{"path":"/etc/a","timestamp":1}}"#).unwrap();
      assert!(matches!(s, RsyncMsg::State { data, .. } if data["path"] == "/etc/a"));
      assert!(matches!(parse_rsync(br#"{"component":"fim_file","type":"integrity_clear","data":{"id":9}}"#).unwrap(),
          RsyncMsg::IntegrityClear { id: 9, .. }));
  }
  #[test] fn rejects_unknown_type_and_bad_json() {
      assert!(parse_rsync(br#"{"component":"x","type":"nope","data":{}}"#).is_err());
      assert!(parse_rsync(b"not json").is_err());
  }

  // ar.rs
  #[test] fn formats_execd_message() {
      assert_eq!(execd_message("gosentra", "!firewall-drop", "203.0.113.7".parse().unwrap()).unwrap(),
          r#"#!-execd {"version":1,"origin":{"name":"gosentra","module":"wazuh-analysisd"},"command":"!firewall-drop","parameters":{"extra_args":[],"alert":{"data":{"srcip":"203.0.113.7"}}}}"#);
  }
  #[test] fn rejects_unsafe_command_names() {
      for bad in ["", "fire wall", "a;b", "../x", "$(id)"] {
          assert!(execd_message("gosentra", bad, "203.0.113.7".parse().unwrap()).is_err());
      }
  }
  ```
- [ ] **Step 2: Jalankan** test. Expected: gagal kompilasi.
- [ ] **Step 3: Implementasi `control.rs`.** Setelah `#!-`: `agent startup` → `Startup` (versi dari JSON bila ada); `agent shutdown` → `Shutdown`; `req <counter> <body>` → `RequestResponse`; selain itu → `Keepalive`. Keepalive: baris pertama = `uname`, dan bila mengandung ` / <32 hex>` di akhir, itu `config_md5` (tidak ikut `uname`); `agent_version` = teks setelah ` - Wazuh ` sampai spasi/akhir; `merged_sum` = token pertama pada baris berakhiran ` merged.mg` bila 32 hex (`x` → `None`); `agent_ip` = nilai setelah `#"_agent_ip":`. Byte non-UTF-8 dikonversi lossy. `dbsync_reply` menyusun JSON dengan urutan kunci `begin`, `end`, `id` dan meng-escape string lewat `serde_json`.
- [ ] **Step 4: Implementasi `event.rs`.** `mq` = byte pertama, harus diikuti `:`. Lokasi berakhir di `:` pertama yang tidak didahului `|`; `|:` di lokasi menjadi `:`. Sisanya = `message` (byte, tidak disentuh).
- [ ] **Step 5: Implementasi `rsync.rs` dan `ar.rs`.** `command` di `execd_message` hanya boleh `[A-Za-z0-9_-]+` dengan `!` opsional di depan; JSON disusun dengan urutan kunci persis seperti di test.
- [ ] **Step 6: Jalankan** test, fmt, clippy. Expected: lulus.
- [ ] **Step 7: Commit** `feat(proto): control, event, rsync and active-response messages`.

---

### Task 5: KeyStore dan server enrollment (`gosentra-ingest`)

**Files:**
- Create: `crates/gosentra-ingest/Cargo.toml`, `src/lib.rs`, `src/keystore.rs`, `src/authd.rs`
- Test: `crates/gosentra-ingest/tests/authd.rs`

**Interfaces:**
- Consumes: `AgentKey`, `generate_raw_key`, `parse_enroll_request`, `enroll_ok`, `enroll_err`, `EnrollError` (Task 2).
- Produces:
  ```rust
  pub struct KeyStore { /* Mutex<Vec<AgentKey>> + path */ }
  impl KeyStore {
      pub fn open(path: impl AsRef<std::path::Path>) -> std::io::Result<KeyStore>;  // membuat file bila belum ada
      pub fn enroll(&self, name: &str) -> Result<AgentKey, EnrollError>;
      pub fn get(&self, id: &str) -> Option<AgentKey>;
      pub fn list(&self) -> Vec<AgentKey>;
  }
  pub struct AuthdConfig { pub addr: std::net::SocketAddr, pub password: Option<String>, pub tls_dir: std::path::PathBuf }
  pub struct Authd { /* listener + acceptor */ }
  impl Authd {
      pub async fn bind(cfg: AuthdConfig, keys: std::sync::Arc<KeyStore>) -> std::io::Result<Authd>;
      pub fn local_addr(&self) -> std::net::SocketAddr;
      pub async fn run(self, shutdown: tokio_util::sync::CancellationToken);
  }
  ```

- [ ] **Step 1: Tulis test yang gagal.** Test unit `keystore.rs` (pakai `tempfile`):
  - `assigns_sequential_ids`: tiga `enroll` → id `001`, `002`, `003`; ip `any`; key 64 hex dan saling berbeda.
  - `persists_across_reopen`: `enroll("web01")`, `KeyStore::open` lagi pada file yang sama → `get("001")` sama persis; isi file = satu baris `to_client_keys_line()` + `\n`.
  - `reenroll_same_name_replaces_entry`: `enroll("web01")` dua kali → `list().len() == 1`, id kedua `002`, key berbeda, `get("001")` = `None`.
  - `rejects_invalid_name`: `enroll("bad name")` → `Err(EnrollError::InvalidName(_))`, file tetap kosong.

  Test integrasi `tests/authd.rs` (client `tokio-rustls` dengan verifier yang menerima sertifikat apa pun, hanya di test; helper `async fn ask(addr, request: &[u8]) -> String` yang menulis request, membaca sampai EOF):
  - `enrolls_and_persists`: password server `test-pass`; kirim `OSSEC PASS: test-pass OSSEC A:'web01' V:'v4.14.12'\n` → balasan cocok regex `^OSSEC K:'001 web01 any [0-9a-f]{64}'$`; `keys.get("001")` ada.
  - `rejects_wrong_password`: `OSSEC PASS: nope OSSEC A:'web01'\n` → `ERROR: Invalid password. Unable to add agent`; `keys.list()` kosong.
  - `rejects_missing_password_when_required`: `OSSEC A:'web01'\n` → balasan yang sama.
  - `allows_no_password_when_not_configured`: server tanpa password, `OSSEC A:'web01'\n` → `OSSEC K:'...`.
  - `rejects_invalid_name`: → `ERROR: Invalid agent name: bad name. Unable to add agent`.
  - `closes_on_oversized_request`: kirim 8192 byte `A` tanpa newline → balasan kosong atau diawali `ERROR:`; `keys.list()` kosong.
  - `reuses_tls_certificate`: `bind` dua kali dengan `tls_dir` yang sama → isi `authd.crt` identik.
- [ ] **Step 2: Jalankan** `.\scripts\dev.ps1 cargo test -p gosentra-ingest`. Expected: gagal kompilasi.
- [ ] **Step 3: Implementasi `keystore.rs`.** File berformat `client.keys` (satu `id name ip key` per baris). Id baru = id terbesar + 1 dengan format `{:03}`. Nama yang sudah ada → entri lama dihapus dan entri baru diterbitkan (keputusan fase 0; fase 1 menggantinya dengan token sekali pakai). Penulisan atomik: tulis ke file sementara di folder yang sama, `sync_all`, lalu `rename`.
- [ ] **Step 4: Implementasi `authd.rs`.** Sertifikat self-signed dibuat sekali dengan `rcgen` (`authd.crt`, `authd.key` di `tls_dir`, mode 0600 untuk key) dan dipakai ulang. rustls: provider `ring`, TLS 1.2 dan 1.3. Per koneksi: baca sampai `\n`, batas 4096 byte, timeout 30 detik; urutan cek = parse → password (bila dikonfigurasi, dibandingkan waktu-konstan) → `KeyStore::enroll`; tulis balasan, `shutdown()` TLS, tutup. Kegagalan satu koneksi tidak boleh menghentikan loop accept.
- [ ] **Step 5: Jalankan** test, fmt, clippy. Expected: lulus.
- [ ] **Step 6: Commit** `feat(ingest): keystore and tls enrollment server`.

---

### Task 6: Server pesan aman dan sesi agent (`gosentra-ingest`)

**Files:**
- Create: `crates/gosentra-ingest/src/remoted.rs`
- Modify: `src/lib.rs`
- Test: `crates/gosentra-ingest/tests/remoted.rs`, `crates/gosentra-ingest/tests/common/mod.rs` (agent tiruan)

**Interfaces:**
- Consumes: `KeyStore` (Task 5); `split_frame`, `write_frame`, `split_agent_id`, `decode`, `encode`, `Counters` (Task 3); `parse_control`, `ACK`, `dbsync_reply`, `parse_event`, `parse_rsync` (Task 4).
- Produces:
  ```rust
  pub struct RemotedConfig { pub addr: std::net::SocketAddr, pub probe_rsync_no_data: bool,
                             pub event_buffer: usize,                        // default 20_000
                             pub dump_frames_dir: Option<std::path::PathBuf> }
  pub enum IngestEvent {
      Connected    { agent_id: String, peer: std::net::SocketAddr },
      Disconnected { agent_id: String },
      Keepalive    { agent_id: String, info: gosentra_proto::control::Keepalive },
      Event        { agent_id: String, mq: char, location: String, message: Vec<u8> },
      RsyncState   { agent_id: String, component: String },
  }
  pub enum SendError { NotConnected, TooLarge }
  pub struct Remoted { /* listener + state */ }
  impl Remoted {
      pub async fn bind(cfg: RemotedConfig, keys: std::sync::Arc<KeyStore>)
          -> std::io::Result<(Remoted, tokio::sync::mpsc::Receiver<IngestEvent>)>;
      pub fn local_addr(&self) -> std::net::SocketAddr;
      pub fn handle(&self) -> RemotedHandle;
      pub async fn run(self, shutdown: tokio_util::sync::CancellationToken);
  }
  #[derive(Clone)] pub struct RemotedHandle { /* Arc<state> */ }
  impl RemotedHandle {
      pub fn send(&self, agent_id: &str, payload: Vec<u8>) -> Result<(), SendError>;
      pub fn connected(&self) -> Vec<String>;
  }
  ```

- [ ] **Step 1: Tulis agent tiruan** di `tests/common/mod.rs`, hanya memakai `gosentra-proto`: `FakeAgent::connect(addr, key: AgentKey)`, `send(&mut self, payload: &[u8])` (encode dengan counter naik, prefix `!<id>!`, frame), `send_raw_frame(&mut self, msg: &[u8])`, `write_bytes(&mut self, bytes: &[u8])`, `recv(&mut self) -> Option<Vec<u8>>` (payload ter-decode; `None` bila server menutup), `recv_raw(&mut self) -> Option<Vec<u8>>`, `recv_decoded(&mut self) -> Option<Decoded>`. Semua `recv*` memakai timeout 5 detik.
- [ ] **Step 2: Tulis test yang gagal** di `tests/remoted.rs` (tiap test: `KeyStore` di tempdir, `enroll("web01")`, `Remoted::bind` di `127.0.0.1:0`):
  - `startup_gets_ack`: kirim `#!-agent startup {"version":"v4.14.12"}` → `recv() == b"#!-agent ack "`; event pertama `Connected { agent_id: "001", .. }`.
  - `keepalive_gets_ack_and_event`: kirim keepalive contoh Task 4 → ack; event `Keepalive` dengan `agent_version == Some("v4.14.12")`.
  - `log_event_is_emitted`: kirim `1:/var/log/test/access.log:hello` → `Event { mq: '1', location: "/var/log/test/access.log", message: b"hello" }`; tidak ada balasan.
  - `non_utf8_log_is_preserved`: pesan `[0x66, 0xff, 0x6f]` → `message` identik.
  - `ping_gets_pong`: `send_raw_frame(b"#ping")` → `recv_raw() == b"#pong"`.
  - `unknown_agent_is_disconnected`: key dengan id `999` yang tidak ada di KeyStore → `recv()` = `None`; tidak ada event.
  - `wrong_key_is_disconnected`: id `001` tapi key lain → `recv()` = `None`; tidak ada event.
  - `missing_id_prefix_is_disconnected`: `send_raw_frame` berisi `#AES:...` tanpa `!001!` → `None`.
  - `oversized_frame_is_disconnected`: `write_bytes(&65537u32.to_le_bytes())` → `None`.
  - `frame_split_across_writes`: frame startup ditulis dalam 3 potong dengan jeda 50 ms → tetap dapat ack.
  - `second_connection_replaces_first`: agent A startup, lalu agent B (key sama) startup → `A.recv()` = `None`; `handle.send("001", ..)` diterima B; `handle.connected() == ["001"]`.
  - `send_delivers_and_counters_increase`: dua `handle.send("001", b"#!-force_reconnect".to_vec())` → dua `recv_decoded()` dengan payload itu, dan `(global, local)` kedua lebih besar dari yang pertama.
  - `send_to_unknown_agent_errors`: `handle.send("042", ..)` → `Err(SendError::NotConnected)`.
  - `replaced_session_does_not_emit_disconnected`: setelah B menggantikan A (skenario di atas), event yang diterima adalah `Connected`, `Connected`; tidak ada `Disconnected` dalam 500 ms, dan `connected() == ["001"]`.
  - `closed_connection_emits_disconnected`: tutup socket agent → event `Disconnected { agent_id: "001" }`; `connected()` kosong.
  - `rsync_probe_replies_no_data` (`probe_rsync_no_data: true`): kirim `5:syscheck:` + JSON `integrity_check_global` contoh Task 4 → `recv() == br#"#!-fim_file dbsync no_data {"begin":"/etc/a","end":"/etc/z","id":1700000000}"#`; lalu kirim `5:syscheck:` + JSON `state` → event `RsyncState { component: "fim_file", .. }`.
  - `rsync_is_silent_without_probe` (`false`): pesan global yang sama → tidak ada balasan dalam 500 ms.
  - `dumps_inbound_frames` (`dump_frames_dir: Some(dir)`): setelah startup, `dir/001-0001.hex` berisi hex huruf kecil dari pesan yang dikirim (tanpa prefix panjang).
- [ ] **Step 3: Jalankan** test. Expected: gagal kompilasi.
- [ ] **Step 4: Implementasi `remoted.rs`.**
  - Satu task per koneksi: baca ke `BytesMut`, `split_frame` berulang.
  - `#ping` → balas frame `#pong` tanpa enkripsi.
  - Selain itu: `split_agent_id` (tanpa id → tutup), ambil key dari `KeyStore`, `decode`. Gagal di tahap mana pun → log `warn` lalu tutup; tidak ada event.
  - Pesan valid pertama mendaftarkan sesi (`Connected`); sesi lama dengan id sama ditutup dulu. `Disconnected` hanya dikirim bila sesi yang berakhir masih sesi terdaftar untuk id itu, supaya penutupan sesi lama tidak menimpa status sesi baru.
  - Payload: `parse_control` → `Startup`/`Keepalive` dibalas `ACK`, `Shutdown` dan `RequestResponse` tidak dibalas. Bukan control → `parse_event`; `mq == '5'` → `parse_rsync` (dan balas `no_data` untuk `IntegrityCheckGlobal` bila probe aktif; `State` → `RsyncState`); `mq` lain → `Event`.
  - Kirim ke agent: `encode` dengan `Counters` milik sesi, awal `global` = detik Unix saat sesi dibuat, `local` = 0; `rand` acak; lalu `write_frame`. Penulisan lewat satu task penulis per sesi (channel berbatas 256).
  - Event dikirim dengan `mpsc::Sender::send().await` pada channel berkapasitas `event_buffer`, sehingga pembacaan socket tertahan saat penuh.
  - `dump_frames_dir`: 20 pesan masuk pertama per agent ditulis sebagai `<id>-<nnnn>.hex`.
- [ ] **Step 5: Jalankan** test, fmt, clippy. Expected: lulus, termasuk bila diulang 20 kali (`cargo test -p gosentra-ingest --test remoted -- --test-threads=4` dalam loop) tanpa kegagalan acak.
- [ ] **Step 6: Commit** `feat(ingest): secure message server and agent sessions`.

---

### Task 7: Binary `gosentra`, API spike, image statis, unit systemd

**Files:**
- Create: `crates/gosentra-server/Cargo.toml`, `src/main.rs`, `src/spike.rs`, `Dockerfile`, `.dockerignore`, `deploy/systemd/gosentra.service`

**Interfaces:**
- Consumes: `KeyStore`, `Authd`, `AuthdConfig`, `Remoted`, `RemotedConfig`, `RemotedHandle`, `IngestEvent`, `SendError` (Task 5–6); `execd_message` (Task 4).
- Produces:
  - CLI: `gosentra serve --data-dir <dir> [--authd-addr 0.0.0.0:1515] [--remoted-addr 0.0.0.0:1514] [--spike-api-addr 127.0.0.1:8440] [--enroll-password-file <path>] [--probe-rsync-no-data] [--dump-frames-dir <dir>]`, tiap opsi juga lewat env `GOSENTRA_<NAMA_OPSI>`; `gosentra --version` mencetak `gosentra 0.1.0`.
  - `pub fn router(state: SpikeState) -> axum::Router` dan `SpikeState::new(handle: RemotedHandle, keys: Arc<KeyStore>)`, `SpikeState::apply(&self, ev: IngestEvent)`.
  - HTTP:
    - `GET /healthz` → `200`, body `ok`.
    - `GET /spike/agents` → `[{"id","name","connected":bool,"last_keepalive":<rfc3339|null>,"version":<string|null>,"uname":<string|null>,"state_rows":{"<component>":<n>}}]`.
    - `GET /spike/events?mq=<char>&contains=<teks>&limit=<n, default 50, maks 500>` → `[{"agent_id","mq","location","message"}]`, terbaru dulu; `message` lossy UTF-8.
    - `POST /spike/ar` body `{"agent_id","command","srcip"}` → `202 {"sent":true}`; agent tidak terhubung → `404`; `srcip` bukan IP atau `command` tidak valid → `422`.

- [ ] **Step 1: Tulis test yang gagal** di `spike.rs` (pakai `tower::ServiceExt::oneshot`; state dibangun dari `Remoted::bind` di `127.0.0.1:0` tanpa agent):
  - `healthz_is_ok`.
  - `agents_lists_enrolled_but_disconnected`: `keys.enroll("web01")` → `GET /spike/agents` berisi `{"id":"001","name":"web01","connected":false,...}`.
  - `apply_updates_agent_and_events`: `apply(Connected)`, `apply(Keepalive{version v4.14.12})`, `apply(Event{mq:'1', location:"/var/log/test/access.log", message:b"GET /gosentra-e2e-1"})`, `apply(RsyncState{component:"fim_file"})` dua kali → agents: `connected:true`, `version:"v4.14.12"`, `state_rows.fim_file == 2`; `GET /spike/events?mq=1&contains=gosentra-e2e-1` → 1 item; `contains=tidak-ada` → `[]`.
  - `event_buffer_is_bounded`: `apply` 1.500 event → `GET /spike/events?limit=500` 500 item, dan state hanya menyimpan 1.000 terakhir.
  - `ar_validates_input`: `srcip:"1.2.3.4; id"` → 422; `command:"a b"` → 422; agent `042` → 404.
- [ ] **Step 2: Jalankan** `.\scripts\dev.ps1 cargo test -p gosentra-server`. Expected: gagal kompilasi.
- [ ] **Step 3: Implementasi `spike.rs`** (state di balik `Mutex`, ring buffer 1.000 event) dan **`main.rs`**: runtime `new_multi_thread().worker_threads(2)`; `tracing` JSON ke stdout; `data-dir` berisi `client.keys` dan `tls/`; satu task meneruskan `IngestEvent` ke `SpikeState::apply` dan mencatat tiap event di level `info`; shutdown rapi pada SIGTERM/Ctrl-C lewat `CancellationToken`. Password dibaca dari file (baris pertama, di-trim); tidak pernah dicetak ke log.
- [ ] **Step 4: Jalankan** test, fmt, clippy untuk seluruh workspace. Expected: lulus.
- [ ] **Step 5: Tulis `Dockerfile`** dua tahap: (1) image Rust dengan tag yang sama persis seperti `deploy/dev/Dockerfile` + `musl-tools` + target musl, `cargo build --release --locked --target x86_64-unknown-linux-musl -p gosentra-server`; (2) `FROM scratch`, salin binary ke `/gosentra`, `ENTRYPOINT ["/gosentra"]`. `.dockerignore`: `target`, `.git`, `docs/reference`, `tests/e2e/.out`.
- [ ] **Step 6: Build dan buktikan statis.** `docker build -t gosentra:dev .` lalu `docker run --rm gosentra:dev --version`. Expected: `gosentra 0.1.0` (binary dinamis tidak akan bisa jalan di `scratch`). Catat ukuran image dari `docker image ls gosentra:dev`.
- [ ] **Step 7: Tulis `deploy/systemd/gosentra.service`**: `ExecStart=/usr/local/bin/gosentra serve --data-dir /var/lib/gosentra`, `User=gosentra`, `Group=gosentra`, `MemoryMax=256M`, `Restart=on-failure`, `RestartSec=5`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ReadWritePaths=/var/lib/gosentra`, `LimitNOFILE=65536`, `After=network-online.target`, `Wants=network-online.target`, `WantedBy=multi-user.target`.
- [ ] **Step 8: Verifikasi unit.** Di container `debian:12` dengan paket `systemd` terpasang dan file kosong executable di `/usr/local/bin/gosentra`, jalankan `systemd-analyze verify /etc/systemd/system/gosentra.service`. Expected: tidak ada baris error yang menyebut `gosentra.service`.
- [ ] **Step 9: Commit** `feat(server): gosentra binary, spike api, static image, systemd unit`.

---

### Task 8: End-to-end melawan Wazuh agent 4.14 asli

**Files:**
- Create: `tests/e2e/compose.yml`, `tests/e2e/agent/Dockerfile`, `tests/e2e/agent/entrypoint.sh`, `tests/e2e/runner/Dockerfile`, `tests/e2e/runner/run.sh`, `scripts/e2e.ps1`, `crates/gosentra-proto/tests/fixtures/real-agent/` (`client.keys`, `startup.hex`, `keepalive.hex`), `crates/gosentra-proto/tests/real_agent.rs`
- Modify: `docs/protocol/wazuh-4.14.md` (kolom verifikasi)

**Interfaces:**
- Consumes: image `gosentra:dev` dan API spike (Task 7).
- Produces: `.\scripts\e2e.ps1` (exit 0 = lulus); fixture frame dari agent asli.

- [ ] **Step 1: `tests/e2e/agent/Dockerfile`.** `FROM debian:12-slim`; pasang `curl gnupg ca-certificates iptables procps`; tambahkan repositori apt resmi Wazuh 4.x (key `https://packages.wazuh.com/key/GPG-KEY-WAZUH`, sumber `https://packages.wazuh.com/4.x/apt/ stable main`); `WAZUH_MANAGER=gosentra apt-get install -y 'wazuh-agent=4.14.*'`; `apt-mark hold wazuh-agent`. Bila versi 4.14 tidak tersedia di repositori itu, berhenti dan laporkan; jangan memakai versi lain.
- [ ] **Step 2: `entrypoint.sh`.** Tulis `test-pass` ke `/var/ossec/etc/authd.pass` (mode 640, grup `wazuh`). Ubah `/var/ossec/etc/ossec.conf`: alamat manager `gosentra`; tambah `<localfile><log_format>syslog</log_format><location>/var/log/test/access.log</location></localfile>`; ganti daftar direktori syscheck menjadi hanya `/opt/fimtest` dan set `<synchronization><interval>10s</interval></synchronization>` di blok syscheck. Buat `/opt/fimtest/a.conf`, `b.conf`, `c.conf` dan `/var/log/test/access.log` kosong. Jalankan `/var/ossec/bin/wazuh-control start`, lalu `tail -F /var/ossec/logs/ossec.log`.
- [ ] **Step 3: `compose.yml`.** Service `gosentra`: image `gosentra:dev`, `mem_limit: 256m`, command `serve --data-dir /data --spike-api-addr 0.0.0.0:8440 --enroll-password-file /run/enroll.pass --probe-rsync-no-data --dump-frames-dir /out/frames`, file password berisi `test-pass` di-mount read-only, volume `./.out:/out` dan `./.out/data:/data`. Service `agent`: build `./agent`, `hostname: e2e-agent`, `cap_add: [NET_ADMIN]`, `depends_on: gosentra`, volume `testlogs:/var/log/test`, `ossec-logs:/var/ossec/logs`. Service `runner`: build `./runner` (`debian:12-slim` + `curl jq`), volume `testlogs:/var/log/test`, `ossec-logs:/ossec-logs:ro`, `depends_on: [gosentra, agent]`. Tidak ada port yang dipublikasikan ke host.
- [ ] **Step 4: `runner/run.sh`** (`set -euo pipefail`; fungsi `wait_for <detik> <deskripsi> <perintah>` yang mencoba tiap 2 detik dan keluar 1 dengan deskripsi bila waktu habis). Empat pemeriksaan berurutan:
  1. ≤ 120 detik: `GET http://gosentra:8440/spike/agents` punya agent bernama `e2e-agent` dengan `connected == true` dan `version` berawalan `v4.14.`.
  2. Tambahkan baris `203.0.113.7 - - [29/Dec/2026:10:00:00 +0700] "GET /gosentra-e2e-$RANDOM HTTP/1.1" 404 153 "-" "e2e"` ke `/var/log/test/access.log`; ≤ 60 detik: `GET /spike/events?mq=1&contains=<token>` mengembalikan ≥ 1 item dengan `location == "/var/log/test/access.log"`.
  3. ≤ 300 detik: `state_rows.fim_file >= 3`.
  4. `POST /spike/ar` `{"agent_id":"<id>","command":"!firewall-drop","srcip":"203.0.113.7"}` → 202; ≤ 60 detik: `/ossec-logs/active-responses.log` memuat `203.0.113.7`.
  Tiap pemeriksaan mencetak `PASS <nomor> <deskripsi>`.
- [ ] **Step 5: `scripts/e2e.ps1`.** Kosongkan `tests/e2e/.out/`; `docker build -t gosentra:dev .`; `docker compose -f tests/e2e/compose.yml up --build -d` (bukan `--exit-code-from`, karena itu mematikan semua container saat runner selesai sehingga agent tidak bisa diperiksa lagi). Selama container `runner` masih berjalan, tiap 5 detik catat `docker stats --no-stream` container `gosentra` ke `tests/e2e/.out/gosentra-mem.txt` (dipakai Task 9). Setelah runner berhenti: ambil exit code-nya dari `docker inspect`, cetak log runner, simpan `docker compose logs` ke `tests/e2e/.out/compose.log`, salin `/var/ossec/logs/ossec.log` agent ke `tests/e2e/.out/ossec.log`, tampilkan `docker compose exec agent iptables -S INPUT`. `down -v` di blok `finally`; exit dengan kode runner.
- [ ] **Step 6: Jalankan** `.\scripts\e2e.ps1`. Expected: empat baris `PASS`, exit 0.
- [ ] **Step 7: Bila ada pemeriksaan yang gagal**, cari penyebabnya dari `tests/e2e/.out/compose.log` dan `/var/ossec/logs/ossec.log` agent, bandingkan dengan file sumber yang ditautkan di `docs/protocol/wazuh-4.14.md` (dibaca untuk memahami format, tidak disalin), perbaiki di crate yang bersangkutan **beserta test unit yang mereproduksinya**, lalu ulangi Step 6. Setiap penyimpangan dari Lampiran A dicatat di `docs/protocol/wazuh-4.14.md`.
- [ ] **Step 8: Vektor emas dari agent asli.** Dari `tests/e2e/.out/frames/` dan `tests/e2e/.out/data/client.keys`, salin satu frame startup dan satu frame keepalive ke `crates/gosentra-proto/tests/fixtures/real-agent/`, beserta baris `client.keys` agent uji itu (key container sekali pakai yang sudah dihapus; beri komentar demikian di `README` fixture). Tulis `tests/real_agent.rs`:
  - `decodes_real_startup_frame`: payload ter-decode diawali `#!-agent startup`.
  - `decodes_real_keepalive_frame`: `parse_control` menghasilkan `Keepalive` dengan `agent_version` berawalan `v4.14.` dan `uname` diawali `Linux |e2e-agent `.
- [ ] **Step 9: Jalankan** `.\scripts\dev.ps1 cargo test --workspace`. Expected: lulus.
- [ ] **Step 10: Perbarui `docs/protocol/wazuh-4.14.md`**: isi kolom "Terverifikasi ke agent asli?" per fakta (enrollment, key, codec, ack, keepalive, event log, rsync `no_data`, active response) dengan "ya, fase 0" atau penyimpangan yang ditemukan.
- [ ] **Step 11: Commit** `test(e2e): real wazuh-agent 4.14 against gosentra, golden vectors`.

---

### Task 9: Anggaran memori VictoriaLogs + CrowdSec LAPI, dan laporan gerbang

**Files:**
- Modify: `deploy/docker-compose.dev.yml` (tambah service `victoria-logs`, `crowdsec`)
- Create: `scripts/measure-idle-memory.ps1`, `docs/measurements/fase-0-memory.md`, `docs/fase-0-gate.md`

**Interfaces:**
- Consumes: hasil Task 8.
- Produces: angka memori terukur dan keputusan lanjut/tidak untuk fase 1.

- [ ] **Step 1: Tambah service** ke `deploy/docker-compose.dev.yml`:
  - `victoria-logs`: image `victoriametrics/victoria-logs:v1.57.0`, command `-storageDataPath=/vlogs -retentionPeriod=30d -memory.allowedBytes=256MiB`, `mem_limit: 512m`, port `127.0.0.1:9428:9428`, named volume `vlogs:/vlogs`.
  - `crowdsec`: image `crowdsecurity/crowdsec:v1.8.3`, env `DISABLE_AGENT=true`, `DISABLE_ONLINE_API=true`, `mem_limit: 256m`, port `127.0.0.1:8080:8080`, named volume untuk `/var/lib/crowdsec/data` dan `/etc/crowdsec`.
  Bila tag tidak ada, pakai tag stabil terbaru dan catat di laporan.
- [ ] **Step 2: `scripts/measure-idle-memory.ps1`.** `up -d victoria-logs crowdsec`; tunggu sampai `GET http://127.0.0.1:9428/health` = `OK` dan `GET http://127.0.0.1:8080/v1/decisions` mengembalikan status 401 atau 403 (maksimal 120 detik, gagal bila terlewat); tunggu 120 detik; catat `docker stats --no-stream --format "{{.Name}} {{.MemUsage}}"`; kirim 10.000 baris sintetis ke `POST /insert/jsonline?_stream_fields=agent_name,source,type&_msg_field=_msg&_time_field=_time` (field: `_time`, `_msg`, `agent_name=e2e-agent`, `source=nginx`, `type=access`, `src_ip` dari `203.0.113.0/24`, `status_code`, `url`); pastikan `GET /select/logsql/query` dengan `query=_time:5m | stats count() as n` mengembalikan `n` = 10000 (coba ulang sampai 10 detik); catat `docker stats` lagi; cetak tabel hasil. Tidak menjalankan `down`.
- [ ] **Step 3: Jalankan** skrip. Expected: kedua container tetap `running` (tidak ada `OOMKilled`; cek `docker inspect --format '{{.State.OOMKilled}}'`), VictoriaLogs menerima flag `-memory.allowedBytes`, hitungan 10000 cocok.
- [ ] **Step 4: Tulis `docs/measurements/fase-0-memory.md`**: tanggal, versi image, tabel (komponen, batas, idle, setelah 10.000 baris), plus memori puncak container `gosentra` selama e2e (nilai terbesar di `tests/e2e/.out/gosentra-mem.txt` dari Task 8; jalankan ulang `.\scripts\e2e.ps1` bila file itu tidak ada). Lulus bila VictoriaLogs < 512 MB, CrowdSec LAPI < 256 MB, `gosentra` < 256 MB.
- [ ] **Step 5: Tulis `docs/fase-0-gate.md`**: tabel kriteria "Selesai kalau" fase 0 dari spec (enroll + terhubung, log ter-decode, probe rsync, active response, memori dalam anggaran) → bukti (perintah + potongan keluaran) → lulus/gagal; daftar penyimpangan protokol; daftar hal yang masih belum terverifikasi; rekomendasi lanjut/tidak ke fase 1.
- [ ] **Step 6: Bersihkan.** `docker compose -f deploy/docker-compose.dev.yml down` (volume dibiarkan).
- [ ] **Step 7: Commit** `docs: fase 0 memory measurements and gate report`.
