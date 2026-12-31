# ROADMAP — syn-os

## True Endgame (North Star, Bukan Sekadar Nomor Versi)
**Post-POSIX Zero-Container Capability Kernel:** lingkungan eksekusi pure-Python tanpa `bash`, tanpa Docker/Firecracker, dan tanpa akses root (~10–15 MB RAM di HP Android), di mana:
1. Kerusakan tidak sah menjadi mustahil secara struktur bahasa syscall (bukan sekadar ditahan oleh container berat).
2. Realitas eksekusi bisa bercabang secara paralel (`fork`/`branch`), diuji konsekuensinya secara deterministik, dan hanya perubahan yang terbukti sah yang jatuh ke disk nyata.
3. Setiap aksi meninggalkan bukti kausal yang bisa diaudit ulang tanpa memanggil LLM lagi, dan mampu menjadi penegak batas kepercayaan untuk protokol antar-agen (mis. A2A / MCP).

*Batas jujur:* `syn-os` tidak menggantikan hypervisor OS untuk menjalankan binary C/native sembarang; ia membuktikan keamanan kapabilitas pada batas tool & workspace AI.

---

## Kondisi Dasar Terukur Saat Ini (`v2.0.1`)
Snapshot nyata di Android Termux (Python 3.14.11) terhadap 65 file `.py` (`sam-agent/sam`, 505.996 karakter / ~126.499 token dump penuh, estimasi `ceil(len/4)`):
- `BRIDGE_IMPORT`: `151.021 ms`
- Query sempit (`class:ICMStore` / `function:retrieve_subgraph`): `76–88 tok` (hemat `~99.93%–99.94%`), latensi `~1.09 s` (AST di-parse ulang tiap panggilan).
- Query lebar (`file:/memory/icm_store.py` 43 match / `all_classes` 71 match): `9.531–13.537 chars` (melewati batas 3.000 karakter Output Sieve MCP).
- Suite test saat ini: `122` unit test.

---

## Peta Jalan Bertahap

### Horizon 1 — Kecepatan, Taint, & Capability Kernel (`v2.1` → `v2.4`)
- **Langkah 1 (`v2.1.0`) — Cepat & Muat di MCP:**
  - *Lazy AST Cache* per `sha256(content)` untuk `MEM_QUERY` (hipotesis target: memangkas latensi 65 file dari ~1,09 detik jauh ke bawah 100 ms; wajib dibuktikan dengan `bench/run_bench.py --target`).
  - Parameter `limit`, `offset`, & `compact` di `MEM_QUERY` agar query lebar tetap muat di batas 3.000 karakter.
  - Abaikan `.aider*` di `WorkspaceBridge`.
- **Langkah 2 (`v2.2.0`) — Information-Flow & Taint Tracking:**
  - Setiap nilai di `SynFS` & input membawa label asal (*trusted user*, *local file*, *untrusted external/foreign agent*).
  - Blokir deterministik jika data *untrusted* mencoba menyetir argumen sensitif (`BRIDGE_EXPORT`, file konfigurasi eksekusi), meskipun lolos regex `GUARD_SCAN`.
- **Langkah 3 (`v2.3.0`) — Capability Tokens & Attenuation:**
  - Ganti izin biner satu-sesi menjadi *capability token* berjangka pendek per tugas (`allowed_syscalls`, `path_prefix`, `max_calls`, `ttl`) yang hanya boleh dipersempit (*attenuation*) saat didelegasikan.
- **Langkah 4 (`v2.4.0`) — Static Policy & FSM Verifier:**
  - Perluas `MicroVerifier` untuk memeriksa spec `AutomataEngine` sebelum jalan (deteksi loop tanpa batas, eskalasi izin, dan alur taint ilegal).

### Horizon 2 — Counterfactual & Proof-Carrying Execution
- Mesin uji paralel deterministik: mengevaluasi dampak berantai lintas file sebelum ekspor nyata + menghasilkan bukti kausal (*hash chain*: `intent -> capability -> taint -> effect`) di `AuditLog`.
- Dukungan kebijakan izin lintas-agen secara deterministik (penegak aturan batas antara dua agen yang bernegosiasi).

### Horizon 3 — Endgame Sejati
- Dapat diletakkan di depan model AI mana pun (termasuk model lokal lemah atau agen asing) tanpa VM/container, dengan **0% Attack Success Rate** pada suite adversarial publik (minimal 50+ skenario serangan injeksi tidak langsung & *confused-deputy*).

---

## Aturan Keras Pengujian & Data (Wajib Dipatuhi AI & Manusia)
1. **Dilarang Memalsukan Mock untuk Lulus Test:** Jangan pernah me-mock modul `syn-os` sendiri (`SynKernel`, `SynFS`, `WorkspaceBridge`, `Guard`, `MicroVM`, `AutomataEngine`). Semua test wajib menjalankan kode & SQLite nyata di `tempfile` / `:memory:`.
2. **Red → Green untuk Bug & Keamanan:** Setiap fitur keamanan baru wajib diawali skenario serangan nyata yang *gagal diblokir* sebelum kode penjaganya ditulis.
3. **Angka Harus dari Eksekusi Nyata:** Dilarang menulis angka latensi, hemat token, atau persentase keberhasilan dari perkiraan kepala. Wajib tempel hasil nyata dari terminal beserta perintah, dataset, metode estimasi, dan keterbatasannya.
4. **Independen 100%:** Jangan pernah hardcode path/nama proyek eksternal di dalam kode atau test `syn-os`.
