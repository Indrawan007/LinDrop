# Arsitektur Teknis & Manajemen Resource LinDrop

Dokumen ini menjabarkan desain rekayasa sistem **LinDrop** yang dirancang berdasarkan tiga prinsip utama:
1. **Zero-Bloat Memory (`O(1)` Bounded Allocation):** Konsumsi memori tidak pernah bertambah seiring ukuran file yang ditransfer.
2. **Native UI per OS + Satu Core Engine (`lindrop-core`):** Tidak ada kompromi antara kecepatan tampilan, kompatibilitas Wayland/Android modern, dan ukuran paket.
3. **Zero-Cost, Zero-Cold-Start Signaling:** Server publik hanya memfasilitasi perkenalan < 1 KB lalu segera dilepas.

---

## 1. Struktur Monorepo

```text
LinDrop/
├── Cargo.toml                  # Rust Workspace Root
├── crates/
│   ├── lindrop-core/           # Shared Rust Core Engine (Protocol, Transfer, Trust, Manifest, Backpressure)
│   ├── lindropd/               # Headless Linux Background Daemon (~5 MB RAM, Unix Socket, D-Bus Tray/Notif)
│   ├── lindrop-cli/            # Fast Linux CLI (`lindrop send`, `lindrop clip`, `lindrop status`)
│   ├── lindrop-gtk/            # On-Demand GTK4 + Libadwaita GUI (Wayland/X11 Drag & Drop, 0 MB saat tutup)
│   └── lindrop-ffi/            # C-ABI / JNI Bridge untuk Android (Zero-Copy Raw File Descriptor)
├── android/                    # Proyek Android Native (Kotlin + Jetpack Compose Material 3)
│   └── app/src/main/           # MainActivity, ShareSheetActivity, TransferForegroundService, JNI Bridge
├── signaling/                  # Cloudflare Workers + Durable Objects (WebSocket Hibernation Signaling)
├── packaging/
│   └── linux/                  # systemd user unit, .desktop entry, AppStream metainfo
└── docs/
    ├── PRD.md                  # Product Requirement Document v2.0
    ├── ARCHITECTURE.md         # Dokumen ini
    └── PROTOCOL.md             # Spesifikasi Wire Protocol, Unified QR, & IPC
```

---

## 2. Desain `lindrop-core` (Rust Shared Engine)

### 2.1 Bounded Buffer Pool (`O(1)` Memory Guarantee)
Setiap sesi transfer dialokasikan sebuah *reusable ring/slab buffer* berukuran tetap:
- **Jalur LAN (mTLS TCP/HTTP Stream):** `2 × 512 KB` (*double-buffering* antara pembacaan disk asinkron dan penulisan socket TLS) = **1 MB per aliran aktif**.
- **Jalur Internet (WebRTC SCTP DataChannel):** Ukuran pesan `64 KB` dengan batas atas antrean `HIGH_WATER_MARK = 1 MB` dan batas lanjut `LOW_WATER_MARK = 256 KB`.

Dengan skema ini, pengiriman berkas `.iso` **64 GB** memakai alokasi memori heap yang persis sama dengan berkas **2 MB**.

### 2.2 Zero-Temp Directory Streaming
Alih-alih mengompresi direktori menjadi `.zip` sementara di disk:
1. Pengirim memindai struktur direktori secara *streaming* dan menyusun `TransferManifest` (daftar `FileEntry` berisi `id`, `relative_path` yang sudah disanitasi dari serangan *path traversal* `..`, ukuran byte, serta flag `compressible`).
2. Penerima membuat kerangka sub-direktori dan berkas sementara `<nama>.lindrop.part`.
3. Isi tiap berkas dialirkan berurutan (atau *pipelined* untuk berkas-berkas kecil < 64 KB) lengkap dengan *checksum incremental* **BLAKE3**.
4. Ekstensi media yang sudah padat (`.mp4`, `.mkv`, `.jpg`, `.jpeg`, `.png`, `.webp`, `.apk`, `.zip`, `.gz`, `.7z`, `.zst`, `.pdf`) otomatis ditandai `CompressionMode::None` agar **tidak membuang siklus CPU & baterai**. Berkas teks/kode dapat menggunakan `CompressionMode::Lz4` *on-the-fly*.

### 2.3 Throttled Progress Emitter
Pada kecepatan 100 MB/s dengan chunk 256 KB, engine memproses ~400 chunk per detik. Jika setiap chunk memicu pembaruan UI (GTK4 atau Jetpack Compose), thread UI akan mengalami *jank* dan memboroskan CPU.
- `ProgressTracker` di `lindrop-core` membatasi pancaran event progres ke lapisan UI maksimal setiap **100 ms (10 Hz)**, kecuali pada transisi status penting (`Started`, `Paused`, `Completed`, `Failed`).

---

## 3. Arsitektur Linux Desktop: Split Daemon + On-Demand GTK4

### Mengapa Dipisah?
Jika aplikasi GUI disimpan di dalam satu proses yang disembunyikan ke System Tray, konteks GPU (Vulkan/OpenGL), font cache, dan widget tree tetap menahan puluhan hingga ratusan MB RAM sepanjang hari.

### Cara Kerja Komponen Linux:
1. **`lindropd` (`systemd --user` service):**
   - Berjalan tanpa ketergantungan `libgtk` maupun Wayland/X11 display server.
   - Membuka listener mTLS pada port dinamis/default (`53317`) dan mendaftarkan `_lindrop._tcp` ke `avahi-daemon` via D-Bus.
   - Membuka Unix Domain Socket di `$XDG_RUNTIME_DIR/lindrop.sock` dengan izin ketat `0600` (hanya pemilik akun yang dapat mengakses).
   - Menampilkan ikon tray via D-Bus `StatusNotifierItem` dan notifikasi interaktif via `org.freedesktop.Notifications`.
2. **`lindrop-gtk` (GTK4 + Libadwaita):**
   - Saat dibuka dari menu aplikasi atau klik ikon tray, terhubung ke `$XDG_RUNTIME_DIR/lindrop.sock`.
   - Menyediakan zona *Drag-and-Drop* (`GtkDropTarget` untuk `GdkFileList` dan teks), modal QR/PIN Pairing, serta manajemen perangkat.
   - Saat jendela ditutup (`window.close()`), proses `lindrop-gtk` keluar sepenuhnya (`exit(0)`), membebaskan **100% memori UI & GPU**.
3. **`lindrop-cli` (`lindrop`):**
   - Binary tipis untuk terminal & skrip otomatisasi (`lindrop send ./dist/*.apk --to pixel8`).

---

## 4. Arsitektur Android Native: Kotlin + Jetpack Compose + Raw FD

### 4.1 Menghindari "Cache-Copy Trap" Android
Sebagian besar framework lintas platform menyalin URI `content://media/...` ke `/data/user/0/<pkg>/cache/` sebelum mengirimnya ke jaringan. Pada video 4K berukuran 8 GB, ini menggandakan tulis flash UFS, memanaskan perangkat, dan sering gagal saat sisa memori menipis.

**Alur Zero-Copy di LinDrop Android:**
1. Pengguna membagikan item lewat Android Share Sheet $\rightarrow$ `ShareSheetActivity` menerima `Uri` dengan flag `FLAG_GRANT_READ_URI_PERMISSION`.
2. Kotlin memanggil `contentResolver.openFileDescriptor(uri, "r")` untuk memperoleh `ParcelFileDescriptor`.
3. Nilai integer descriptor mentah diambil via `pfd.detachFd()` dan dikirim melalui JNI ke `lindrop-core` (`std::os::unix::io::FromRawFd` di Linux/Android kernel).
4. Rust membaca byte langsung dari kernel Android ke dalam buffer mTLS/WebRTC lalu menutup `fd` tepat setelah selesai! **Nol salinan di heap JVM, nol file sementara di disk.**

### 4.2 Penyimpanan Masuk Tanpa Izin Berbahaya
- **Android 10+ (API 29+):** Berkas masuk ditulis melalui `MediaStore.Downloads` dengan `IS_PENDING = 1` selama transfer berlangsung (agar Galeri/File Manager tidak membaca berkas setengah jadi). Setelah hash `BLAKE3` cocok, `IS_PENDING` diubah menjadi `0`. **Tidak membutuhkan izin `READ/WRITE_EXTERNAL_STORAGE` maupun `MANAGE_EXTERNAL_STORAGE`.**
- **Resume lintas gangguan:** Jika transfer terputus, URI item `IS_PENDING = 1` disimpan di datastore lokal sehingga dapat dilanjutkan dari offset byte terakhir.

### 4.3 Disiplin Siklus Hidup Baterai (0% Idle Drain)
| Kondisi Aplikasi | `NsdManager` / `MulticastLock` | `TransferForegroundService` | `WifiLock` & `WakeLock` |
| :--- | :--- | :--- | :--- |
| Aplikasi ditutup / Layar mati (Idle) | **MATI** | **MATI** | **DILEPAS** |
| Layar `MainActivity` / `ShareSheet` dibuka | **AKTIF** (Scan LAN) | **MATI** | **DILEPAS** |
| Transfer sedang berjalan (Layar hidup/mati) | **MATI** (Koneksi sudah didapat) | **AKTIF** (`connectedDevice`) | **AKTIF** (`LOW_LATENCY`) |
| Detik transfer selesai / dibatalkan | **MATI** | `stopSelf()` seketika | **DILEPAS** seketika |

---

## 5. Arsitektur Ephemeral Signaling Server (Cloudflare Workers)

- **Komponen:** 1 Worker ringan + 1 kelas Durable Object (`PairingRoomDO`) menggunakan **WebSocket Hibernation API**.
- **Masa Hidup Room:**
  1. Perangkat pembuat sesi meminta kode 6-digit (`POST /v1/rooms` atau buka `WSS /v1/ws?room=XXXXXX&role=host`).
  2. Durable Object menyimpan maksimal **2 koneksi WebSocket** per kode PIN 6-digit dengan alarm kedaluwarsa otomatis (**TTL = 180 detik**).
  3. Pesan dibatasi maksimal **8 KB per frame** dan maksimal **25 frame per sesi** (cukup untuk SPAKE2 + SDP Offer/Answer + trickle ICE candidates).
  4. Begitu kedua perangkat mengirim sinyal `connected` (atau 180 detik berlalu), Durable Object menutup kedua WebSocket dan menghapus seluruh state di memori.
- **Biaya:** Berjalan nyaman di dalam batas **Cloudflare Free Plan** tanpa *cold-start* Docker.
