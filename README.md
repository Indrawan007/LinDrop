# LinDrop

**Fast, Zero-Bloat, Zero-Server-Cost File & Clipboard Drop between Linux Desktop and Android.**

LinDrop dibangun khusus untuk *Linux Power User* yang menginginkan transfer file & teks dua arah berkecepatan penuh (**60–110+ MB/s** di LAN) maupun lintas jaringan (**P2P WebRTC E2EE**) dengan biaya infrastruktur **Rp 0**, jejak RAM minimal, dan **0% pemakaian baterai background** saat idle.

---

## Keunggulan Arsitektur Utama

| Aspek | Desain Rekayasa LinDrop |
| :--- | :--- |
| **Shared Engine (`lindrop-core`)** | Ditulis dalam **Rust** tanpa Garbage Collector. Pemakaian memori **konstan `O(1)`** (~1 MB buffer stream) baik untuk file 2 MB maupun ISO 64 GB. |
| **Linux Desktop (`Split Daemon + GTK4`)** | **`lindropd`** berjalan headless via `systemd --user` (**< 8 MB RAM**, 0% CPU). Jendela **`lindrop-gtk`** (GTK4 + Libadwaita, Wayland & X11 Drag-and-Drop) hanya menyala *on-demand* dan keluar penuh (**0 MB GUI RAM**) saat ditutup. Dilengkapi **`lindrop` CLI** (< 2 ms startup). |
| **Android Native (`Kotlin + Compose`)** | **Instant Share Sheet** (< 200 ms translucent `ModalBottomSheet`), **Zero-Copy Streaming** langsung dari kernel `ParcelFileDescriptor` (tanpa menyalin video 4 GB ke `/cache`), **0 Storage Permissions** via `MediaStore.Downloads` (`IS_PENDING`), dan APK rilis ramping (**~5–8 MB**). |
| **Zero-Temp Folder Streaming** | Mengirim folder besar langsung via *Directory Manifest* tanpa membuat file `.zip` sementara di disk (`0 byte` pemakaian storage ekstra), otomatis melewati kompresi untuk media/arsip (`.mp4`, `.jpg`, `.apk`, `.zip`). |
| **Zero-Cost, 0ms Cold-Start Signaling** | Menggunakan **Cloudflare Workers + Durable Objects (WebSocket Hibernation)** dengan pola *Disconnect-After-Handshake* (< 1 KB SDP/ICE, otomatis putus dalam ~2 detik setelah kanal P2P tersambung). |

---

## Struktur Repositori

```text
LinDrop/
├── docs/
│   ├── PRD.md                  # Product Requirement Document v2.0 (Finalized)
│   ├── ARCHITECTURE.md         # Blueprint Teknis, Anggaran RAM/Baterai, & Zero-Copy Pipeline
│   └── PROTOCOL.md             # Spesifikasi Wire Protocol, Unified QR, & IPC
├── crates/
│   ├── lindrop-core/           # Shared Rust Core (Manifest, Backpressure, Progress 10Hz, Trust, IPC)
│   ├── lindropd/               # Headless Linux Background Daemon ($XDG_RUNTIME_DIR/lindrop.sock)
│   ├── lindrop-cli/            # Fast Linux CLI (`lindrop status | devices | pair | send | clip`)
│   ├── lindrop-gtk/            # On-Demand GTK4 + Libadwaita UI (Wayland/X11 Drag & Drop)
│   └── lindrop-ffi/            # Android JNI / C-ABI Zero-Copy FileDescriptor Bridge
├── android/                    # Proyek Android Native (Kotlin + Jetpack Compose Material 3)
├── signaling/                  # Cloudflare Worker + Durable Object Ephemeral Signaling
└── packaging/linux/            # systemd user service (MemoryMax=48M) & .desktop launcher
```

---

## Panduan Build Cepat

### 1. Linux Daemon, CLI, & GTK4 UI (Rust Workspace)
Pastikan paket pengembangan GTK4 & Libadwaita tersedia di distro Anda (hanya diperlukan untuk `lindrop-gtk`):
```bash
# Ubuntu / Debian: sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev
# Arch Linux:      sudo pacman -S base-devel gtk4 libadwaita
# Fedora:          sudo dnf install gcc pkg-config gtk4-devel libadwaita-devel

# Build seluruh komponen Linux dalam mode release teroptimasi (LTO + stripped)
cargo build --release -p lindropd -p lindrop-cli -p lindrop-gtk

# Paketkan sebagai AppImage portabel atau Flatpak terisolasi
./packaging/linux/build-appimage.sh
flatpak-builder --user --install --force-clean build-flatpak packaging/linux/io.github.indrawan007.LinDrop.yml
```

### 2. Android Native + JNI Core (`android/` & `lindrop-ffi`)
```bash
# Kompilasi shared library Rust (.so) untuk Android ARM64
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release -p lindrop-ffi

# Build APK Rilis (R8 Full Mode + ABI Split)
cd android && ./gradlew assembleRelease
```

### 3. Ephemeral Signaling Server (`signaling/`)
```bash
cd signaling
npm test            # Jalankan pengujian kebijakan kuota & frame signaling
npx wrangler deploy # Deploy ke Cloudflare Workers Free Plan
```

### 4. Rilis Otomatis GitHub Releases (`.AppImage` & `.apk`)
Workflow [`.github/workflows/release.yml`](.github/workflows/release.yml) secara otomatis mengompilasi dan mempublikasikan berkas siap unduh ke halaman **GitHub Releases** (`LinDrop-<ver>-x86_64.AppImage`, `LinDrop-<ver>-linux-x86_64.tar.gz`, `LinDrop-<ver>-android-arm64-v8a.apk`, `LinDrop-<ver>-android-universal.apk`, dan `SHA256SUMS.txt`):
```bash
# Opsi A: Otomatis saat push tag versi
git tag v0.1.0
git push origin v0.1.0

# Opsi B: Klik manual lewat tab GitHub Actions -> "Release (.AppImage & .apk)" -> "Run workflow"
```
> **Opsional (Signing Keystore Kustom Android):** Tanpa konfigurasi rahasia apapun, workflow rilis sudah otomatis menghasilkan APK bertanda tangan yang langsung bisa diinstal di ponsel Android. Untuk menandatangani dengan keystore produksi pribadi, tambahkan *Repository Secrets*: `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, dan `ANDROID_KEY_PASSWORD`.

---

## Dokumentasi Lengkap
- [**Product Requirement Document (PRD v2.0)**](docs/PRD.md)
- [**Arsitektur Teknis & Manajemen Resource**](docs/ARCHITECTURE.md)
- [**Spesifikasi Wire Protocol & Unified QR**](docs/PROTOCOL.md)
