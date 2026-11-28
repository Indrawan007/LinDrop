# LinDrop

**Fast, Zero-Bloat, Zero-Server-Cost File & Clipboard Drop between Linux Desktop and Android — Termasuk Saat Perangkat Tujuan Sedang Mati!**

LinDrop dibangun untuk pengguna Linux & Android yang menginginkan:
1. **Scan Kode QR Sekali, Terhubung Selamanya:** Tidak perlu ketik PIN berulang kali. Pasangkan sekali lewat kamera HP $\rightarrow$ kedua perangkat saling mengenali permanen (Ed25519 + kunci rahasia 256-bit).
2. **Tetap Bisa Kirim Saat Perangkat Tujuan Mati:** Jika perangkat penerima sedang mati / aplikasi ditutup, file dienkripsi *End-to-End* (`ChaCha20-Poly1305`) lalu dititip sementara ke **Cloudflare R2 Free Tier** (gratis 10 GB, **Rp 0 biaya unduh/egress**) dan **langsung dihapus otomatis dari cloud** begitu diterima & diverifikasi `BLAKE3` saat aplikasi dibuka!
3. **0% Baterai Idle (Zero Background Drain):** Sinkronisasi otomatis berjalan seketika saat aplikasi dibuka manual — tanpa servis latar belakang abadi yang menguras baterai HP.

---

## Keunggulan Arsitektur Utama

| Aspek | Desain Rekayasa LinDrop |
| :--- | :--- |
| **Scan QR Sekali (`v=2` Permanent Pairing)** | Pertukaran sidik jari **Ed25519 SPKI** + kunci **256-bit CSPRNG** dalam 1 detik lewat kamera Android (`CameraX` Y-plane `< 2 ms/frame`) atau terminal Unicode QR (`lindrop pair-qr`). |
| **Hybrid SmartSend (Online P2P + Offline E2EE)** | Saat kedua perangkat aktif di Wi-Fi $\rightarrow$ langsung **mTLS 1.3 LAN P2P** (**60–110+ MB/s**, 0 pemakaian cloud). Saat perangkat tujuan **mati** $\rightarrow$ streaming per-chunk 2 MiB terenkripsi **`ChaCha20-Poly1305`** ke Cloudflare R2 Free Tier (server 100% buta terhadap isi & nama file) atau antrean disk `Outbox` untuk file raksasa (> 256 MiB). |
| **Shared Engine (`lindrop-core`)** | Ditulis dalam **Rust** tanpa Garbage Collector. Pemakaian memori **konstan `O(1)`** (~2–4 MB buffer stream) baik untuk file 2 MB maupun ISO puluhan GB. |
| **Linux Desktop (`Split Daemon + GTK4`)** | **`lindropd`** berjalan ringan (**< 8 MB RAM**). Jendela **`lindrop-gtk`** (GTK4 + Libadwaita, Wayland & X11 Drag-and-Drop + penampil QR PNG murni Rust) keluar penuh (**0 MB GUI RAM**) saat ditutup, dilengkapi **`lindrop` CLI** (< 2 ms startup). |
| **Android Native (`Kotlin + Compose`)** | **Instant Share Sheet** (< 200 ms translucent `ModalBottomSheet` yang tetap menampilkan Laptop Anda meski Laptop sedang mati!), **Zero-Copy Streaming** langsung dari kernel `ParcelFileDescriptor`, **0 Storage Permissions** via `MediaStore.Downloads` (`IS_PENDING`), dan APK rilis ramping (**~4 MB**). |

---

## Cara Pakai Cepat (Scan QR Sekali Selamanya)

1. **(Opsional, untuk Kirim Saat Keduanya Mati Beda Waktu)** Deploy server gratis Rp 0 di akun Cloudflare Anda sekali saja:
   ```bash
   cd signaling
   npx wrangler r2 bucket create lindrop-mailbox
   npx wrangler deploy
   ```
   Simpan URL Worker tersebut (`https://lindrop-signaling.<akun>.workers.dev`) di kolom **Simpan Cloud** pada LinDrop Linux (atau `lindrop mailbox https://...`).
2. **Klik "Tampilkan Kode QR"** di LinDrop Linux (atau jalankan `lindrop pair-qr` di terminal).
3. **Buka LinDrop di Android $\rightarrow$ Tab "Pasangkan QR" $\rightarrow$ Scan Kode QR.** *(URL Cloud otomatis ikut tersalin ke HP lewat QR tanpa perlu diketik ulang!)*
4. **Selesai Selamanya!** Sekarang kapan pun Anda kirim file dari HP (meski Laptop sedang mati total di dalam tas), file tetap terkirim dan otomatis masuk ke `~/Downloads/LinDrop` begitu LinDrop dibuka di Laptop!

---

## Struktur Repositori

```text
LinDrop/
├── docs/
│   ├── PRD.md                  # Product Requirement Document
│   ├── ARCHITECTURE.md         # Blueprint Teknis, Anggaran RAM/Baterai, & Zero-Copy Pipeline
│   └── PROTOCOL.md             # Spesifikasi Wire Protocol, QR Pairing, & E2EE Mailbox
├── crates/
│   ├── lindrop-core/           # Shared Rust Core (QR, E2EE Mailbox ChaCha20-Poly1305, Outbox, mTLS)
│   ├── lindropd/               # Headless Linux Daemon ($XDG_RUNTIME_DIR/lindrop.sock)
│   ├── lindrop-cli/            # Fast Linux CLI (`lindrop pair-qr | sync | send | clip | mailbox`)
│   ├── lindrop-gtk/            # On-Demand GTK4 + Libadwaita UI (Wayland/X11 Drag & Drop + QR)
│   └── lindrop-ffi/            # Android JNI Zero-Copy FileDescriptor + Offline E2EE Bridge
├── android/                    # Proyek Android Native (Kotlin + Jetpack Compose + CameraX QR)
├── signaling/                  # Cloudflare Worker + Durable Object + R2 E2EE Offline Mailbox
└── packaging/linux/            # AppImage builder, systemd user service & .desktop launcher
```

---

## Panduan Build & Rilis Otomatis

### 1. Linux Daemon, CLI, & GTK4 UI
```bash
cargo build --release -p lindropd -p lindrop-cli -p lindrop-gtk
./packaging/linux/build-appimage.sh
```

### 2. Android Native + JNI Core
```bash
cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build --release -p lindrop-ffi
cd android && ./gradlew assembleRelease
```

### 3. Cloudflare Signaling + R2 Encrypted Mailbox (`signaling/`)
```bash
cd signaling
npm test
npx wrangler r2 bucket create lindrop-mailbox
npx wrangler deploy
```

### 4. Rilis Otomatis GitHub Releases (`.AppImage` & `.apk`)
```bash
git tag v0.2.0
git push origin v0.2.0
```
