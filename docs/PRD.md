# Product Requirement Document (PRD)

**Nama Proyek:** LinDrop (Linux–Android Direct Drop)  
**Dokumen Versi:** 2.0 (Performance & Resource-Optimized Edition)  
**Target Platform:**  
- **Linux Desktop:** x86_64 & ARM64 (`systemd --user` Daemon + GTK4/Libadwaita UI + CLI; Flatpak / AppImage / `.deb` / AUR)  
- **Android:** Android 10+ / API 29–35 (Kotlin + Jetpack Compose Material 3 + Native Rust Core)  
**Status:** Approved for Development  

---

## 1. Ringkasan Eksekutif & Tujuan

### 1.1 Latar Belakang
Pengguna Linux sering kali kesulitan melakukan transfer file maupun clipboard ke/dari perangkat Android secara nirkabel (wireless) tanpa bergantung pada ekosistem proprietary, kabel data, layanan cloud yang memakan kuota ganda, atau aplikasi lintas platform yang boros RAM dan baterai.

### 1.2 Tujuan Produk
Membangun platform transfer file & teks dua arah antara **Linux Desktop** dan **Android** yang:
1. **Sangat Cepat:** Menembus batas fisik router Wi-Fi lokal (**60 – 110+ MB/s** pada Wi-Fi 5GHz/6).
2. **Hemat Resource Ekstrem:** Daemon background Linux **< 8 MB RAM** saat idle (`0% CPU`); di Android **0% pemakaian baterai background** saat tidak ada transfer aktif.
3. **Zero-Cost Infrastructure (Rp 0):** Biaya operasional server Rp 0 selamanya tanpa *cold-start delay* puluhan detik dan tanpa menyimpan satupun byte file pengguna di server.

### 1.3 Strategi "Zero-Cost Server" Bebas Cold-Start
1. **Prioritas Utama — LAN / Wi-Fi / VPN Lokal (Zero Server):**
   - Deteksi otomatis via mDNS (`_lindrop._tcp.local.`) atau *Direct Local IP* dari *Unified QR Code*.
   - Transfer murni lokal melalui koneksi **HTTP/1.1 Binary Range Stream di atas mTLS 1.3**.
2. **Jalur Luar Jaringan — P2P WebRTC DataChannel (E2EE):**
   - Menggunakan **Cloudflare Workers + Durable Objects (WebSocket Hibernation — Free Tier)** sebagai **Ephemeral Signaling Server** (0–5 ms *cold-start*, menggantikan Render/Fly.io yang tidur 40+ detik).
   - Server hanya meneruskan token *handshake* SDP/ICE & SPAKE2 berukuran **< 1 KB**. Begitu kanal P2P terbentuk (~2 detik), kedua perangkat **langsung memutuskan koneksi** dari server signaling (*Disconnect-After-Handshake*).

---

## 2. Target Pengguna & Persona

* **Persona Utama:** *Linux Power User / Software Engineer / Designer / Sysadmin* yang menggunakan distribusi Linux (Ubuntu, Fedora, Arch, Mint, Debian; baik Wayland maupun X11) dan ponsel Android sebagai perangkat harian.
* **Kebutuhan Utama:**
  * Kirim foto/video besar (4K, > 4 GB) dari Galeri Android ke PC Linux langsung lewat *System Share Sheet* dalam hitungan milidetik tanpa menyalin file ke cache.
  * Kirim hasil build APK, ISO Linux, dokumen, atau folder proyek dari PC Linux ke HP melalui *Drag-and-Drop* atau perintah terminal (`lindrop send app-release.apk`).
  * Berbagi teks/URL/potongan kode secara instan antar perangkat yang sudah dipercaya (*Trusted Devices*).

---

## 3. Arsitektur Teknis Ringkas

```text
                ┌──────────────────────────────────────────────┐
                │          lindrop-core (Rust Shared)          │
                │  • mTLS 1.3 LAN HTTP Range Stream Engine     │
                │  • WebRTC P2P SCTP + Backpressure Control    │
                │  • Zero-Temp Folder Manifest Streamer        │
                │  • Ed25519 Trust Store & SPAKE2 PIN Pairing  │
                └──────────────┬────────────────┬──────────────┘
                               │                │
         ┌─────────────────────┘                └─────────────────────┐
         ▼ (Rust Native + Unix Domain Socket)                         ▼ (JNI/UniFFI + Raw File Descriptor)
┌─────────────────────────────────────┐              ┌──────────────────────────────────────┐
│            LINUX DESKTOP            │              │               ANDROID                │
│ • lindropd (Headless Daemon ~5MB)   │              │ • Kotlin + Jetpack Compose (M3 You)  │
│   └─ D-Bus Tray & Action Notif      │              │ • Instant Share-Sheet BottomSheet    │
│ • lindrop-gtk (GTK4 + Libadwaita)   │              │ • Strict Lifecycle ForegroundService │
│   └─ On-Demand GUI (0MB saat tutup) │              │ • MediaStore + FD Zero-Copy Stream   │
│ • lindrop-cli (`lindrop send ...`)  │              │ • APK Size Target: ~5 - 8 MB         │
└─────────────────────────────────────┘              └──────────────────────────────────────┘
```

---

## 4. Kebutuhan Fungsional (Feature Requirements)

### 4.1 Device Discovery & Smart Pairing
* **Auto-Discovery (LAN):**
  * Linux mengintegrasikan pengumuman & pencarian layanan `_lindrop._tcp.local.` melalui D-Bus `Avahi` (dengan fallback socket `SO_REUSEPORT` agar tidak bentrok port UDP `5353`).
  * Android menjalankan mDNS Browser (`NsdManager`) **hanya ketika layar pengiriman/aplikasi sedang terbuka** agar tidak menahan `MulticastLock` di latar belakang.
* **Unified QR Code & 6-Digit PIN (SPAKE2):**
  * Satu QR Code memuat informasi lokal sekaligus room signaling: `lindrop://pair?addrs=192.168.1.10:53317&room=849201&fp=<sha256>`.
  * *Happy Eyeballs Connection Racing:* Klien mencoba jalur LAN lokal paralel dengan jalur WebRTC (prioritas LAN dengan keunggulan waktu 250 ms).
* **Cryptographic Device Trust List:**
  * Menyimpan *Ed25519 Public Key Fingerprint* perangkat yang dipercaya (tahan terhadap acak MAC Address Android dan perubahan IP DHCP). Perangkat *Trusted* dapat dikonfigurasi untuk *Auto-Accept*.

### 4.2 Pengiriman Data Dua Arah (Zero-Temp & Zero-Copy)
* **Linux $\rightarrow$ Android:**
  * *Drag-and-Drop* file/folder ke jendela `lindrop-gtk` (kompatibel penuh Wayland & X11).
  * Pengiriman via CLI: `lindrop send <file/folder...>` dan `lindrop clip <teks>`.
* **Android $\rightarrow$ Linux:**
  * **Instant Share Sheet:** Memilih LinDrop dari menu *Share* Android memunculkan *Translucent Modal BottomSheet* ringan (< 200 ms) tanpa membekukan aplikasi asal.
  * Pemilihan file/folder melalui Photo Picker & SAF (`Storage Access Framework`).
  * Pembacaan langsung dari *raw File Descriptor* (`ParcelFileDescriptor`) tanpa duplikasi ke folder cache internal.
* **Tipe Data yang Didukung:**
  * Single file & Multiple files (tanpa batas ukuran file; diuji untuk > 50 GB).
  * **Folder tanpa Zip sementara:** Mengirim *Directory Manifest* terlebih dahulu lalu melakukan streaming isi file secara langsung (0 byte pemakaian disk sementara). Kompresi ringan *on-the-fly* (`LZ4`) hanya aktif untuk file teks/tak terkompresi, dan otomatis dilewati untuk media/arsip (`.mp4`, `.jpg`, `.apk`, `.zip`).
  * Teks / URL / Clipboard instan terenkripsi pada *Control Plane*.

### 4.3 Manajemen Transfer & Ketahanan Koneksi
* **Real-Time Progress (Throttled UI):** Menampilkan persentase, kecepatan aktual (MB/s), dan ETA dengan pembatasan frekuensi pembaruan UI maksimal **10 Hz (setiap 100 ms)** agar CPU tidak terbuang untuk me-render ulang tampilan.
* **Action Control (`Pause`, `Resume`, `Cancel`):**
  * Didukung secara *native* menggunakan *Byte-Offset Resume* (`Range: bytes=<offset>-` di LAN dan chunk-offset ACK di WebRTC) lengkap dengan verifikasi integritas akhir **BLAKE3**.
* **Background Execution:**
  * **Linux:** Notifikasi sistem interaktif (`org.freedesktop.Notifications` / XDG Portal) dengan tombol **[ Terima ]** & **[ Tolak ]** tanpa perlu membuka jendela aplikasi.
  * **Android:** `ForegroundService` (`connectedDevice` / `dataSync` sesuai aturan Android 14/15) yang otomatis menyala saat transfer dimulai dan langsung berhenti (`stopSelf()`) begitu transfer tuntas.

---

## 5. Kebutuhan Non-Fungsional & Anggaran Resource (Resource Budgets)

| Kategori | Target Spesifikasi Ketat |
| :--- | :--- |
| **RAM Linux Daemon (`lindropd`)** | **< 8 MB RSS** saat idle; **< 20 MB RSS** saat transfer kecepatan penuh (konstan `O(1)` terhadap ukuran file). |
| **RAM Linux GUI (`lindrop-gtk`)** | **0 MB** saat jendela ditutup (*process exits cleanly*); **~22 – 35 MB** saat jendela terbuka. |
| **RAM & Ukuran APK Android** | Ukuran APK rilis **~5 – 8 MB** (per ABI); RAM `ForegroundService` headless **< 20 MB**. |
| **Baterai Idle Android** | **0% Background Drain** (tidak ada servis berjalan terus-menerus atau `MulticastLock` saat layar mati & idle). |
| **Kecepatan Transfer LAN** | **60 – 110+ MB/s** pada Wi-Fi 5GHz / Wi-Fi 6 (saturasi link dengan buffer terukur `256 KB – 1 MB`). |
| **Keamanan** | End-to-End Encrypted: **mTLS 1.3 (`Ed25519` + `TLS_AES_128_GCM_SHA256` / `ChaCha20-Poly1305`)** di LAN & **DTLS-SRTP/SCTP + SPAKE2** di WebRTC. |
| **Penyimpanan & Izin Android** | **Tanpa `MANAGE_EXTERNAL_STORAGE`!** Menulis ke `Downloads/LinDrop` menggunakan `MediaStore.Downloads` (0 izin pada Android 10+) atau folder pilihan via SAF. |
| **Penyimpanan Linux** | Default `~/Downloads/LinDrop` (mengikuti variabel standar `XDG_DOWNLOAD_DIR`), menulis ke berkas `.part` hingga hash `BLAKE3` tervalidasi. |

---

## 6. Alur Pengguna (User Flows)

### Flow 1: Android Mengirim Video 4 GB ke Linux (Satu Jaringan Wi-Fi)
1. Di Galeri Android, pengguna memilih video lalu menekan **Share $\rightarrow$ LinDrop**.
2. *BottomSheet* ringan muncul (< 200 ms) dan menampilkan `"Workstation-Linux (Trusted)"` yang ditemukan via mDNS.
3. Pengguna mengetuk nama PC $\rightarrow$ `TransferForegroundService` menyala, streaming langsung dari *File Descriptor* Galeri ke socket mTLS Linux.
4. Di Linux, `lindropd` menampilkan notifikasi desktop (atau langsung menerima jika *Auto-Accept Trusted Device* aktif), menulis ke `~/Downloads/LinDrop/VID_001.mp4.part`, memverifikasi hash `BLAKE3`, mengganti nama menjadi `.mp4`, dan memunculkan notifikasi **"Selesai (85 MB/s)"**.
5. Service di Android otomatis berhenti dan melepas `WifiLock`/`WakeLock`.

### Flow 2: Linux Mengirim File ke Android (Beda Jaringan / Internet)
1. Pengguna membuka `lindrop-gtk` (atau mengetik `lindrop pair` di terminal) $\rightarrow$ muncul **QR Code & 6-Digit PIN** (koneksi WebSocket ke Cloudflare Worker terbuka dalam < 50 ms).
2. Di Android, pengguna memasukkan PIN 6-digit $\rightarrow$ pertukaran kunci **SPAKE2 + SDP/ICE** (< 1 KB) selesai dalam ~1–2 detik.
3. Jalur **WebRTC DataChannel P2P** tersambung langsung antar perangkat; kedua perangkat langsung **memutus koneksi** dari server signaling Cloudflare.
4. Pengguna men-drag file/folder ke jendela GTK4 $\rightarrow$ data mengalir terenkripsi dengan kontrol *backpressure* (`HIGH_WATER_MARK = 1 MB`) hingga selesai tanpa lonjakan RAM.

---

## 7. Roadmap Implementasi Bertahap

### Fase 1: Core Engine & Linux CLI/Daemon MVP (Minggu 1–2)
- [x] Spesifikasi PRD v2.0, Arsitektur, & Protokol (`docs/`).
- [x] Kerangka workspace Rust (`lindrop-core`, `lindropd`, `lindrop-cli`, `lindrop-gtk`, `lindrop-ffi`).
- [x] Implementasi penuh mTLS 1.3 LAN HTTP Range Server/Client + verifikasi `BLAKE3` & file `.part`.
- [x] Komunikasi IPC Unix Socket antara `lindrop-cli` / `lindrop-gtk` $\leftrightarrow$ `lindropd` (termasuk stream event 10 Hz & kontrol Pause/Resume/Cancel).

### Fase 2: Android Native (Compose) & Otomasi LAN (Minggu 3–4)
- [x] Kerangka Android Native (`Kotlin + Jetpack Compose + JNI/FFI Bridge`).
- [x] Implementasi `ShareSheetActivity` zero-copy `ParcelFileDescriptor` $\rightarrow$ Rust mTLS 1.3 & `MediaStore.Downloads` (`IS_PENDING`).
- [x] Integrasi mDNS (`Avahi` di Linux & `NsdManager` foreground-only di Android) + Desktop Notifications & Clipboard (`wl-copy`/`xclip`).

### Fase 3: GTK4 Drop-Zone UI & Zero-Cost Internet P2P (Minggu 5–6)
- [x] Kerangka Cloudflare Worker + Durable Object Signaling (`signaling/`).
- [x] Integrasi WebRTC DataChannel P2P Engine + Authenticated SDP (`BLAKE3` Keyed MAC) + SCTP chunking & backpressure (`crates/lindrop-core/src/webrtc_p2p.rs` & `signaling.rs`).
- [x] Penerimaan dua arah penuh di Android (`ReceiveForegroundService` + `ForegroundLanAdvertiser`), penyelesaian `lindrop-gtk`, serta pemaketan Flatpak, AppImage, & APK R8 (`packaging/linux/`).

---

## 8. Matriks Risiko & Mitigasi Teknis

| Risiko | Mitigasi Arsitektural |
| :--- | :--- |
| **Server Signaling Gratis Tidur / Kuota Habis** | Menggunakan **Cloudflare Workers + WebSocket Hibernation** (0 ms cold-start, 100k req/hari gratis) dengan pola **Disconnect-After-Handshake** dalam < 3 detik. |
| **Crash OOM saat Kirim File Besar via WebRTC** | Menerapkan *Strict Backpressure* (`HIGH_WATER = 1 MB`, `LOW_WATER = 256 KB`); pembacaan disk dihentikan sementara saat antrean socket penuh. |
| **Symmetric NAT Seluler Memblokir P2P** | Prioritas otomatis antarmuka LAN & mesh VPN (`tailscale0`/`wg0`); deteksi kegagalan ICE dalam 5 detik dengan opsi konfigurasi TURN opsional (mis. Cloudflare TURN 1 TB gratis). |
| **Bentrok Port UDP 5353 di Distro Linux** | Berkomunikasi dengan sistem `avahi-daemon` lewat D-Bus terlebih dahulu sebelum fallback ke socket multicast `SO_REUSEPORT`. |
| **Penolakan Play Store / Duplikasi Cache Android** | Tanpa `MANAGE_EXTERNAL_STORAGE`; memakai `MediaStore` + SAF dan melewatkan *raw File Descriptor* langsung ke Rust. |
