# Spesifikasi Protokol LinDrop v1 (`lindrop/1`)

Dokumen ini mendefinisikan format pertukaran data antar perangkat Linux dan Android serta protokol IPC lokal antara `lindropd`, `lindrop-cli`, dan `lindrop-gtk`.

---

## 1. Identitas Perangkat & Keamanan

- Setiap node menghasilkan pasangan kunci **`Ed25519`** saat inisialisasi pertama dan menyimpannya di direktori konfigurasi aman (`~/.config/lindrop/identity.key` dengan mode `0600` di Linux; `AndroidKeyStore` encrypted file di Android).
- **Device Fingerprint (`fp`):** 32 byte penuh `SHA-256` atas *SubjectPublicKeyInfo* sertifikat `Ed25519`, dikodekan sebagai hex atau `base64url` tanpa padding.
- **Port Default LAN:** `TCP 53317` (mTLS 1.3), diumumkan melalui mDNS service type `_lindrop._tcp.local.`.
- **TXT Records mDNS:**
  - `v=1` (Versi protokol)
  - `name=Ubuntu-Workstation` (Nama tampilan perangkat, maks 48 byte UTF-8)
  - `plat=linux` atau `plat=android`
  - `fp=<16-hex-prefix>` (Prefix petunjuk cepat; verifikasi penuh tetap wajib pada jabat tangan mTLS)

---

## 2. Format Unified QR Code & Happy Eyeballs

Satu QR Code melayani skenario **LAN langsung** (meski mDNS diblokir router) sekaligus **Internet WebRTC**:

```text
lindrop://pair?v=1&name=Arch-Desktop&addrs=192.168.1.24:53317,100.84.12.5:53317&room=482910&tok=k9Qp2xL8&fp=7f83b1657ff1fc53b92dc18148a1d65dfc2d4b1fa3d677284addd200126d9069
```

- `addrs`: Daftar `IP:Port` lokal & antarmuka VPN (seperti `tailscale0`/`wg0`).
- `room`: Kode 6-digit di Signaling Server.
- `tok`: Kunci rahasia ephemeral satu kali pakai (128-bit base64url) untuk pengikatan sesi SPAKE2/HMAC.
- `fp`: Fingerprint penuh SHA-256 sertifikat TLS/DTLS peer (mencegah *Man-in-the-Middle*).

**Algoritma Koneksi (*Happy Eyeballs*):**
1. Segera coba sambungan TCP+mTLS paralel ke seluruh alamat di `addrs`.
2. Jika dalam **250 ms** belum ada koneksi LAN yang berhasil, mulai negosiasi WebRTC melalui `room` di Signaling Server secara paralel.
3. Koneksi pertama yang terverifikasi `fp`-nya menang; percobaan lainnya langsung dibatalkan.

---

## 3. Protokol LAN (Control Plane + HTTP Range Data Plane)

Seluruh endpoint berjalan di atas **TLS 1.3** dengan verifikasi sertifikat klien (*mutual TLS*).

### 3.1 Membuat Permintaan Sesi Transfer
`POST /v1/sessions` (`Content-Type: application/json`)

```json
{
  "session_id": "019374a8-5e2b-7c10-9a12-448901bc23ef",
  "sender_name": "Pixel 8 Pro",
  "sender_platform": "android",
  "kind": "files",
  "total_bytes": 4294967296,
  "files": [
    {
      "file_id": 0,
      "rel_path": "DCIM/VID_20261128_090012.mp4",
      "size": 4294967296,
      "compression": "none",
      "blake3": null
    }
  ]
}
```
> Catatan: Untuk streaming langsung dari *File Descriptor* Galeri Android, `blake3` di awal boleh `null` dan dikirim sebagai *trailer verification* di akhir stream agar pengirim tidak perlu membaca file 4 GB dua kali!

**Respons (`200 OK` jika disetujui / Auto-Accept Trusted):**
```json
{
  "accepted": true,
  "resume_offsets": {
    "0": 0
  }
}
```
Jika berkas `.part` sebelumnya sudah terunduh sebagian (mis. 1 GB), penerima mengembalikan `"0": 1073741824` sehingga pengirim langsung melompat ke byte ke-1 GB!

### 3.2 Mengalirkan Biner Berkas (Zero-Copy Stream)
`PUT /v1/sessions/{session_id}/files/{file_id}`
- Header wajib:
  - `Content-Type: application/octet-stream`
  - `Content-Range: bytes 1073741824-4294967295/4294967296`
  - `X-LinDrop-Compression: none | lz4`
- Setelah stream selesai, pengirim memanggil `POST /v1/sessions/{session_id}/files/{file_id}/finalize` berisi `{"blake3": "<64-hex>"}`. Penerima mencocokkan nilai hash incremental yang dihitung selama menerima stream, lalu mengubah nama `.lindrop.part` menjadi nama berkas asli secara atomik (`rename`).

### 3.3 Berbagi Teks / Clipboard Cepat
`POST /v1/clipboard`
```json
{
  "text": "https://kernel.org",
  "mime": "text/plain;charset=utf-8"
}
```

---

## 4. Protokol WebRTC DataChannel (Luar Jaringan)

Menggunakan 2 DataChannel terpisah di dalam 1 `RTCPeerConnection`:
1. **`control` (`ordered: true`):** Mengirim pesan JSON yang identik dengan sesi manifest, pause/resume, dan finalize di atas.
2. **`data` (`ordered: true`, biner murni):**
   Setiap frame SCTP berukuran maksimal **65.536 byte (64 KiB)** dengan header biner ringkas **16 byte** (Big-Endian):
   ```text
   0                   1                   2                   3
   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |          file_id (u32)        |  flags (u8)   | reserved (u24)|
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       byte_offset (u64)                       |
   |                                                               |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                     payload bytes (<= 64K - 16)               |
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   ```
   - `flags`: Bit `0` = `EOF`, Bit `1` = `LZ4_COMPRESSED`.
   - **Aturan Backpressure Wajib:** Pengirim memantau `dataChannel.bufferedAmount`. Jika `>= 1_048_576` (1 MiB), loop pembacaan disk dihentikan sementara hingga `bufferedAmount <= 262_144` (256 KiB).

---

## 5. Protokol IPC Lokal Linux (`$XDG_RUNTIME_DIR/lindrop.sock`)

Komunikasi antara `lindrop-cli` / `lindrop-gtk` dan daemon `lindropd` menggunakan **Newline-Delimited JSON (NDJSON)** di atas Unix Domain Socket (`0600`):

- **Request:**
  - `{"cmd": "status"}`
  - `{"cmd": "list_peers"}`
  - `{"cmd": "start_pairing"}`
  - `{"cmd": "send_files", "peer_id": "...", "paths": ["/home/user/app.apk"]}`
  - `{"cmd": "send_clipboard", "peer_id": "...", "text": "..."}`
  - `{"cmd": "transfer_action", "session_id": "...", "action": "pause" | "resume" | "cancel"}`
  - `{"cmd": "subscribe_events"}` *(stream berkelanjutan untuk pembaruan UI GTK4 maks 10 Hz)*
