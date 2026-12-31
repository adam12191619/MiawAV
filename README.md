# Miaw AV v2.0

**Miaw AV v2.0** adalah suite antivirus dan audit keamanan **Android non-root** berbasis multi-bahasa (`C++`, `Java`, `Kotlin`, `Python`, dan `Bash`). Proyek ini dirancang dengan **Policy Gate anti-false-positive** agar pemindaian file maupun aplikasi tidak asal menuduh atau menghapus data aman hanya karena satu sinyal lemah atau halusinasi AI.

---

## Mengapa Anti-False-Positive?

Banyak skrip scanner sederhana langsung memblokir APK normal gara-gara entropy tinggi atau menandai file rusak 0-byte sebagai malware. Miaw AV menerapkan mekanisme berlapis:

- **Pemahaman format file (`magic bytes`):** File `zip_apk` secara alami terkompresi sehingga nilai entropy tinggi (`> 7.2`) **tidak** diberi penalti risiko di luar konteks.
- **File kosong (0-byte):** Otomatis diklasifikasikan sebagai `CLEAN_JUNK` (`score=0`), bukan malware aktif.
- **AI sebagai penimbang, bukan hakim tunggal:** Integrasi Gemini API hanya memberi bobot skor tambahan atau **menurunkan skor (`-25`)** saat yakin file `AMAN` (`confidence >= 80`). Jika `GEMINI_API_KEY` kosong, timeout, atau terkena limit HTTP, sistem otomatis **fail-open** (`UNAVAILABLE`, `+0` skor).
- **Konfirmasi multi-sinyal:** Tindakan `QUARANTINE_AUTO` hanya dipicu oleh hash/signature terkonfirmasi (`EICAR` atau tabel `bad_hashes`) atau skor `>= 75` dengan minimal dua sinyal kuat/kritikal.
- **Karantina Pull & Verify:** File di perangkat Android hanya dihapus (`rm -f`) setelah salinan lokal di `quarantine/` lolos verifikasi kecocokan **SHA-256**, dan tetap bisa dikembalikan lewat `--restore`.

---

## Arsitektur Multi-Bahasa

| Komponen | Bahasa | File | Peran Utama |
| :--- | :--- | :--- | :--- |
| Native CLI Engine | C++17 | `engine/miaw_engine.cpp` | Streaming SHA-256 via OpenSSL EVP, deteksi magic bytes (`zip_apk`, `dex`, `elf`, `script`, `empty`, `other`), Shannon entropy, pola indikator, dan marker EICAR. |
| Policy Gate | Java | `gate/MiawPolicyGate.java` | Menghitung skor risiko akhir (`0–100`) dan menentukan aksi: `ALLOW`, `MONITOR`, `CLEAN_JUNK`, `ASK_USER`, atau `QUARANTINE_AUTO`. |
| Orkestrator & Server | Python 3 | `miaw_av_core.py` | Orkestrasi ADB, cache & log SQLite (`miaw_state.db`), karantina aman, REST client Gemini API (stdlib murni), dan HTTP server `/analyze` ber-token. |
| Build Automation | Bash | `build.sh` | Mengecek toolchain (`g++`, `libssl-dev`, `javac`) dan meng-compile engine C++ serta Policy Gate Java. |
| Klien Android | Kotlin + Java + C++ NDK | `android_app/` & `android/` | Memindai folder lokal di perangkat via JNI (`NativeScannerBridge.java` + `scanner_engine.cpp`), menghitung SHA-256 lokal, dan mengirim metadata ke server `/analyze` lewat `MiawAgent.kt`. |

---

## Aturan Penilaian Policy Gate

Urutan keputusan di `gate/MiawPolicyGate.java`:

1. **Whitelist Hash (`knownSafe`):** Langsung `ALLOW` (`score=0`).
2. **File 0-byte (`isEmpty`):** Langsung `CLEAN_JUNK` (`score=0`).
3. **Signature Terkonfirmasi (`knownBad` / `isEicar`):** Langsung `QUARANTINE_AUTO` (`score=100`).
4. **Package Sistem Terdaftar (tanpa Accessibility & kombo SMS+Overlay):** `ALLOW` (`score=5`).
5. **Skor Heuristik + AI:**
   - Accessibility aktif: `+35`
   - Kombinasi SMS + Overlay (`SYSTEM_ALERT_WINDOW`): `+35`
   - Tipe file `dex`, `script`, atau `elf`: `+15`
   - Indikator pola C++: `+10` (1–2 indikator) atau `+20` (`>= 3` indikator)
   - Entropy `> 7.2` selain `zip_apk`: `+15`
   - Gemini API: `BAHAYA` (`+35` jika confidence `>= 85`, else `+20`), `MENCURIGAKAN` (`+15`), `AMAN` (`-25` jika confidence `>= 80`)
6. **Ambang Keputusan:**
   - `score >= 75` dan multi-sinyal kuat: `QUARANTINE_AUTO`
   - `score >= 45`: `ASK_USER`
   - `score >= 20`: `MONITOR`
   - `score < 20`: `ALLOW`

*(Catatan: Jika `javac` belum terpasang, `miaw_av_core.py` otomatis memakai fungsi fallback Python dengan logika penilaian yang identik).*

---

## Struktur Folder

```text
miaw.project/
├── .gitignore
├── README.md
├── build.sh
├── miaw_av_core.py
├── engine/
│   └── miaw_engine.cpp
├── gate/
│   └── MiawPolicyGate.java
├── android/
│   ├── AndroidManifest.xml
│   ├── MiawAgent.kt
│   └── scanner_engine.cpp
├── android_app/
│   ├── build.gradle
│   ├── gradle.properties
│   ├── settings.gradle
│   └── app/
│       ├── build.gradle
│       ├── CMakeLists.txt
│       └── src/main/
│           ├── cpp/scanner_engine.cpp
│           └── java/com/miawav/
│               ├── MainActivity.kt
│               ├── MiawAgent.kt
│               └── NativeScannerBridge.java
└── legacy/
    └── miaw_ai_server.py
```

> **Penting:** Jangan memisahkan folder `android/` dan `android_app/` saat cloning karena `android_app/app/build.gradle` membaca manifest langsung dari `../../android/AndroidManifest.xml`.

---

## Instalasi & Build CLI (Linux / Kali)

1. Pasang dependency compiler & ADB:
   ```bash
   sudo apt update && sudo apt install -y g++ libssl-dev default-jdk adb
   ```
2. Compile engine C++ dan Policy Gate Java:
   ```bash
   chmod +x build.sh && ./build.sh
   ```
3. Atur environment variable (opsional untuk AI & wajib disarankan untuk mode server):
   ```bash
   export GEMINI_API_KEY="ISI_KEY_GEMINI_LU"
   export GEMINI_MODEL="gemini-2.5-flash"   # opsional
   export MIAW_TOKEN="$(openssl rand -hex 32)"
   ```

---

## Referensi Perintah CLI

| Perintah | Fungsi |
| :--- | :--- |
| `python3 miaw_av_core.py --scan-file <path>` | Memindai satu file lokal di Linux menggunakan engine C++, Policy Gate Java, dan Gemini API. |
| `python3 miaw_av_core.py --scan` | Audit integritas sistem non-root (bootloader, vbmeta, SELinux), cek heuristik SMS+Overlay/Accessibility, dan scan `/sdcard/` via ADB. |
| `python3 miaw_av_core.py --scan --harden` | Scan sekaligus membatasi `REQUEST_INSTALL_PACKAGES` (`ignore`) untuk WhatsApp, Chrome, dan Mi Browser. |
| `python3 miaw_av_core.py --clean-junk` | Hapus file 0-byte kosong saat scanning (tanpa flag ini hanya dilaporkan). |
| `python3 miaw_av_core.py --watch --interval 10` | Mode pantau real-time via ADB untuk file baru dan aplikasi pihak ketiga baru. |
| `python3 miaw_av_core.py --server --port 5000` | Menjalankan HTTP server lokal `POST /analyze` untuk klien Android (`X-Miaw-Token`). |
| `python3 miaw_av_core.py --list-quarantine` | Menampilkan riwayat file yang dikarantina beserta ID dan status restore. |
| `python3 miaw_av_core.py --restore <ID>` | Mengembalikan file karantina ke path asalnya di perangkat via `adb push`. |
| `python3 miaw_av_core.py --whitelist <SHA256>` | Menambahkan hash SHA-256 ke tabel `safe_hashes` agar selalu diizinkan. |

---

## Pengujian Cepat (Tanpa Perangkat Android)

```bash
echo -n 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/eicar_test.apk
: > /tmp/empty_test.apk
echo "Catatan belanja harian" > /tmp/catatan.txt

python3 miaw_av_core.py --scan-file /tmp/eicar_test.apk   # Harus: QUARANTINE_AUTO (score=100)
python3 miaw_av_core.py --scan-file /tmp/empty_test.apk   # Harus: CLEAN_JUNK (score=0)
python3 miaw_av_core.py --scan-file /tmp/catatan.txt      # Harus: ALLOW

rm -f /tmp/eicar_test.apk /tmp/empty_test.apk /tmp/catatan.txt
```

---

## Build Aplikasi Pendamping Android (`android_app/`)

1. Buka folder `android_app/` di **Android Studio** (bukan root repo).
2. Pastikan **Gradle JDK** memakai runtime bawaan Android Studio (`jbr`), bukan JDK sistem yang terlalu baru.
3. Di **SDK Manager**, pasang **Android SDK Platform 34**, **NDK**, dan **CMake 3.22.1**.
4. Build APK lewat **Build > Build Bundle(s) / APK(s) > Build APK(s)**.
5. Install ke perangkat dan aktifkan izin akses semua file:
   ```bash
   adb install -r android_app/app/build/outputs/apk/debug/app-debug.apk
   adb shell appops set com.miawav MANAGE_EXTERNAL_STORAGE allow
   ```
6. Jalankan server di Linux (`python3 miaw_av_core.py --server --port 5000`), lalu isi URL `http://<IP_LOKAL_PC>:5000` dan `MIAW_TOKEN` di aplikasi.

> **Catatan HyperOS & Play Protect:** Gunakan `AndroidManifest.xml` versi ramping (7 izin yang benar-benar dipakai aplikasi). Deklarasi puluhan izin sensitif sekaligus (`READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `READ_CALL_LOG`, dll.) pada APK debug-signed akan memicu peringatan keamanan tinggi.

---

## Keamanan & Batasan

- Gunakan **`.gitignore`** agar `miaw_state.db`, folder `quarantine/`, file `.env`, `.bak`, binary hasil compile, serta file `.apk` tidak ikut ter-commit.
- Jangan pernah menempelkan atau meng-upload `GEMINI_API_KEY` maupun `MIAW_TOKEN` ke repository publik.
- Seluruh fitur dirancang untuk keperluan edukasi, audit defensif, dan proteksi perangkat Android non-root.
- Matikan kembali **Opsi Pengembang / USB Debugging** setelah proses audit ADB selesai.
