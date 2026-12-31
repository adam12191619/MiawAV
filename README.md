# MiawAV v2.0

Aplikasi antivirus dan audit keamanan Android (.apk) non-root berbasis arsitektur multi-bahasa. Proyek ini mencakup kode sumber lengkap (belum dikompilasi) yang dirancang untuk melakukan pemindaian statis file, analisis heuristik, isolasi ancaman terverifikasi, serta audit perangkat langsung di Android tanpa memerlukan akses *root*.

## Fitur Utama

*   **Engine Pemindaian C++ (OpenSSL EVP):** Menghitung hash SHA-256, memeriksa *magic bytes*, mengukur tingkat entropi file, dan mendeteksi pola tanda tangan standar (seperti EICAR).
*   **Policy Gate (Java):** Lapisan penyaringan multi-sinyal untuk menekan angka *false positive* sebelum suatu file dinyatakan berbahaya.
*   **Orkestrator & Penyimpanan (Python + SQLite):** Mengelola alur pemindaian, logika audit ADB lokal, serta penyimpanan metadata dan log hasil pindai ke database SQLite internal.
*   **Integrasi Analisis AI (Gemini API):** Analisis tambahan berbasis *fail-open*—proses pemindaian utama tetap berjalan normal apabila kunci API tidak diatur atau layanan tidak tersedia.
*   **Karantina Terverifikasi:** Mengisolasi file yang terdeteksi mencurigakan disertai validasi integritas SHA-256.
*   **Antarmuka Aplikasi & Layanan Lokal:** UI aplikasi Android berbasis Kotlin yang berkomunikasi dengan layanan pemindai internal melalui server HTTP lokal dan skrip Bash.

## Arsitektur Sistem

Seluruh komponen dikemas menjadi satu aplikasi Android dengan pembagian tugas per bahasa sebagai berikut:

| Komponen | Bahasa / Teknologi | Tanggung Jawab |
| :--- | :--- | :--- |
| **Core Scanner** | C++ (NDK), OpenSSL EVP | *Hashing* SHA-256, inspeksi *header* (*magic bytes*), kalkulasi entropi, pencocokan *signature*. |
| **Decision Gate** | Java | Evaluasi multi-sinyal dan aturan kebijakan untuk meminimalkan *false positive*. |
| **Orchestrator** | Python, SQLite, ADB | Kontrol alur pemindaian, logika audit ADB, dan manajemen database lokal. |
| **AI Assistant** | Gemini API | Analisis kontekstual opsional dengan mekanisme *fail-open*. |
| **UI & Transport** | Kotlin, HTTP, Bash | Antarmuka pengguna Android, komunikasi server HTTP lokal, dan skrip pendukung. |

## Struktur Direktori

```text
MiawAV/
├── MiawAV/          # Proyek sumber Android Studio (Kotlin, Java, C++ NDK, Python)
├── LICENSE          # Lisensi MIT
└── README.md        # Dokumentasi proyek
```

## Prasyarat Build

Repositori ini berisi kode sumber mentah (*uncompiled*) dan membutuhkan lingkungan berikut untuk membangun file `.apk`:

*   **IDE:** Android Studio (versi terbaru yang mendukung Android Gradle Plugin).
*   **SDK & Native Tools:** Android SDK, Android NDK (Native Development Kit), dan CMake (untuk kompilasi *engine* C++).
*   **Library Eksternal:** Prebuilt OpenSSL untuk arsitektur target Android (`arm64-v8a`, `armeabi-v7a`, atau `x86_64`).
*   **Perangkat Uji:** Perangkat Android fisik (dengan *USB Debugging* aktif) atau Android Emulator.

## Cara Build & Debug

1.  **Kloning repositori:**
    ```bash
    git clone https://github.com
    ```

2.  **Buka di Android Studio:**
    *   Pilih **File > Open** di Android Studio.
    *   Arahkan ke subdirektori `MiawAV/MiawAV` (folder yang memuat file konfigurasi Gradle proyek).

3.  **Konfigurasi NDK & API Key:**
    *   Tunggu proses *Gradle Sync* selesai dan pastikan komponen NDK serta CMake terunduh melalui **SDK Manager**.
    *   *(Opsional)* Masukkan kunci **Gemini API** pada konfigurasi proyek jika ingin mengaktifkan analisis AI. Jika dibiarkan kosong, aplikasi tetap berjalan normal dengan mekanisme *fail-open*.

4.  **Build & Run (Debug):**
    *   Hubungkan perangkat Android ke PC atau jalankan Emulator.
    *   Klik tombol **Run** (`Shift + F10`) atau **Debug** (`Shift + F9`) di Android Studio untuk mengompilasi kode menjadi `.apk` dan memasangnya ke perangkat.

## Lisensi

Proyek ini dilisensikan di bawah [MIT License](LICENSE).
