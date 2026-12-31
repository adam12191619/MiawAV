# MiawAV v2.0

Antivirus dan alat audit keamanan Android non-root berbasis arsitektur multi-bahasa. Proyek ini dirancang untuk melakukan pemindaian statis file, analisis heuristik, isolasi ancaman terverifikasi, serta audit perangkat tanpa memerlukan akses *root*.

## Fitur Utama

*   **Engine Pemindaian C++ (OpenSSL EVP):** Menghitung hash SHA-256, memeriksa *magic bytes*, mengukur tingkat entropi file, dan mendeteksi pola tanda tangan standar (seperti EICAR).
*   **Policy Gate (Java):** Lapisan penyaringan multi-sinyal untuk menekan angka *false positive* sebelum suatu file dinyatakan berbahaya.
*   **Orkestrator & Penyimpanan (Python + SQLite):** Mengelola alur pemindaian melalui Android Debug Bridge (ADB), mencatat log hasil audit, dan menyimpan metadata karantina di database lokal.
*   **Integrasi Analisis AI (Gemini API):** Analisis tambahan berbasis *fail-open*—proses pemindaian utama tetap berjalan normal apabila layanan API tidak tersedia atau mengalami gangguan.
*   **Karantina Terverifikasi:** Mengisolasi file yang terdeteksi mencurigakan disertai validasi integritas SHA-256.
*   **Antarmuka Klien & Server:** Komunikasi antara klien Android (Kotlin) dan layanan pemindai melalui server HTTP lokal, didukung skrip otomatisasi Bash.

## Arsitektur Sistem

Sistem memisahkan beban kerja berdasarkan karakteristik masing-masing bahasa pemrograman:

| Komponen | Bahasa / Teknologi | Tanggung Jawab |
| :--- | :--- | :--- |
| **Core Scanner** | C++, OpenSSL EVP | *Hashing* SHA-256, inspeksi *header* (*magic bytes*), kalkulasi entropi, pencocokan *signature*. |
| **Decision Gate** | Java | Evaluasi multi-sinyal dan aturan kebijakan untuk meminimalkan *false positive*. |
| **Orchestrator** | Python, SQLite, ADB | Kontrol eksekusi, interaksi perangkat Android via ADB, manajemen database hasil pindai. |
| **AI Assistant** | Gemini API | Analisis kontekstual opsional dengan mekanisme *fail-open*. |
| **Client & Transport** | Kotlin, HTTP, Bash | Antarmuka pengguna di Android, komunikasi API lokal, dan skrip otomasi lingkungan. |

## Struktur Direktori

```text
MiawAV/
├── MiawAV/          # Kode sumber utama (engine, orchestrator, policy gate, klien)
├── LICENSE          # Lisensi MIT
└── README.md        # Dokumentasi proyek
```

## Prasyarat

Pastikan lingkungan pengembangan atau sistem target memiliki komponen berikut sebelum menjalankan proyek:

*   **Kompiler & Library:** GCC/Clang dengan dukungan C++17 dan `libssl-dev` (OpenSSL).
*   **Runtime:** Java Development Kit (JDK 11+), Python 3.8+, dan Kotlin/Android SDK (untuk membangun klien).
*   **Alat Sistem:** Android Debug Bridge (`adb`) dengan opsi *USB Debugging* aktif pada perangkat target, serta shell Bash.

## Instalasi & Penggunaan Dasar

1.  **Kloning repositori:**
    ```bash
    git clone https://github.com
    cd MiawAV/MiawAV
    ```

2.  **Kompilasi Engine C++ & Java:**
    *Sesuaikan perintah kompilasi dengan struktur file di dalam subdirektori `MiawAV/`.*

3.  **Konfigurasi Environment:**
    Atur kunci API Gemini (opsional, karena bersifat *fail-open*) melalui variabel lingkungan:
    ```bash
    export GEMINI_API_KEY="api_key_anda"
    ```

4.  **Jalankan Orkestrator:**
    Hubungkan perangkat Android via ADB, lalu jalankan skrip orkestrator Python dan server HTTP untuk mulai menerima permintaan pemindaian dari klien Kotlin.

## Lisensi

Proyek ini dilisensikan di bawah [MIT License](LICENSE).
