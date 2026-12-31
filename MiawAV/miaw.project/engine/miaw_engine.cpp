#include <openssl/evp.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

static std::string json_escape(const std::string& s) {
    std::ostringstream o;
    for (unsigned char c : s) {
        switch (c) {
            case '"':  o << "\\\""; break;
            case '\\': o << "\\\\"; break;
            case '\b': o << "\\b";  break;
            case '\f': o << "\\f";  break;
            case '\n': o << "\\n";  break;
            case '\r': o << "\\r";  break;
            case '\t': o << "\\t";  break;
            default:
                if (c < 0x20) {
                    o << "\\u" << std::hex << std::setw(4)
                      << std::setfill('0') << static_cast<int>(c) << std::dec;
                } else {
                    o << static_cast<char>(c);
                }
        }
    }
    return o.str();
}

static std::string detect_magic(const unsigned char* hdr, std::size_t len, uint64_t total_size) {
    if (total_size == 0) return "empty";
    if (len >= 4 && hdr[0] == 0x50 && hdr[1] == 0x4B && hdr[2] == 0x03 && hdr[3] == 0x04) {
        return "zip_apk";
    }
    if (len >= 4 && hdr[0] == 0x64 && hdr[1] == 0x65 && hdr[2] == 0x78 && hdr[3] == 0x0A) {
        return "dex";
    }
    if (len >= 4 && hdr[0] == 0x7F && hdr[1] == 0x45 && hdr[2] == 0x4C && hdr[3] == 0x46) {
        return "elf";
    }
    if (len >= 2 && hdr[0] == 0x23 && hdr[1] == 0x21) {
        return "script";
    }
    return "other";
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "{\"error\":\"missing_path\"}\n";
        return 1;
    }

    std::string path = argv[1];
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        std::cout << "{\"error\":\"cannot_open_file\",\"path\":\""
                  << json_escape(path) << "\"}\n";
        return 2;
    }

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        if (ctx) EVP_MD_CTX_free(ctx);
        std::cout << "{\"error\":\"openssl_init_failed\"}\n";
        return 3;
    }

    const std::vector<std::string> patterns = {
        "READ_SMS",
        "RECEIVE_SMS",
        "BIND_ACCESSIBILITY_SERVICE",
        "BIND_NOTIFICATION_LISTENER_SERVICE",
        "SYSTEM_ALERT_WINDOW",
        "DexClassLoader",
        "PathClassLoader",
        "Runtime.getRuntime",
        "REQUEST_INSTALL_PACKAGES",
        "su -c",
        "chmod 777",
        "telegram.org/bot"
    };
    const std::string eicar_marker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE";

    std::vector<bool> found(patterns.size(), false);
    bool is_eicar = false;
    uint64_t freq[256] = {0};
    uint64_t total_bytes = 0;

    unsigned char header[8] = {0};
    std::size_t header_len = 0;
    std::string tail;
    const std::size_t OVERLAP = 128;

    char buf[16384];
    while (file.read(buf, sizeof(buf)) || file.gcount() > 0) {
        std::size_t n = static_cast<std::size_t>(file.gcount());
        EVP_DigestUpdate(ctx, buf, n);

        if (header_len < sizeof(header)) {
            std::size_t copy_n = std::min(n, sizeof(header) - header_len);
            std::copy(reinterpret_cast<unsigned char*>(buf),
                      reinterpret_cast<unsigned char*>(buf) + copy_n,
                      header + header_len);
            header_len += copy_n;
        }

        for (std::size_t i = 0; i < n; ++i) {
            freq[static_cast<unsigned char>(buf[i])]++;
        }
        total_bytes += n;

        std::string window = tail;
        window.append(buf, n);

        if (!is_eicar && window.find(eicar_marker) != std::string::npos) {
            is_eicar = true;
        }
        for (std::size_t i = 0; i < patterns.size(); ++i) {
            if (!found[i] && window.find(patterns[i]) != std::string::npos) {
                found[i] = true;
            }
        }

        if (window.size() > OVERLAP) {
            tail = window.substr(window.size() - OVERLAP);
        } else {
            tail = window;
        }
    }

    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;
    EVP_DigestFinal_ex(ctx, digest, &digest_len);
    EVP_MD_CTX_free(ctx);

    std::ostringstream sha_oss;
    for (unsigned int i = 0; i < digest_len; ++i) {
        sha_oss << std::hex << std::setw(2) << std::setfill('0')
                << static_cast<int>(digest[i]);
    }

    double entropy = 0.0;
    if (total_bytes > 0) {
        for (int i = 0; i < 256; ++i) {
            if (freq[i] == 0) continue;
            double p = static_cast<double>(freq[i]) / static_cast<double>(total_bytes);
            entropy -= p * std::log2(p);
        }
    }

    std::string magic = detect_magic(header, header_len, total_bytes);
    bool is_empty = (total_bytes == 0);

    std::cout << "{"
              << "\"path\":\"" << json_escape(path) << "\","
              << "\"size\":" << total_bytes << ","
              << "\"sha256\":\"" << sha_oss.str() << "\","
              << "\"is_empty\":" << (is_empty ? "true" : "false") << ","
              << "\"magic\":\"" << magic << "\","
              << "\"entropy\":" << std::fixed << std::setprecision(2) << entropy << ","
              << "\"eicar\":" << (is_eicar ? "true" : "false") << ","
              << "\"indicators\":[";

    bool first = true;
    for (std::size_t i = 0; i < patterns.size(); ++i) {
        if (!found[i]) continue;
        if (!first) std::cout << ",";
        std::cout << "\"" << json_escape(patterns[i]) << "\"";
        first = false;
    }
    std::cout << "]}\n";
    return 0;
}
