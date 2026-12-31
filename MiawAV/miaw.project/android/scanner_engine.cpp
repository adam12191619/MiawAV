#include <jni.h>
#include <string>
#include <fstream>
#include <sstream>

extern "C" JNIEXPORT jstring JNICALL
Java_com_miawav_NativeScannerBridge_scanFileSignature(
        JNIEnv* env,
        jobject /* this */,
        jstring filePath) {

    const char* path = env->GetStringUTFChars(filePath, nullptr);
    std::ifstream file(path, std::ios::binary);
    env->ReleaseStringUTFChars(filePath, path);

    if (!file.is_open()) {
        return env->NewStringUTF("ERROR: File tidak bisa dibuka");
    }

    // Baca isi file untuk cek string mencurigakan (contoh: EICAR)
    std::stringstream buffer;
    buffer << file.rdbuf();
    std::string content = buffer.str();

    if (content.empty()) {
        return env->NewStringUTF("EMPTY_FILE");
    }
    if (content.find("EICAR-STANDARD-ANTIVIRUS-TEST-FILE") != std::string::npos) {
        return env->NewStringUTF("DETECTED: EICAR_TEST_SIGNATURE");
    }

    return env->NewStringUTF("UNKNOWN_NEEDS_AI");
}
