#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v g++ >/dev/null 2>&1 || [ ! -f /usr/include/openssl/evp.h ]; then
    echo "[!] Install dulu: sudo apt update && sudo apt install -y g++ libssl-dev"
    exit 1
fi

g++ -O3 -std=c++17 engine/miaw_engine.cpp -o engine/miaw_engine -lcrypto
echo "[OK] engine/miaw_engine siap"

if command -v javac >/dev/null 2>&1; then
    javac gate/MiawPolicyGate.java
    echo "[OK] gate/MiawPolicyGate.class siap"
else
    echo "[INFO] javac belum ada, pakai Python fallback"
fi

chmod +x miaw_av_core.py build.sh
